mod client;
mod collect;
mod outbox;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;
use virtmirror_common::{EnrollRequest, AGENT_VERSION};

#[derive(Parser, Debug)]
#[command(
    name = "virtmirror-agent",
    about = "VirtMirror 照妖镜 Agent（只读采集）"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// 使用一次性令牌向主控登记
    Enroll {
        #[arg(long)]
        master: String,
        #[arg(long)]
        token: String,
        #[arg(long, default_value = "/var/lib/virtmirror-agent")]
        data_dir: PathBuf,
    },
    /// 常驻运行：心跳 + 变更时全量上报
    Run {
        #[arg(long, default_value = "/var/lib/virtmirror-agent")]
        data_dir: PathBuf,
        /// 单次采集后退出（验收用）
        #[arg(long)]
        once: bool,
        /// 强制使用夹具目录（开发/无 Incus 环境）
        #[arg(long)]
        fixtures: Option<PathBuf>,
    },
    /// 仅本地采集并打印 JSON（不联网）
    Collect {
        #[arg(long)]
        fixtures: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Enroll {
            master,
            token,
            data_dir,
        } => enroll(&master, &token, &data_dir).await,
        Cmd::Run {
            data_dir,
            once,
            fixtures,
        } => run_loop(&data_dir, once, fixtures.as_deref()).await,
        Cmd::Collect { fixtures } => {
            let snap = collect::collect_host(fixtures.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&snap)?);
            Ok(())
        }
    }
}

async fn enroll(master: &str, token: &str, data_dir: &PathBuf) -> Result<()> {
    std::fs::create_dir_all(data_dir)?;
    let caps = collect::detect_capabilities();
    let hostname = hostname::get_hostname();
    let req = EnrollRequest {
        token: token.to_string(),
        hostname,
        agent_version: AGENT_VERSION.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        os: std::env::consts::OS.to_string(),
        capabilities: caps,
    };
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()?;
    let url = format!("{}/api/enroll", master.trim_end_matches('/'));
    let resp = client.post(&url).json(&req).send().await?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        anyhow::bail!("登记失败 {status}: {text}");
    }
    let body: virtmirror_common::EnrollResponse = resp.json().await?;
    // Prefer the URL that successfully enrolled us. Master's body.master_url may be
    // 127.0.0.1 when the master sits behind a reverse proxy without VIRTMIRROR_PUBLIC_URL.
    let master_url = {
        let cli = master.trim().trim_end_matches('/').to_string();
        let reported = body.master_url.trim().trim_end_matches('/').to_string();
        let loopback = reported.contains("127.0.0.1") || reported.contains("localhost");
        if !cli.is_empty() && (loopback || reported.is_empty()) {
            cli
        } else if !reported.is_empty() {
            reported
        } else {
            cli
        }
    };
    let cfg = client::AgentConfig {
        master_url,
        agent_id: body.agent_id.clone(),
        agent_secret: body.agent_secret,
        collect_interval_secs: body.collect_interval_secs,
        heartbeat_interval_secs: body.heartbeat_interval_secs,
    };
    client::save_config(data_dir, &cfg)?;
    tracing::info!("登记成功 agent_id={}", body.agent_id);
    Ok(())
}

async fn run_loop(
    data_dir: &PathBuf,
    once: bool,
    fixtures: Option<&std::path::Path>,
) -> Result<()> {
    let cfg = client::load_config(data_dir).context("请先执行 enroll")?;
    let outbox_dir = data_dir.join("outbox");
    std::fs::create_dir_all(&outbox_dir)?;
    let mut last_hash = String::new();
    let mut last_traffic_hash = String::new();
    let http = client::AgentHttp::new(cfg.clone())?;

    // Drain outbox first (non-blocking head: skip permanent failures)
    drain_outbox(&http, &outbox_dir).await;

    loop {
        let snap = match collect::collect_host(fixtures) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("采集失败: {e:#}");
                if once {
                    return Err(e);
                }
                tokio::time::sleep(std::time::Duration::from_secs(cfg.collect_interval_secs)).await;
                continue;
            }
        };

        // Full snapshot when stable config or bounded traffic observations change.
        // Traffic is sampled at the same minute-level collect cycle; no extra polling loop.
        if snap.inventory_hash != last_hash || snap.traffic_hash != last_traffic_hash {
            let batch_id = format!("batch_{}", uuid::Uuid::new_v4().simple());
            let report = virtmirror_common::AgentReport::FullSnapshot {
                agent_id: cfg.agent_id.clone(),
                snapshot: snap.clone(),
                batch_id: batch_id.clone(),
            };
            let body = serde_json::to_vec(&report)?;
            match http.ingest(&body).await {
                Ok(resp) => {
                    tracing::info!(
                        "全量上报成功 persisted={} guests={}",
                        resp.persisted,
                        snap.guests.len()
                    );
                    last_hash = snap.inventory_hash.clone();
                    last_traffic_hash = snap.traffic_hash.clone();
                    // Update intervals from response
                }
                Err(e) => {
                    tracing::warn!("上报失败，写入 outbox: {e:#}");
                    outbox::enqueue(&outbox_dir, &batch_id, &body)?;
                }
            }
        } else {
            let report = virtmirror_common::AgentReport::Heartbeat {
                agent_id: cfg.agent_id.clone(),
                agent_version: AGENT_VERSION.to_string(),
                hostname: snap.hostname.clone(),
                inventory_hash: snap.inventory_hash.clone(),
                reported_at: chrono::Utc::now(),
            };
            let body = serde_json::to_vec(&report)?;
            match http.ingest(&body).await {
                Ok(_) => tracing::debug!("心跳成功"),
                Err(e) => tracing::warn!("心跳失败: {e:#}"),
            }
            // Also try drain outbox on heartbeat path
            drain_outbox(&http, &outbox_dir).await;
        }

        if once {
            break;
        }
        let unchanged = last_hash == snap.inventory_hash && last_traffic_hash == snap.traffic_hash;
        let sleep_secs = if unchanged {
            cfg.heartbeat_interval_secs.min(cfg.collect_interval_secs)
        } else {
            cfg.collect_interval_secs
        };
        tokio::time::sleep(std::time::Duration::from_secs(sleep_secs.max(5))).await;
    }
    Ok(())
}

async fn drain_outbox(http: &client::AgentHttp, dir: &std::path::Path) {
    let batches = outbox::list(dir).unwrap_or_default();
    for b in batches {
        match http.ingest(&b.body).await {
            Ok(_) => {
                let _ = outbox::remove(dir, &b.id);
                tracing::info!("outbox 批次 {} 已补传", b.id);
            }
            Err(e) if e.is_permanent() => {
                tracing::error!("outbox 批次 {} 永久失败，移出队列: {}", b.id, e);
                let _ = outbox::quarantine(dir, &b.id);
            }
            Err(e) => {
                tracing::warn!("outbox 批次 {} 暂时失败，保留: {}", b.id, e);
                break; // stop draining on transient to avoid stampede; next cycle retries
            }
        }
    }
}

mod hostname {
    pub fn get_hostname() -> String {
        std::fs::read_to_string("/etc/hostname")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".into())
    }
}
