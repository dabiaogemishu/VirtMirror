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

    use tokio::time::{sleep_until, Duration, Instant};
    let mut collect_secs = cfg.collect_interval_secs.clamp(5, 86400);
    let mut heartbeat_secs = cfg.heartbeat_interval_secs.clamp(5, 86400);
    let mut next_collect = Instant::now();
    let mut next_heartbeat = next_collect;
    let mut refresh = next_collect;
    let mut supports_traffic = false;
    let mut supports_delta = false;
    let mut focus: Option<String> = None;
    let mut baseline = String::new();
    let mut hashes = std::collections::BTreeMap::new();
    let mut last_mapping = String::new();
    let mut metrics_due = next_collect;
    let mut hostname = hostname::get_hostname();

    loop {
        sleep_until(next_collect.min(next_heartbeat)).await;
        let mut full = None;
        if Instant::now() >= next_collect {
            let fixture_dir = fixtures.map(|p| p.to_path_buf());
            match tokio::task::spawn_blocking(move || collect::collect_host(fixture_dir.as_deref()))
                .await?
            {
                Ok(mut snap) => {
                    if let Some(id) = focus.take() {
                        let note = collect::processes::focus(&snap.guests, &id);
                        snap.traffic.focus = Some((id, note));
                        refresh = Instant::now();
                    }
                    hostname = snap.hostname.clone();
                    let mapping = virtmirror_common::sha256_hex(&serde_json::to_vec(
                        &snap
                            .guests
                            .iter()
                            .map(|g| (&g.id, &g.nics, g.kind.as_str()))
                            .collect::<Vec<_>>(),
                    )?);
                    if mapping != last_mapping
                        || snap.inventory_hash != last_hash
                        || snap.traffic_hash != last_traffic_hash
                        || Instant::now() >= refresh
                        || Instant::now() >= metrics_due
                    {
                        full = Some((snap, mapping));
                    }
                }
                Err(e) if once => return Err(e),
                Err(e) => tracing::warn!("采集失败: {e:#}"),
            }
            next_collect = Instant::now() + Duration::from_secs(collect_secs);
        }
        if full.is_none() && !once && Instant::now() < next_heartbeat {
            continue;
        }
        let mut pending = None;
        let mut compact = false;
        let mut next_hashes = std::collections::BTreeMap::new();
        let report = if let Some((mut snapshot, mapping)) = full {
            let batch_id = format!("batch_{}", uuid::Uuid::new_v4().simple());
            compact = supports_traffic
                && snapshot.inventory_complete
                && snapshot.inventory_errors.is_empty()
                && snapshot.inventory_hash == last_hash
                && mapping == last_mapping
                && Instant::now() < refresh;
            pending = Some((
                batch_id.clone(),
                snapshot.inventory_hash.clone(),
                snapshot.traffic_hash.clone(),
                mapping,
            ));
            for g in &snapshot.traffic.guests {
                // Per-guest hashes exclude timestamps only; identical samples can
                // be represented by the acknowledged base batch.
                let mut stable = g.clone();
                for v in stable
                    .source_ips
                    .iter_mut()
                    .chain(stable.dest_ips.iter_mut())
                {
                    v.first_seen = None;
                    v.last_seen = None;
                }
                for v in &mut stable.flows {
                    v.first_seen = None;
                    v.last_seen = None;
                }
                next_hashes.insert(
                    g.guest_id.clone(),
                    virtmirror_common::sha256_hex(&serde_json::to_vec(&stable)?),
                );
            }
            if compact {
                if supports_delta
                    && !baseline.is_empty()
                    && hashes.len() == next_hashes.len()
                    && hashes.keys().eq(next_hashes.keys())
                {
                    snapshot
                        .traffic
                        .guests
                        .retain(|g| hashes.get(&g.guest_id) != next_hashes.get(&g.guest_id));
                    if snapshot.traffic.guests.len() < hashes.len() {
                        snapshot.traffic.base_batch = Some(baseline.clone());
                    }
                }
                snapshot.guests.clear();
                virtmirror_common::AgentReport::TrafficSnapshot {
                    agent_id: cfg.agent_id.clone(),
                    snapshot,
                    batch_id,
                }
            } else {
                virtmirror_common::AgentReport::FullSnapshot {
                    agent_id: cfg.agent_id.clone(),
                    snapshot,
                    batch_id,
                }
            }
        } else {
            virtmirror_common::AgentReport::Heartbeat {
                agent_id: cfg.agent_id.clone(),
                agent_version: AGENT_VERSION.to_string(),
                hostname: hostname.clone(),
                inventory_hash: last_hash.clone(),
                reported_at: chrono::Utc::now(),
            }
        };
        let body = serde_json::to_vec(&report)?;
        match http.ingest(&body).await {
            Ok(resp) => {
                supports_traffic = resp.supports_traffic_snapshot;
                supports_delta = resp.supports_guest_delta;
                focus = resp.focus_guest.clone();
                if let Some((batch, inventory, traffic, mapping)) = pending {
                    if resp.persisted {
                        baseline = batch;
                        hashes = next_hashes;
                    } else {
                        baseline.clear();
                        refresh = Instant::now();
                    }
                    last_mapping = mapping;
                    metrics_due = Instant::now() + Duration::from_secs(180);
                    last_hash = inventory;
                    last_traffic_hash = traffic;
                    if !compact && resp.persisted {
                        refresh = Instant::now() + Duration::from_secs(900);
                    }
                    tracing::info!("上报完成 compact={compact} persisted={}", resp.persisted);
                }
                let interval = resp.collect_interval_secs.clamp(5, 86400);
                if interval != collect_secs {
                    collect_secs = interval;
                    next_collect = Instant::now() + Duration::from_secs(interval);
                }
                heartbeat_secs = resp.heartbeat_interval_secs.clamp(5, 86400);
                if resp.force_full_next {
                    next_collect = next_collect.min(Instant::now() + Duration::from_secs(10));
                    refresh = Instant::now();
                }
                drain_outbox(&http, &outbox_dir).await;
            }
            Err(e) => {
                tracing::warn!("上报失败: {e:#}");
                if compact {
                    refresh = Instant::now();
                }
                if let Some((id, _, _, _)) = pending {
                    if !e.is_permanent() {
                        if let Err(err) = outbox::enqueue(&outbox_dir, &id, &body) {
                            tracing::error!("无法缓存本次快照，下轮重新采集: {err:#}");
                        }
                    }
                }
            }
        }
        if once {
            break;
        }
        next_heartbeat = Instant::now() + Duration::from_secs(heartbeat_secs);
    }
    Ok(())
}

async fn drain_outbox(http: &client::AgentHttp, dir: &std::path::Path) {
    let batches = outbox::list(dir).unwrap_or_default();
    for b in batches.into_iter().take(2) {
        let Ok(body) = b.read(dir) else {
            tracing::warn!("补传批次 {} 不完整或校验失败", b.id);
            let _ = outbox::quarantine(dir, &b.id);
            continue;
        };
        match http.ingest(&body).await {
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
