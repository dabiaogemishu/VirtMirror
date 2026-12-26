mod ai;
mod api;
mod auth;
mod config;
mod db;
mod geo;
mod ops;
mod review;

use anyhow::Result;
use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

use crate::config::Config;
use crate::db::Db;

#[derive(Parser, Debug)]
#[command(name = "virtmirror-master", about = "VirtMirror 照妖镜主控")]
struct Cli {
    #[arg(long, env = "VIRTMIRROR_BIND", default_value = "0.0.0.0:8787")]
    bind: SocketAddr,

    #[arg(long, env = "VIRTMIRROR_DATA", default_value = "./data")]
    data_dir: PathBuf,

    #[arg(long, env = "VIRTMIRROR_STATIC", default_value = "./web/dist")]
    static_dir: PathBuf,

    #[arg(long, env = "VIRTMIRROR_BIN", default_value = "./dist/bin")]
    bin_dir: PathBuf,

    #[arg(long, env = "VIRTMIRROR_ADMIN_USER", default_value = "admin")]
    admin_user: String,

    /// 管理员密码。未设置时自动生成强随机密码并仅在启动日志打印一次。
    /// Docker Compose / install.sh 会把密码写入 .env，请勿在生产使用空值或缺省。
    #[arg(long, env = "VIRTMIRROR_ADMIN_PASS")]
    admin_pass: Option<String>,

    #[arg(long, env = "VIRTMIRROR_JWT_SECRET")]
    jwt_secret: Option<String>,

    /// Public URL such as https://virtmirror.example.com (required behind reverse proxy)
    #[arg(long, env = "VIRTMIRROR_PUBLIC_URL")]
    public_url: Option<String>,

    #[arg(long, env = "VIRTMIRROR_COLLECT_SECS", default_value_t = 60)]
    collect_secs: u64,

    #[arg(long, env = "VIRTMIRROR_HEARTBEAT_SECS", default_value_t = 30)]
    heartbeat_secs: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    std::fs::create_dir_all(&cli.data_dir)?;
    let db_path = cli.data_dir.join("virtmirror.db");
    let db = Db::open(&db_path)?;
    db.migrate()?;
    db.release_memory();

    let jwt_secret = cli
        .jwt_secret
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            let s = virtmirror_common::random_token(32);
            tracing::warn!(
                "未设置 VIRTMIRROR_JWT_SECRET，已自动生成（重启后会话会失效，生产请固定写入 .env）"
            );
            s
        });

    let (admin_pass, pass_generated) = match cli.admin_pass.filter(|s| !s.is_empty()) {
        Some(p) => (p, false),
        None => {
            let p = virtmirror_common::random_token(24);
            (p, true)
        }
    };

    let cfg = Config {
        bind: cli.bind,
        data_dir: cli.data_dir.clone(),
        static_dir: cli.static_dir.clone(),
        bin_dir: cli.bin_dir.clone(),
        admin_user: cli.admin_user.clone(),
        jwt_secret,
        collect_interval_secs: cli.collect_secs.clamp(5, 86400),
        heartbeat_interval_secs: cli.heartbeat_secs.clamp(5, 86400),
        enroll_token_ttl_secs: 20 * 60,
        max_timestamp_skew_secs: 300,
        retention_days: 30,
        public_url: cli
            .public_url
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty()),
    };

    db.ensure_admin(&cli.admin_user, &admin_pass)?;
    if let Err(e) = db.compact_history(cfg.retention_days) {
        tracing::warn!("启动时清理过期历史失败: {e:#}");
    }

    let state = api::AppState {
        db: Arc::new(db),
        cfg: Arc::new(cfg.clone()),
    };

    tokio::spawn(ops::worker(state.db.clone(), cfg.heartbeat_interval_secs));
    let maintenance = state.db.clone();
    let retention = cfg.retention_days;
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            let db = maintenance.clone();
            let result = tokio::task::spawn_blocking(move || {
                let result = db.compact_history(retention);
                db.release_memory();
                result
            })
            .await;
            if !matches!(result, Ok(Ok(_))) {
                tracing::warn!("历史维护失败: {result:?}");
            }
        }
    });
    let app = api::router(state);
    tracing::info!("VirtMirror 主控监听 {}", cfg.bind);
    if let Some(ref u) = cfg.public_url {
        tracing::info!("对外公开地址 VIRTMIRROR_PUBLIC_URL={}", u);
    } else {
        tracing::warn!(
            "未设置 VIRTMIRROR_PUBLIC_URL；反代部署时 Agent 登记会得到 127.0.0.1，请在 .env 中设置"
        );
    }
    if pass_generated {
        tracing::warn!(
            "未设置 VIRTMIRROR_ADMIN_PASS，已自动生成管理员密码（仅打印一次）: 用户={} 密码={}",
            cfg.admin_user,
            admin_pass
        );
    } else {
        tracing::info!("默认管理员: {} / (密码来自环境变量或参数)", cfg.admin_user);
    }
    let listener = tokio::net::TcpListener::bind(cfg.bind).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
