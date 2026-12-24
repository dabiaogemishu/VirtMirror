use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct Config {
    pub bind: SocketAddr,
    pub data_dir: PathBuf,
    pub static_dir: PathBuf,
    pub bin_dir: PathBuf,
    pub admin_user: String,
    pub jwt_secret: String,
    pub collect_interval_secs: u64,
    pub heartbeat_interval_secs: u64,
    pub enroll_token_ttl_secs: i64,
    pub max_timestamp_skew_secs: i64,
    pub retention_days: i64,
    /// Public master URL behind reverse proxy (for agent enroll / install).
    pub public_url: Option<String>,
}
