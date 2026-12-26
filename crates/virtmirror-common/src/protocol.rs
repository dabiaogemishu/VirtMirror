use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::types::{ChangeEvent, Finding, HostSnapshot};

pub const PROTOCOL_VERSION: u32 = 1;
pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub token: String,
    pub hostname: String,
    pub agent_version: String,
    pub arch: String,
    pub os: String,
    pub capabilities: AgentCapabilities,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgentCapabilities {
    pub has_incus: bool,
    pub has_libvirt: bool,
    pub has_qemu: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub agent_id: String,
    pub agent_secret: String,
    pub master_url: String,
    pub collect_interval_secs: u64,
    pub heartbeat_interval_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentReport {
    Heartbeat {
        agent_id: String,
        agent_version: String,
        hostname: String,
        inventory_hash: String,
        reported_at: DateTime<Utc>,
    },
    /// Reuses existing guest records only after server capability negotiation.
    /// snapshot.guests must be empty; traffic still covers the entire inventory.
    TrafficSnapshot {
        agent_id: String,
        snapshot: HostSnapshot,
        batch_id: String,
    },
    FullSnapshot {
        agent_id: String,
        snapshot: HostSnapshot,
        batch_id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestResponse {
    pub ok: bool,
    pub persisted: bool,
    pub collect_interval_secs: u64,
    pub heartbeat_interval_secs: u64,
    pub force_full_next: bool,
    #[serde(default)]
    pub supports_traffic_snapshot: bool,
    #[serde(default)]
    pub supports_guest_delta: bool,
    #[serde(default)]
    pub focus_guest: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewResult {
    pub findings: Vec<Finding>,
    pub changes: Vec<ChangeEvent>,
}

/// Headers used for agent request authentication.
pub mod headers {
    pub const AGENT_ID: &str = "x-virtmirror-agent-id";
    pub const TIMESTAMP: &str = "x-virtmirror-timestamp";
    pub const NONCE: &str = "x-virtmirror-nonce";
    pub const SIGNATURE: &str = "x-virtmirror-signature";
}
