use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Unified guest kind across Incus LXC, Incus VM (NAT), and standalone QEMU/KVM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestKind {
    IncusLxc,
    IncusVmNat,
    IncusVmOther,
    QemuLibvirt,
    QemuStandalone,
    Unknown,
}

impl GuestKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IncusLxc => "incus_lxc",
            Self::IncusVmNat => "incus_vm_nat",
            Self::IncusVmOther => "incus_vm_other",
            Self::QemuLibvirt => "qemu_libvirt",
            Self::QemuStandalone => "qemu_standalone",
            Self::Unknown => "unknown",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::IncusLxc => "Incus LXC",
            Self::IncusVmNat => "Incus KVM (NAT)",
            Self::IncusVmOther => "Incus KVM",
            Self::QemuLibvirt => "QEMU/libvirt",
            Self::QemuStandalone => "QEMU 独立",
            Self::Unknown => "未知",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestStatus {
    Running,
    Stopped,
    Frozen,
    Error,
    Unknown,
}

impl GuestStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::Frozen => "frozen",
            Self::Error => "error",
            Self::Unknown => "unknown",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Running => "运行中",
            Self::Stopped => "已停止",
            Self::Frozen => "已冻结",
            Self::Error => "错误",
            Self::Unknown => "未知",
        }
    }
}

/// Per-guest collection capability / freshness flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Collected,
    NotCollected,
    CollectionFailed,
}

impl Capability {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Collected => "collected",
            Self::NotCollected => "not_collected",
            Self::CollectionFailed => "collection_failed",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Collected => "已采集",
            Self::NotCollected => "未采集",
            Self::CollectionFailed => "采集失败",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResourceSpec {
    pub cpu: Option<f64>,
    pub memory_bytes: Option<u64>,
    pub disk_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResourceUsage {
    #[serde(skip)]
    pub cpu_ns: Option<u64>,
    #[serde(skip)]
    pub init_pid: Option<u32>,
    #[serde(skip)]
    pub packets: [Option<u64>; 2],
    #[serde(default)]
    pub rx_mbps: Option<f64>,
    #[serde(default)]
    pub tx_mbps: Option<f64>,
    #[serde(default)]
    pub rx_pps: Option<f64>,
    #[serde(default)]
    pub tx_pps: Option<f64>,
    pub cpu_percent: Option<f64>,
    pub memory_bytes: Option<u64>,
    pub disk_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NicInfo {
    pub name: String,
    pub nictype: Option<String>,
    pub network: Option<String>,
    pub network_type: Option<String>,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub mac: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DiskInfo {
    pub name: String,
    pub source: Option<String>,
    pub size_bytes: Option<u64>,
    pub pool: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DevicePassthrough {
    pub name: String,
    pub device_type: String,
    pub source: Option<String>,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProxyDevice {
    pub name: String,
    pub listen: String,
    pub connect: String,
    pub protocol: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HostMount {
    pub name: String,
    pub source: String,
    pub path: String,
    pub readonly: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SnapshotInfo {
    pub name: String,
    pub created_at: Option<DateTime<Utc>>,
    pub stateful: bool,
}

/// Unified guest inventory record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestRecord {
    pub id: String,
    pub name: String,
    pub project: Option<String>,
    pub kind: GuestKind,
    pub status: GuestStatus,
    pub autostart: Option<bool>,
    pub architecture: Option<String>,
    pub description: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
    pub spec: ResourceSpec,
    pub usage: ResourceUsage,
    pub nics: Vec<NicInfo>,
    pub disks: Vec<DiskInfo>,
    pub mounts: Vec<HostMount>,
    pub passthrough: Vec<DevicePassthrough>,
    pub proxies: Vec<ProxyDevice>,
    pub snapshots: Vec<SnapshotInfo>,
    /// Incus security.* and privileged flags, libvirt security features, etc.
    pub security: BTreeMap<String, String>,
    pub raw_config_hash: String,
    pub capability: Capability,
    pub capability_note: Option<String>,
    pub collected_at: DateTime<Utc>,
    /// Cumulative NIC bytes if the hypervisor exposes cheap counters.
    #[serde(default)]
    pub rx_bytes: Option<u64>,
    #[serde(default)]
    pub tx_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HostListeningPort {
    pub protocol: String,
    pub address: String,
    pub port: u16,
    pub process: Option<String>,
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FirewallRuleSummary {
    pub family: String,
    pub table: String,
    pub chain: String,
    pub handle: Option<String>,
    pub expression: String,
    pub related_guest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostSnapshot {
    pub hostname: String,
    pub collected_at: DateTime<Utc>,
    pub agent_version: String,
    pub has_incus: bool,
    pub has_libvirt: bool,
    pub has_qemu: bool,
    pub guests: Vec<GuestRecord>,
    pub listening_ports: Vec<HostListeningPort>,
    pub firewall_rules: Vec<FirewallRuleSummary>,
    /// True only when the agent believes the guest inventory is complete and trustworthy.
    pub inventory_complete: bool,
    pub inventory_errors: Vec<String>,
    /// SHA-256 of stable configuration only. Excludes timestamps, counters and traffic.
    pub inventory_hash: String,
    /// SHA-256 of bounded traffic/process observations. Used to decide full reports.
    #[serde(default)]
    pub traffic_hash: String,
    /// Infrequent, bounded traffic / process snapshot. Absent on older agents.
    #[serde(default)]
    pub traffic: TrafficReport,
    /// Host `ip_local_port_range` low bound. Absent on older snapshots.
    #[serde(default)]
    pub udp_ephemeral_low: Option<u16>,
    /// Host `ip_local_port_range` high bound. Absent on older snapshots.
    #[serde(default)]
    pub udp_ephemeral_high: Option<u16>,
}

/// Host-level traffic collection result. Never fabricated when observation is impossible.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TrafficReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_batch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focus: Option<(String, String)>,
    pub collected_at: Option<DateTime<Utc>>,
    pub conntrack_available: bool,
    pub conntrack_source: Option<String>,
    pub truncated: bool,
    pub lines_read: u32,
    pub limitation: Option<String>,
    pub guests: Vec<GuestTraffic>,
    #[serde(default)]
    pub host_processes: Vec<ProcessHint>,
    #[serde(default)]
    pub host_process_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GuestTraffic {
    #[serde(default)]
    pub usage: ResourceUsage,
    pub guest_id: String,
    pub guest_name: String,
    pub rx_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
    #[serde(default)]
    pub syn_in: u32,
    #[serde(default)]
    pub syn_out: u32,
    pub connection_total: u32,
    pub tcp: u32,
    pub udp: u32,
    pub established: u32,
    pub syn: u32,
    pub source_ips: Vec<IpObservation>,
    pub dest_ips: Vec<IpObservation>,
    pub flows: Vec<FlowObservation>,
    #[serde(default)]
    pub processes: Vec<ProcessHint>,
    pub traffic_capability: String,
    pub traffic_note: Option<String>,
    pub process_capability: String,
    pub process_note: Option<String>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct IpObservation {
    pub ip: String,
    pub count: u32,
    pub scope: String,
    pub first_seen: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FlowObservation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub translated: Option<(String, u16)>,
    /// inbound | outbound | local
    pub direction: String,
    pub protocol: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub state: String,
    pub count: u32,
    pub bytes: Option<u64>,
    pub first_seen: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProcessHint {
    pub pid: u32,
    pub name: String,
    pub exe: Option<String>,
    pub cmdline: Option<String>,
    pub guest_id: Option<String>,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Info => "信息",
            Self::Low => "低",
            Self::Medium => "中",
            Self::High => "高",
            Self::Critical => "严重",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_key: String,
    pub rule_version: u32,
    pub severity: Severity,
    pub guest_id: Option<String>,
    pub guest_name: Option<String>,
    pub title: String,
    pub detail: String,
    pub expected: Option<String>,
    pub actual: Option<String>,
    pub detected_at: DateTime<Utc>,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub evidence: Option<serde_json::Value>,
}

/// Catalog entry for the deterministic rule engine (served to the UI).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleCatalogEntry {
    pub rule_key: String,
    pub category: String,
    pub category_zh: String,
    pub severity: Severity,
    pub title: String,
    pub explanation: String,
    pub false_positive_note: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Created,
    Deleted,
    Changed,
    StatusChanged,
    ExposureOpened,
}

impl ChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Deleted => "deleted",
            Self::Changed => "changed",
            Self::StatusChanged => "status_changed",
            Self::ExposureOpened => "exposure_opened",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Created => "新增",
            Self::Deleted => "删除",
            Self::Changed => "配置变更",
            Self::StatusChanged => "状态变更",
            Self::ExposureOpened => "新开放暴露",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeEvent {
    pub kind: ChangeKind,
    pub guest_id: Option<String>,
    pub guest_name: Option<String>,
    pub summary: String,
    pub before_hash: Option<String>,
    pub after_hash: Option<String>,
    pub diff_json: Option<serde_json::Value>,
    pub detected_at: DateTime<Utc>,
}
