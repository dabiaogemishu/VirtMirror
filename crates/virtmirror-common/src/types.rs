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
    /// SHA-256 of canonical guest configs for change detection.
    pub inventory_hash: String,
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
