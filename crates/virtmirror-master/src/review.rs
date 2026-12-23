//! Configuration & security review rules (read-only analysis).

use chrono::Utc;
use std::collections::{BTreeMap, BTreeSet};
use virtmirror_common::{
    ChangeEvent, ChangeKind, Finding, GuestKind, GuestRecord, HostSnapshot, Severity,
};

pub const RULE_VERSION: u32 = 1;

pub fn review_snapshot(
    prev: &[GuestRecord],
    snap: &HostSnapshot,
) -> (Vec<Finding>, Vec<ChangeEvent>) {
    let mut findings = Vec::new();
    let mut changes = Vec::new();

    let prev_map: BTreeMap<String, &GuestRecord> = prev.iter().map(|g| (g.id.clone(), g)).collect();
    let cur_ids: BTreeSet<String> = snap.guests.iter().map(|g| g.id.clone()).collect();

    for g in &snap.guests {
        findings.extend(review_guest(g));

        if let Some(old) = prev_map.get(&g.id) {
            if old.raw_config_hash != g.raw_config_hash {
                changes.push(ChangeEvent {
                    kind: ChangeKind::Changed,
                    guest_id: Some(g.id.clone()),
                    guest_name: Some(g.name.clone()),
                    summary: format!("实例 {} 配置发生变化", g.name),
                    before_hash: Some(old.raw_config_hash.clone()),
                    after_hash: Some(g.raw_config_hash.clone()),
                    diff_json: Some(serde_json::json!({
                        "before_status": old.status.as_str(),
                        "after_status": g.status.as_str(),
                        "before_proxies": old.proxies.len(),
                        "after_proxies": g.proxies.len(),
                        "before_mounts": old.mounts.len(),
                        "after_mounts": g.mounts.len(),
                    })),
                    detected_at: Utc::now(),
                });
            }
            if old.status != g.status {
                changes.push(ChangeEvent {
                    kind: ChangeKind::StatusChanged,
                    guest_id: Some(g.id.clone()),
                    guest_name: Some(g.name.clone()),
                    summary: format!(
                        "实例 {} 状态 {} → {}",
                        g.name,
                        old.status.label_zh(),
                        g.status.label_zh()
                    ),
                    before_hash: Some(old.raw_config_hash.clone()),
                    after_hash: Some(g.raw_config_hash.clone()),
                    diff_json: None,
                    detected_at: Utc::now(),
                });
            }
            // Newly opened exposure
            let old_proxy: BTreeSet<_> = old.proxies.iter().map(|p| p.listen.clone()).collect();
            for p in &g.proxies {
                if !old_proxy.contains(&p.listen) {
                    changes.push(ChangeEvent {
                        kind: ChangeKind::ExposureOpened,
                        guest_id: Some(g.id.clone()),
                        guest_name: Some(g.name.clone()),
                        summary: format!("实例 {} 新开放代理/端口转发 {}", g.name, p.listen),
                        before_hash: None,
                        after_hash: Some(g.raw_config_hash.clone()),
                        diff_json: Some(
                            serde_json::json!({ "listen": p.listen, "connect": p.connect }),
                        ),
                        detected_at: Utc::now(),
                    });
                }
            }
        } else {
            changes.push(ChangeEvent {
                kind: ChangeKind::Created,
                guest_id: Some(g.id.clone()),
                guest_name: Some(g.name.clone()),
                summary: format!("发现新实例 {} ({})", g.name, g.kind.label_zh()),
                before_hash: None,
                after_hash: Some(g.raw_config_hash.clone()),
                diff_json: None,
                detected_at: Utc::now(),
            });
        }
    }

    if snap.inventory_complete {
        for (id, old) in &prev_map {
            if !cur_ids.contains(id) {
                changes.push(ChangeEvent {
                    kind: ChangeKind::Deleted,
                    guest_id: Some(old.id.clone()),
                    guest_name: Some(old.name.clone()),
                    summary: format!("实例 {} 已从清单消失", old.name),
                    before_hash: Some(old.raw_config_hash.clone()),
                    after_hash: None,
                    diff_json: None,
                    detected_at: Utc::now(),
                });
            }
        }
    }

    // Host listening ports that look like guest forwards
    for port in &snap.listening_ports {
        if port.port < 1024 && port.address == "0.0.0.0" || port.address == "::" {
            // informational for low ports on all interfaces
            if matches!(port.port, 22 | 80 | 443) {
                continue;
            }
            findings.push(Finding {
                rule_key: "host.listen_all_interfaces".into(),
                rule_version: RULE_VERSION,
                severity: Severity::Low,
                guest_id: None,
                guest_name: None,
                title: "宿主机对外监听非标准端口".into(),
                detail: format!(
                    "{} {}:{} ({})",
                    port.protocol,
                    port.address,
                    port.port,
                    port.process.as_deref().unwrap_or("未知进程")
                ),
                expected: Some("尽量避免 0.0.0.0 暴露业务端口".into()),
                actual: Some(format!("{}:{}", port.address, port.port)),
                detected_at: Utc::now(),
            });
        }
    }

    (findings, changes)
}

fn review_guest(g: &GuestRecord) -> Vec<Finding> {
    let mut out = Vec::new();

    // Privileged container
    let privileged = g
        .security
        .get("security.privileged")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);
    if privileged {
        out.push(finding(
            g,
            "incus.privileged",
            Severity::Critical,
            "特权容器",
            "实例启用了 security.privileged=true，可接近宿主机 root 权限",
            Some("false".into()),
            Some("true".into()),
        ));
    }

    if g.security
        .get("security.nesting")
        .map(|v| v == "true")
        .unwrap_or(false)
    {
        out.push(finding(
            g,
            "incus.nesting",
            Severity::Medium,
            "允许嵌套容器",
            "security.nesting=true 扩大了攻击面",
            Some("false".into()),
            Some("true".into()),
        ));
    }

    if g.security
        .get("security.syscalls.intercept.mknod")
        .map(|v| v == "true")
        .unwrap_or(false)
    {
        out.push(finding(
            g,
            "incus.syscall_mknod",
            Severity::Medium,
            "拦截 mknod 系统调用",
            "security.syscalls.intercept.mknod=true",
            Some("false".into()),
            Some("true".into()),
        ));
    }

    // Host path mounts
    for m in &g.mounts {
        let sensitive = m.source.starts_with("/etc")
            || m.source.starts_with("/root")
            || m.source == "/"
            || m.source.starts_with("/home")
            || m.source.starts_with("/var/run/docker.sock")
            || m.source.contains("docker.sock");
        if sensitive {
            out.push(finding(
                g,
                "host.path_mount",
                Severity::High,
                "敏感宿主机路径挂载",
                &format!("将 {} 挂载到客户机 {}", m.source, m.path),
                Some("避免挂载宿主机敏感目录".to_string()),
                Some(m.source.clone()),
            ));
        } else if !m.readonly {
            out.push(finding(
                g,
                "host.path_mount_rw",
                Severity::Low,
                "可写宿主机目录挂载",
                &format!("读写挂载 {} → {}", m.source, m.path),
                Some("尽可能只读".to_string()),
                Some("rw".into()),
            ));
        }
    }

    // Device passthrough
    for d in &g.passthrough {
        let sev = if d.device_type.contains("unix-char")
            || d.device_type.contains("unix-block")
            || d.device_type == "gpu"
            || d.device_type == "pci"
        {
            Severity::High
        } else {
            Severity::Medium
        };
        out.push(finding(
            g,
            "device.passthrough",
            sev,
            "设备直通",
            &format!("设备 {} 类型 {} 源 {:?}", d.name, d.device_type, d.source),
            Some("仅在必要时空直通".to_string()),
            Some(d.device_type.clone()),
        ));
    }

    // Proxy / port forward exposure
    for p in &g.proxies {
        let listen = p.listen.to_lowercase();
        let exposed =
            listen.contains("0.0.0.0") || listen.contains("[::]") || listen.starts_with("::");
        let sev = if exposed {
            Severity::High
        } else {
            Severity::Medium
        };
        out.push(finding(
            g,
            "network.proxy_device",
            sev,
            "端口转发 / 代理设备",
            &format!(
                "{} → {} ({})",
                p.listen,
                p.connect,
                p.protocol.as_deref().unwrap_or("?")
            ),
            Some("限制监听地址为内网或 localhost".to_string()),
            Some(p.listen.clone()),
        ));
    }

    // NAT detection note for VMs
    if matches!(g.kind, GuestKind::IncusVmNat) {
        // informational
        out.push(finding(
            g,
            "network.incus_vm_nat",
            Severity::Info,
            "Incus 虚拟机使用 NAT 网络",
            "Agent 根据网卡 nictype / 网络类型判定为 NAT",
            None,
            Some("nat".into()),
        ));
    }

    // Collection failure visibility
    if matches!(
        g.capability,
        virtmirror_common::Capability::CollectionFailed
    ) {
        out.push(finding(
            g,
            "collect.failed",
            Severity::Medium,
            "实例采集失败",
            g.capability_note.as_deref().unwrap_or("采集失败，详情未知"),
            Some("collected".into()),
            Some("collection_failed".into()),
        ));
    }

    out
}

fn finding(
    g: &GuestRecord,
    key: &str,
    severity: Severity,
    title: &str,
    detail: &str,
    expected: Option<String>,
    actual: Option<String>,
) -> Finding {
    Finding {
        rule_key: key.into(),
        rule_version: RULE_VERSION,
        severity,
        guest_id: Some(g.id.clone()),
        guest_name: Some(g.name.clone()),
        title: title.into(),
        detail: detail.into(),
        expected,
        actual,
        detected_at: Utc::now(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use virtmirror_common::*;

    fn sample_guest(privileged: bool) -> GuestRecord {
        let mut security = BTreeMap::new();
        if privileged {
            security.insert("security.privileged".into(), "true".into());
        }
        GuestRecord {
            id: "g1".into(),
            name: "web".into(),
            project: Some("default".into()),
            kind: GuestKind::IncusLxc,
            status: GuestStatus::Running,
            autostart: Some(true),
            architecture: Some("x86_64".into()),
            description: None,
            created_at: None,
            spec: Default::default(),
            usage: Default::default(),
            nics: vec![],
            disks: vec![],
            mounts: vec![HostMount {
                name: "home".into(),
                source: "/etc/shadow".into(),
                path: "/mnt/shadow".into(),
                readonly: true,
            }],
            passthrough: vec![],
            proxies: vec![ProxyDevice {
                name: "http".into(),
                listen: "tcp:0.0.0.0:8080".into(),
                connect: "tcp:127.0.0.1:80".into(),
                protocol: Some("tcp".into()),
            }],
            snapshots: vec![],
            security,
            raw_config_hash: "abc".into(),
            capability: Capability::Collected,
            capability_note: None,
            collected_at: Utc::now(),
        }
    }

    #[test]
    fn detects_privileged_and_exposure() {
        let g = sample_guest(true);
        let findings = review_guest(&g);
        assert!(findings.iter().any(|f| f.rule_key == "incus.privileged"));
        assert!(findings.iter().any(|f| f.rule_key == "host.path_mount"));
        assert!(findings
            .iter()
            .any(|f| f.rule_key == "network.proxy_device"));
    }
}
