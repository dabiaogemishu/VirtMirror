mod dedicated;
mod host;
mod incus;
mod libvirt;
mod metrics;
pub(crate) mod processes;
mod qemu;
mod traffic;

use anyhow::Result;
use chrono::Utc;
use std::path::Path;
use virtmirror_common::{
    hash_json, stable_inventory_hash, AgentCapabilities, HostSnapshot, AGENT_VERSION,
};

/// Bound external helpers; coreutils timeout is available on supported Linux hosts.
fn helper(program: &str) -> std::process::Command {
    let mut command = std::process::Command::new("timeout");
    command.args(["-k", "2", "15", program]);
    command
}

pub fn detect_capabilities() -> AgentCapabilities {
    AgentCapabilities {
        has_incus: which("incus") || Path::new("/var/lib/incus").exists(),
        has_libvirt: which("virsh") || Path::new("/var/run/libvirt").exists(),
        has_qemu: which("qemu-system-x86_64")
            || which("qemu-kvm")
            || Path::new("/usr/bin/qemu-system-x86_64").exists(),
    }
}

fn which(bin: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| {
            std::env::split_paths(&p).any(|dir| {
                let cand = dir.join(bin);
                cand.is_file()
            })
        })
        .unwrap_or(false)
}

pub fn collect_host(fixtures: Option<&Path>) -> Result<HostSnapshot> {
    let caps = if fixtures.is_some() {
        AgentCapabilities {
            has_incus: true,
            has_libvirt: true,
            has_qemu: true,
        }
    } else {
        detect_capabilities()
    };

    let mut guests = Vec::new();
    let mut inventory_errors = Vec::new();
    if fixtures.is_none() && !which("timeout") {
        anyhow::bail!("缺少 coreutils timeout，无法安全限制外部采集时长");
    }
    let mut inventory_complete = true;

    if caps.has_incus {
        match incus::collect(fixtures) {
            Ok(list) => guests.extend(list),
            Err(e) => {
                inventory_errors.push(format!("incus: {e:#}"));
                inventory_complete = false;
            }
        }
    }

    if caps.has_libvirt {
        match libvirt::collect(fixtures) {
            Ok(list) => guests.extend(list),
            Err(e) => {
                inventory_errors.push(format!("libvirt: {e:#}"));
                inventory_complete = false;
            }
        }
    }

    let dedicated = if fixtures.is_none() {
        dedicated::enumerate(&mut guests, &mut inventory_errors)
    } else {
        Default::default()
    };
    // Standalone QEMU processes not managed by libvirt
    match qemu::collect_standalone(fixtures, &dedicated) {
        Ok(list) => guests.extend(list),
        Err(e) => inventory_errors.push(format!("qemu-standalone: {e:#}")),
    }

    let mut identities = std::collections::BTreeSet::new();
    let duplicates: std::collections::BTreeSet<_> = guests
        .iter()
        .filter(|g| !identities.insert(g.id.clone()))
        .map(|g| g.id.clone())
        .collect();
    if !duplicates.is_empty() {
        inventory_errors.push(format!(
            "实例身份冲突，已跳过 {} 个重复 ID",
            duplicates.len()
        ));
        guests.retain(|g| !duplicates.contains(&g.id));
    }
    inventory_complete &=
        inventory_errors.is_empty() && guests.iter().all(|g| g.capability.as_str() == "collected");
    let listening_ports = host::listening_ports().unwrap_or_else(|e| {
        inventory_errors.push(format!("ports: {e:#}"));
        Vec::new()
    });
    let (udp_ephemeral_low, udp_ephemeral_high) = host::udp_ephemeral_range();
    let firewall_rules = host::firewall_rules(fixtures).unwrap_or_else(|e| {
        inventory_errors.push(format!("firewall: {e:#}"));
        Vec::new()
    });
    let mut traffic = traffic::collect_traffic(&mut guests, fixtures);
    processes::attach_processes(&guests, &mut traffic, fixtures);

    let hostname = std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".into());

    // inventory_hash is filled after the snapshot is assembled.
    let traffic_hash = hash_json(&serde_json::json!({
        "complete": inventory_complete,
        "errors": inventory_errors,
        "truncated": traffic.truncated,
        "host_note": traffic.host_process_note,
        "guests": traffic.guests.iter().map(|g| serde_json::json!({
            "id": g.guest_id,
            "n": g.connection_total,
            "coverage": (&g.traffic_capability, &g.process_capability, &g.traffic_note, g.truncated),
            "syn": g.syn,
            "src": g.source_ips.iter().map(|i| &i.ip).collect::<Vec<_>>(),
            "dst": g.dest_ips.iter().map(|i| &i.ip).collect::<Vec<_>>(),
            "flows": g.flows.iter().map(|f| (&f.direction, &f.protocol, &f.remote_ip, f.remote_port, f.local_port, &f.translated, &f.state)).collect::<Vec<_>>(),
            "proc": g.processes.iter().map(|p| (&p.name, p.pid, &p.flags)).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "host_proc": traffic.host_processes.iter().map(|p| (&p.name, p.pid, &p.flags)).collect::<Vec<_>>(),
        "conntrack": traffic.conntrack_available,
    }));

    // If we expected incus but got errors and no guests from anywhere, incomplete
    if caps.has_incus && guests.is_empty() && !inventory_errors.is_empty() {
        inventory_complete = false;
    }

    let mut snap = HostSnapshot {
        hostname,
        collected_at: Utc::now(),
        agent_version: AGENT_VERSION.to_string(),
        has_incus: caps.has_incus,
        has_libvirt: caps.has_libvirt,
        has_qemu: caps.has_qemu,
        guests,
        listening_ports,
        firewall_rules,
        inventory_complete,
        inventory_errors,
        inventory_hash: String::new(),
        traffic_hash,
        traffic,
        udp_ephemeral_low: Some(udp_ephemeral_low),
        udp_ephemeral_high: Some(udp_ephemeral_high),
    };
    snap.inventory_hash = stable_inventory_hash(&snap);
    Ok(snap)
}
