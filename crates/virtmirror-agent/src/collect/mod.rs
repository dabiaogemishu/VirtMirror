mod host;
mod incus;
mod libvirt;
mod processes;
mod qemu;
mod traffic;

use anyhow::Result;
use chrono::Utc;
use std::path::Path;
use virtmirror_common::{
    hash_json, stable_inventory_hash, AgentCapabilities, HostSnapshot, AGENT_VERSION,
};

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
                // libvirt failure alone doesn't void incus inventory completeness
                // unless we have no other source
            }
        }
    }

    // Standalone QEMU processes not managed by libvirt
    match qemu::collect_standalone(fixtures) {
        Ok(list) => guests.extend(list),
        Err(e) => inventory_errors.push(format!("qemu-standalone: {e:#}")),
    }

    let listening_ports = host::listening_ports().unwrap_or_default();
    let (udp_ephemeral_low, udp_ephemeral_high) = host::udp_ephemeral_range();
    let firewall_rules = host::firewall_rules(fixtures).unwrap_or_default();
    let mut traffic = traffic::collect_traffic(&mut guests, fixtures);
    processes::attach_processes(&guests, &mut traffic, fixtures);

    let hostname = std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".into());

    // inventory_hash is filled after the snapshot is assembled.
    let traffic_hash = hash_json(&serde_json::json!({
        "guests": traffic.guests.iter().map(|g| serde_json::json!({
            "id": g.guest_id,
            "n": g.connection_total,
            "src": g.source_ips.iter().map(|i| &i.ip).collect::<Vec<_>>(),
            "dst": g.dest_ips.iter().map(|i| &i.ip).collect::<Vec<_>>(),
            "flows": g.flows.iter().map(|f| format!("{}:{}:{}:{}", f.direction, f.protocol, f.remote_ip, f.remote_port)).collect::<Vec<_>>(),
            "proc": g.processes.iter().map(|p| format!("{}:{}", p.name, p.pid)).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "host_proc": traffic.host_processes.iter().map(|p| format!("{}:{}", p.name, p.pid)).collect::<Vec<_>>(),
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
