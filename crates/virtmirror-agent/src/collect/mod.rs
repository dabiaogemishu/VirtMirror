mod host;
mod incus;
mod libvirt;
mod processes;
mod qemu;
mod traffic;

use anyhow::Result;
use chrono::Utc;
use std::path::Path;
use virtmirror_common::{hash_json, AgentCapabilities, HostSnapshot, AGENT_VERSION};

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
    let firewall_rules = host::firewall_rules(fixtures).unwrap_or_default();
    let mut traffic = traffic::collect_traffic(&mut guests, fixtures);
    processes::attach_processes(&guests, &mut traffic, fixtures);

    let hostname = std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".into());

    // Stable configuration hash: no timestamps, byte counters, firewall counters or traffic.
    let hash_input = serde_json::json!({
        "guests": guests.iter().map(|g| serde_json::json!({
            "id": g.id,
            "hash": g.raw_config_hash,
            "status": g.status.as_str(),
        })).collect::<Vec<_>>(),
        "ports": listening_ports.iter().map(|p| format!("{}:{}:{}", p.protocol, p.address, p.port)).collect::<Vec<_>>(),
        "fw": firewall_rules.iter().map(|r| stable_firewall_expr(&r.expression)).collect::<Vec<_>>(),
    });
    let inventory_hash = hash_json(&hash_input);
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

    Ok(HostSnapshot {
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
        inventory_hash,
        traffic_hash,
        traffic,
    })
}

/// Drop nftables/iptables packet and byte counters so rule identity stays stable.
pub fn stable_firewall_expr(expr: &str) -> String {
    let mut out = String::with_capacity(expr.len());
    let mut rest = expr;
    while let Some(idx) = rest.find("counter") {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + "counter".len()..];
        let trimmed = after.trim_start();
        if let Some(stripped) = strip_counter_values(trimmed) {
            rest = stripped;
        } else {
            out.push_str("counter");
            rest = after;
        }
    }
    out.push_str(rest);
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn strip_counter_values(s: &str) -> Option<&str> {
    let mut cur = s;
    if let Some(next) = cur.strip_prefix("packets") {
        cur = next.trim_start();
        cur = skip_number(cur)?;
        cur = cur.trim_start();
    }
    if let Some(next) = cur.strip_prefix("bytes") {
        cur = next.trim_start();
        cur = skip_number(cur)?;
    } else if cur.as_ptr() == s.as_ptr() {
        // bare "counter" with no packets/bytes
        return Some(s);
    }
    Some(cur)
}

fn skip_number(s: &str) -> Option<&str> {
    let n = s.chars().take_while(|c| c.is_ascii_digit()).count();
    if n == 0 {
        None
    } else {
        Some(&s[n..])
    }
}

#[cfg(test)]
mod hash_tests {
    use super::stable_firewall_expr;

    #[test]
    fn strips_nft_counters() {
        let a = stable_firewall_expr("tcp dport 22 counter packets 10 bytes 800 accept");
        let b = stable_firewall_expr("tcp dport 22 counter packets 99 bytes 12000 accept");
        assert_eq!(a, b);
        assert_eq!(a, "tcp dport 22 accept");
    }
}
