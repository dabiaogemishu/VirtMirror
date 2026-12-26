use anyhow::Result;
use chrono::Utc;
use std::collections::BTreeMap;
use std::path::Path;
use virtmirror_common::{
    hash_json, sha256_hex, Capability, GuestKind, GuestRecord, GuestStatus, NicInfo, ProxyDevice,
    ResourceSpec,
};

/// Collect QEMU processes that are NOT already represented via libvirt.
/// When fixtures are provided, read fixtures/qemu/processes.txt (one cmdline per line).
pub fn collect_standalone(
    fixtures: Option<&Path>,
    managed: &std::collections::BTreeSet<u32>,
) -> Result<Vec<GuestRecord>> {
    let cmdlines: Vec<String> = if let Some(fx) = fixtures {
        let p = fx.join("qemu/processes.txt");
        if !p.exists() {
            return Ok(vec![]);
        }
        std::fs::read_to_string(p)?
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
            .map(|s| s.to_string())
            .collect()
    } else {
        read_qemu_cmdlines(managed)?
    };

    let mut guests = Vec::new();
    for (idx, cmd) in cmdlines.iter().enumerate() {
        // Skip obvious libvirt-managed (contain guest= or libvirt-)
        if cmd.contains("guest=") || cmd.contains("libvirt-") || cmd.contains("/libvirt/") {
            continue;
        }
        guests.push(parse_cmdline(cmd, idx));
    }
    Ok(guests)
}

fn read_qemu_cmdlines(managed: &std::collections::BTreeSet<u32>) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let proc = std::fs::read_dir("/proc")?;
    for ent in proc.flatten() {
        let name = ent.file_name();
        let name = name.to_string_lossy();
        if !name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if name.parse::<u32>().is_ok_and(|pid| managed.contains(&pid)) {
            continue;
        }
        // Avoid reading the argument vector of every unrelated process.
        if let Ok(exe) = std::fs::read_link(ent.path().join("exe")) {
            let name = exe.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !name.starts_with("qemu") && !name.contains("softmmu") {
                continue;
            }
        }
        let cmdline_path = ent.path().join("cmdline");
        let Ok(raw) = std::fs::read(&cmdline_path) else {
            continue;
        };
        let text = String::from_utf8_lossy(&raw);
        let parts: Vec<&str> = text.split('\0').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() {
            continue;
        }
        let bin = parts[0];
        // Only real hypervisor binaries. Exclude qemu-ga, qemu-img, qemu-storage-daemon, etc.
        let base = std::path::Path::new(bin)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(bin);
        let is_hypervisor =
            base.starts_with("qemu-system") || base == "qemu-kvm" || base.ends_with("-softmmu");
        if !is_hypervisor {
            continue;
        }
        out.push(parts.join(" "));
    }
    Ok(out)
}

pub(super) fn parse_cmdline(cmd: &str, idx: usize) -> GuestRecord {
    let uuid = extract_arg(cmd, "-uuid")
        .and_then(|value| uuid::Uuid::parse_str(&value).ok())
        .filter(|u| !u.is_nil());
    let name = extract_arg(cmd, "-name")
        .map(|s| s.split(',').next().unwrap_or(&s).to_string())
        .unwrap_or_else(|| format!("qemu-{idx}"));
    let smp = extract_arg(cmd, "-smp").and_then(|s| {
        s.split(',')
            .next()
            .and_then(|n| n.trim_start_matches("cpus=").parse().ok())
            .or_else(|| s.parse().ok())
    });
    let memory_bytes = extract_arg(cmd, "-m").and_then(|s| {
        let s = s.split(',').next()?.to_string();
        parse_mem(&s)
    });

    let mut nics = Vec::new();
    if let Some(mac) = extract_mac(cmd) {
        nics.push(NicInfo {
            name: extract_ifname(cmd).unwrap_or_else(|| "nic0".into()),
            nictype: Some("qemu".into()),
            network: None,
            network_type: None,
            ipv4: vec![],
            ipv6: vec![],
            mac: Some(mac),
        });
    }

    let mut proxies = Vec::new();
    // hostfwd=tcp::8080-:80  → listen tcp::8080, connect :80
    for piece in cmd.split("hostfwd=").skip(1) {
        let spec = piece
            .split(&[',', ' ', '\'', '"'][..])
            .next()
            .unwrap_or("")
            .trim();
        if spec.is_empty() {
            continue;
        }
        let (listen, connect) = spec.split_once('-').unwrap_or((spec, ""));
        proxies.push(ProxyDevice {
            name: "hostfwd".into(),
            listen: listen.to_string(),
            connect: connect.to_string(),
            protocol: Some("tcp".into()),
        });
    }

    let raw_config_hash =
        hash_json(&serde_json::json!({ "cmdline_sha": sha256_hex(cmd.as_bytes()) }));

    GuestRecord {
        id: uuid
            .map(|u| format!("qemu:uuid:{u}"))
            .unwrap_or_else(|| format!("qemu:{name}")),
        name,
        project: None,
        kind: GuestKind::QemuStandalone,
        status: GuestStatus::Running,
        autostart: None,
        architecture: None,
        description: Some("由 QEMU 进程命令行解析（无 libvirt）".into()),
        created_at: None,
        spec: ResourceSpec {
            cpu: smp,
            memory_bytes,
            disk_bytes: None,
        },
        usage: Default::default(),
        nics,
        disks: vec![],
        mounts: vec![],
        passthrough: vec![],
        proxies,
        snapshots: vec![],
        security: BTreeMap::new(),
        raw_config_hash,
        capability: Capability::Collected,
        capability_note: Some("QEMU 命令行解析；客户机内部未采集".into()),
        collected_at: Utc::now(),
        rx_bytes: None,
        tx_bytes: None,
    }
}

fn extract_mac(cmd: &str) -> Option<String> {
    for part in cmd.split([',', ' ']) {
        if let Some(v) = part.strip_prefix("mac=") {
            if v.contains(':') {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn extract_ifname(cmd: &str) -> Option<String> {
    for part in cmd.split([',', ' ']) {
        if let Some(v) = part.strip_prefix("ifname=") {
            return Some(v.to_string());
        }
    }
    None
}

fn extract_arg(cmd: &str, flag: &str) -> Option<String> {
    let parts: Vec<&str> = cmd.split_whitespace().collect();
    for i in 0..parts.len() {
        if parts[i] == flag {
            return parts.get(i + 1).map(|s| s.to_string());
        }
        if let Some(rest) = parts[i].strip_prefix(&format!("{flag}=")) {
            return Some(rest.to_string());
        }
    }
    None
}

fn parse_mem(s: &str) -> Option<u64> {
    let s = s.trim().to_uppercase();
    if let Some(n) = s.strip_suffix('G') {
        return n.parse::<u64>().ok().map(|v| v << 30);
    }
    if let Some(n) = s.strip_suffix('M') {
        return n.parse::<u64>().ok().map(|v| v << 20);
    }
    // bare number = MiB in qemu -m
    s.parse::<u64>().ok().map(|v| v << 20)
}
