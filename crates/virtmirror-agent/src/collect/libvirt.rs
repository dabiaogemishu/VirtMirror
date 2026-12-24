use anyhow::{Context, Result};
use chrono::Utc;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use virtmirror_common::{
    hash_json, Capability, DiskInfo, GuestKind, GuestRecord, GuestStatus, NicInfo, ProxyDevice,
    ResourceSpec,
};

pub fn collect(fixtures: Option<&Path>) -> Result<Vec<GuestRecord>> {
    let domains = list_domains(fixtures)?;
    let mut guests = Vec::new();
    for (name, state) in domains {
        match collect_one(&name, &state, fixtures) {
            Ok(g) => guests.push(g),
            Err(e) => {
                guests.push(GuestRecord {
                    id: format!("libvirt:{name}"),
                    name: name.clone(),
                    project: None,
                    kind: GuestKind::QemuLibvirt,
                    status: GuestStatus::Unknown,
                    autostart: None,
                    architecture: None,
                    description: None,
                    created_at: None,
                    spec: Default::default(),
                    usage: Default::default(),
                    nics: vec![],
                    disks: vec![],
                    mounts: vec![],
                    passthrough: vec![],
                    proxies: vec![],
                    snapshots: vec![],
                    security: BTreeMap::new(),
                    raw_config_hash: String::new(),
                    capability: Capability::CollectionFailed,
                    capability_note: Some(format!("{e:#}")),
                    collected_at: Utc::now(),
                    rx_bytes: None,
                    tx_bytes: None,
                });
            }
        }
    }
    Ok(guests)
}

fn list_domains(fixtures: Option<&Path>) -> Result<Vec<(String, String)>> {
    if let Some(fx) = fixtures {
        let p = fx.join("libvirt/domains.txt");
        let text = std::fs::read_to_string(&p).with_context(|| format!("{}", p.display()))?;
        return Ok(text
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
            .filter_map(|l| {
                let mut p = l.splitn(2, '|');
                Some((p.next()?.trim().to_string(), p.next()?.trim().to_string()))
            })
            .collect());
    }
    match list_domains_virsh() {
        Ok(v) if !v.is_empty() => Ok(v),
        Ok(_) | Err(_) => list_domains_from_xml_dir(),
    }
}

fn list_domains_virsh() -> Result<Vec<(String, String)>> {
    let out = Command::new("virsh")
        .args(["-c", "qemu:///system", "list", "--all", "--name"])
        .output()
        .context("virsh list")?;
    if !out.status.success() {
        anyhow::bail!("{}", String::from_utf8_lossy(&out.stderr));
    }
    let names = String::from_utf8(out.stdout)?;
    let mut result = Vec::new();
    for name in names.lines().map(str::trim).filter(|s| !s.is_empty()) {
        let st = Command::new("virsh")
            .args(["-c", "qemu:///system", "domstate", name])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .unwrap_or_else(|| "unknown".into());
        result.push((name.to_string(), st.trim().to_string()));
    }
    Ok(result)
}

fn list_domains_from_xml_dir() -> Result<Vec<(String, String)>> {
    let dir = Path::new("/etc/libvirt/qemu");
    if !dir.is_dir() {
        anyhow::bail!("virsh unavailable and {} missing", dir.display());
    }
    let mut result = Vec::new();
    for ent in std::fs::read_dir(dir)? {
        let ent = ent?;
        let path = ent.path();
        if path.extension().and_then(|s| s.to_str()) != Some("xml") {
            continue;
        }
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string();
        // Best-effort state from pid file / running qemu cmdline
        let state = if std::fs::read_to_string(format!("/var/run/libvirt/qemu/{name}.pid")).is_ok()
        {
            "running".to_string()
        } else {
            "shut off".to_string()
        };
        result.push((name, state));
    }
    Ok(result)
}

fn collect_one(name: &str, state: &str, fixtures: Option<&Path>) -> Result<GuestRecord> {
    let xml = if let Some(fx) = fixtures {
        let p = fx.join(format!("libvirt/{name}.xml"));
        std::fs::read_to_string(&p).with_context(|| format!("{}", p.display()))?
    } else {
        match Command::new("virsh")
            .args(["-c", "qemu:///system", "dumpxml", name])
            .output()
        {
            Ok(out) if out.status.success() => String::from_utf8(out.stdout)?,
            _ => {
                let p = Path::new("/etc/libvirt/qemu").join(format!("{name}.xml"));
                std::fs::read_to_string(&p).with_context(|| format!("read {}", p.display()))?
            }
        }
    };

    let status = match state.to_lowercase().as_str() {
        "running" => GuestStatus::Running,
        "shut off" | "shutoff" => GuestStatus::Stopped,
        "paused" => GuestStatus::Frozen,
        "crashed" => GuestStatus::Error,
        _ => GuestStatus::Unknown,
    };

    let vcpus = extract_tag(&xml, "vcpu").and_then(|s| s.parse().ok());
    let memory_kib: Option<u64> = extract_tag(&xml, "memory").and_then(|s| s.parse().ok());
    let memory_bytes = memory_kib.map(|k| k * 1024);

    let mut nics = Vec::new();
    for iface in split_blocks(&xml, "interface") {
        let nictype = attr_of(&iface, "interface", "type");
        let mac = extract_attr_tag(&iface, "mac", "address");
        let bridge = extract_attr_tag(&iface, "source", "bridge")
            .or_else(|| extract_attr_tag(&iface, "source", "network"));
        let model = extract_attr_tag(&iface, "model", "type");
        let target = extract_attr_tag(&iface, "target", "dev");
        nics.push(NicInfo {
            name: target.or(model).unwrap_or_else(|| "net".into()),
            nictype,
            network: bridge,
            network_type: None,
            ipv4: vec![],
            ipv6: vec![],
            mac,
        });
    }

    let mut disks = Vec::new();
    for disk in split_blocks(&xml, "disk") {
        let device = attr_of(&disk, "disk", "device").unwrap_or_else(|| "disk".into());
        if device != "disk" && device != "lun" {
            continue;
        }
        let source = extract_attr_tag(&disk, "source", "file")
            .or_else(|| extract_attr_tag(&disk, "source", "dev"));
        let target = extract_attr_tag(&disk, "target", "dev").unwrap_or_else(|| "vd?".into());
        disks.push(DiskInfo {
            name: target,
            source,
            size_bytes: None,
            pool: None,
        });
    }

    // Hostdev passthrough
    let mut passthrough = Vec::new();
    for hd in split_blocks(&xml, "hostdev") {
        let mode = attr_of(&hd, "hostdev", "type").unwrap_or_else(|| "hostdev".into());
        passthrough.push(virtmirror_common::DevicePassthrough {
            name: mode.clone(),
            device_type: mode,
            source: None,
            path: None,
        });
    }

    // Look for port forwards in qemu cmdline xmlns or <qemu:commandline>
    let mut proxies = Vec::new();
    if xml.contains("hostfwd=") {
        for part in xml.split("hostfwd=").skip(1) {
            if let Some(rest) = part.split(&['"', ',', ' ', '\''][..]).next() {
                if rest.contains(':') {
                    let (listen, connect) = rest.split_once('-').unwrap_or((rest, ""));
                    proxies.push(ProxyDevice {
                        name: "hostfwd".into(),
                        listen: listen.to_string(),
                        connect: connect.to_string(),
                        protocol: Some("tcp".into()),
                    });
                }
            }
        }
    }

    let mut security = BTreeMap::new();
    if xml.contains("<apparmor") || xml.contains("apparmor") {
        security.insert("apparmor".into(), "present".into());
    }
    if let Some(t) = extract_attr_tag(&xml, "type", "machine") {
        security.insert("machine".into(), t);
    }

    let raw_config_hash =
        hash_json(&serde_json::json!({ "xml_sha": virtmirror_common::sha256_hex(xml.as_bytes()) }));

    let autostart = if fixtures.is_some() {
        None
    } else {
        Command::new("virsh")
            .args(["-c", "qemu:///system", "dominfo", name])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.to_lowercase().contains("autostart:"))
            .and_then(|has| {
                if !has {
                    return None;
                }
                // parse Autostart: enable/disable
                None
            })
    };

    Ok(GuestRecord {
        id: format!("libvirt:{name}"),
        name: name.to_string(),
        project: None,
        kind: GuestKind::QemuLibvirt,
        status,
        autostart,
        architecture: extract_attr_tag(&xml, "type", "arch"),
        description: None,
        created_at: None,
        spec: ResourceSpec {
            cpu: vcpus,
            memory_bytes,
            disk_bytes: None,
        },
        usage: Default::default(),
        nics,
        disks,
        mounts: vec![],
        passthrough,
        proxies,
        snapshots: vec![],
        security,
        raw_config_hash,
        capability: Capability::Collected,
        capability_note: Some("libvirt dumpxml（无客户机内部数据）".into()),
        collected_at: Utc::now(),
        rx_bytes: None,
        tx_bytes: None,
    })
}

fn extract_tag(xml: &str, tag: &str) -> Option<String> {
    let start = format!("<{tag}");
    let open = xml.find(&start)?;
    let after = &xml[open..];
    let gt = after.find('>')?;
    let rest = &after[gt + 1..];
    let close = format!("</{tag}>");
    let end = rest.find(&close)?;
    Some(rest[..end].trim().to_string())
}

fn attr_of(block: &str, tag: &str, attr: &str) -> Option<String> {
    let start = format!("<{tag}");
    let open = block.find(&start)?;
    let after = &block[open..];
    let gt = after.find('>')?;
    let head = &after[..gt];
    let key = format!("{attr}=\"");
    let a = head.find(&key)?;
    let rest = &head[a + key.len()..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn extract_attr_tag(xml: &str, tag: &str, attr: &str) -> Option<String> {
    attr_of(xml, tag, attr)
}

fn split_blocks<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut rest = xml;
    while let Some(i) = rest.find(&open) {
        let slice = &rest[i..];
        if let Some(c) = slice.find(&close) {
            out.push(&slice[..c + close.len()]);
            rest = &slice[c + close.len()..];
        } else if let Some(sc) = slice.find("/>") {
            out.push(&slice[..sc + 2]);
            rest = &slice[sc + 2..];
        } else {
            break;
        }
    }
    out
}
