use anyhow::{Context, Result};
use chrono::Utc;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;
use virtmirror_common::{
    hash_json, Capability, DevicePassthrough, DiskInfo, GuestKind, GuestRecord, GuestStatus,
    HostMount, NicInfo, ProxyDevice, ResourceSpec, SnapshotInfo,
};

pub fn collect(fixtures: Option<&Path>) -> Result<Vec<GuestRecord>> {
    let list_json = if let Some(fx) = fixtures {
        let p = fx.join("incus/list.json");
        std::fs::read_to_string(&p).with_context(|| format!("读取夹具 {}", p.display()))?
    } else {
        let out = super::helper("incus")
            .args(["list", "--all-projects", "--format", "json"])
            .output()
            .context("执行 incus list")?;
        if !out.status.success() {
            anyhow::bail!("incus list 失败: {}", String::from_utf8_lossy(&out.stderr));
        }
        String::from_utf8(out.stdout)?
    };

    let instances: Vec<Value> = serde_json::from_str(&list_json)?;
    let mut guests = Vec::new();

    // Preload networks for NAT detection
    let mut networks = BTreeMap::new();
    for item in &instances {
        let project = item["project"].as_str().unwrap_or("default");
        if networks.len() < 12 && !networks.contains_key(project) {
            networks.insert(project.to_owned(), load_networks(fixtures, project));
        }
    }
    let empty = BTreeMap::new();

    for inst in instances {
        let net = networks
            .get(inst["project"].as_str().unwrap_or("default"))
            .unwrap_or(&empty);
        match parse_instance(&inst, net, fixtures) {
            Ok(g) => guests.push(g),
            Err(e) => {
                let name = inst
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("?")
                    .to_string();
                let project = inst
                    .get("project")
                    .and_then(|v| v.as_str())
                    .unwrap_or("default");
                guests.push(GuestRecord {
                    id: format!("incus:{project}:{name}"),
                    name: name.clone(),
                    project: Some(project.into()),
                    kind: GuestKind::Unknown,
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

type Networks = BTreeMap<String, (String, bool)>;
fn load_networks(fixtures: Option<&Path>, project: &str) -> Networks {
    use std::{
        sync::{Mutex, OnceLock},
        time::{Duration, Instant},
    };
    static CACHE: OnceLock<Mutex<BTreeMap<String, (Instant, Networks)>>> = OnceLock::new();
    if fixtures.is_some() {
        return query_networks(fixtures, project);
    }
    let cache = CACHE.get_or_init(Default::default);
    {
        let mut map = cache.lock().unwrap();
        map.retain(|_, (at, _)| at.elapsed() < Duration::from_secs(600));
        if let Some((_, nets)) = map.get(project) {
            return nets.clone();
        }
    }
    let nets = query_networks(None, project);
    let mut map = cache.lock().unwrap();
    if map.len() < 12 {
        map.insert(project.to_owned(), (Instant::now(), nets.clone()));
    }
    nets
}
fn query_networks(fixtures: Option<&Path>, project: &str) -> Networks {
    let mut map = BTreeMap::new();
    let raw = if let Some(fx) = fixtures {
        std::fs::read_to_string(fx.join("incus/networks.json")).ok()
    } else {
        super::helper("incus")
            .args(["network", "list", "--format", "json", "--project", project])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
    };
    if let Some(raw) = raw {
        if let Ok(arr) = serde_json::from_str::<Vec<Value>>(&raw) {
            for n in arr {
                if let (Some(name), Some(ntype)) = (
                    n.get("name").and_then(|v| v.as_str()),
                    n.get("type").and_then(|v| v.as_str()),
                ) {
                    let nat = ["ipv4.nat", "ipv6.nat"].iter().any(|k| {
                        let v = &n["config"][*k];
                        v.as_bool() == Some(true) || matches!(v.as_str(), Some("true" | "1"))
                    });
                    map.insert(name.to_string(), (ntype.to_string(), nat));
                }
            }
        }
    }
    map
}

fn parse_instance(
    inst: &Value,
    networks: &BTreeMap<String, (String, bool)>,
    _fixtures: Option<&Path>,
) -> Result<GuestRecord> {
    let name = inst
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("unnamed")
        .to_string();
    let project = inst
        .get("project")
        .and_then(|v| v.as_str())
        .unwrap_or("default")
        .to_string();
    let itype = inst
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("container");
    let status_str = inst
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("Unknown");
    let status = match status_str.to_lowercase().as_str() {
        "running" => GuestStatus::Running,
        "stopped" => GuestStatus::Stopped,
        "frozen" => GuestStatus::Frozen,
        "error" => GuestStatus::Error,
        _ => GuestStatus::Unknown,
    };

    let config = inst
        .get("expanded_config")
        .or_else(|| inst.get("config"))
        .cloned()
        .unwrap_or(Value::Object(Default::default()));
    let devices = inst
        .get("expanded_devices")
        .or_else(|| inst.get("devices"))
        .cloned()
        .unwrap_or(Value::Object(Default::default()));

    let mut security = BTreeMap::new();
    if let Some(obj) = config.as_object() {
        for (k, v) in obj {
            if k.starts_with("security.") || k == "volatile.apply_template" {
                if let Some(s) = v.as_str() {
                    security.insert(k.clone(), s.to_string());
                }
            }
        }
    }

    let mut nics = Vec::new();
    let mut rx_bytes = 0u64;
    let mut tx_bytes = 0u64;
    let mut saw_counters = false;
    let mut disks = Vec::new();
    let mut mounts = Vec::new();
    let mut passthrough = Vec::new();
    let mut proxies = Vec::new();
    let mut usage = virtmirror_common::ResourceUsage {
        init_pid: inst
            .pointer("/state/pid")
            .and_then(Value::as_u64)
            .and_then(|pid| u32::try_from(pid).ok())
            .filter(|pid| *pid > 1),
        cpu_ns: inst.pointer("/state/cpu/usage").and_then(Value::as_u64),
        memory_bytes: inst.pointer("/state/memory/usage").and_then(Value::as_u64),
        ..Default::default()
    };
    let mut is_nat = false;

    if let Some(obj) = devices.as_object() {
        for (dev_name, dev) in obj {
            let dtype = dev.get("type").and_then(|v| v.as_str()).unwrap_or("");
            match dtype {
                "nic" => {
                    let nictype = dev
                        .get("nictype")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    let network = dev
                        .get("network")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    let managed = network.as_ref().and_then(|n| networks.get(n));
                    let network_type = managed.map(|(kind, _)| kind.clone());
                    is_nat |= nictype.as_deref() == Some("nat")
                        || managed.is_some_and(|(kind, nat)| *nat || kind == "nat");

                    let mut ipv4 = Vec::new();
                    let mut ipv6 = Vec::new();
                    if let Some(state) = inst.get("state").and_then(|s| s.get("network")) {
                        if let Some(iface) = state.get(dev_name) {
                            if let Some(addrs) = iface.get("addresses").and_then(|a| a.as_array()) {
                                for a in addrs {
                                    let family =
                                        a.get("family").and_then(|v| v.as_str()).unwrap_or("");
                                    let addr =
                                        a.get("address").and_then(|v| v.as_str()).unwrap_or("");
                                    if family == "inet" {
                                        ipv4.push(addr.to_string());
                                    } else if family == "inet6" {
                                        ipv6.push(addr.to_string());
                                    }
                                }
                            }
                            if let Some(counters) = iface.get("counters") {
                                for (idx, key) in
                                    ["packets_received", "packets_sent"].iter().enumerate()
                                {
                                    if let Some(n) = counters[*key].as_u64() {
                                        usage.packets[idx] =
                                            Some(usage.packets[idx].unwrap_or(0).saturating_add(n));
                                    }
                                }
                                if let Some(v) =
                                    counters.get("bytes_received").and_then(|x| x.as_u64())
                                {
                                    rx_bytes = rx_bytes.saturating_add(v);
                                    saw_counters = true;
                                }
                                if let Some(v) = counters.get("bytes_sent").and_then(|x| x.as_u64())
                                {
                                    tx_bytes = tx_bytes.saturating_add(v);
                                    saw_counters = true;
                                }
                            }
                        }
                    }
                    nics.push(NicInfo {
                        name: dev_name.clone(),
                        nictype,
                        network,
                        network_type,
                        ipv4,
                        ipv6,
                        mac: dev
                            .get("hwaddr")
                            .and_then(Value::as_str)
                            .or_else(|| {
                                config
                                    .get(format!("volatile.{dev_name}.hwaddr"))
                                    .and_then(Value::as_str)
                            })
                            .or_else(|| {
                                inst["state"]["network"][dev_name.as_str()]["hwaddr"].as_str()
                            })
                            .map(str::to_owned),
                    });
                }
                "disk" => {
                    let source: Option<String> = dev
                        .get("source")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    let path = dev.get("path").and_then(|v| v.as_str()).unwrap_or("");
                    let pool: Option<String> = dev
                        .get("pool")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    // Host path mount if source looks like absolute path and pool is absent
                    if let Some(ref src) = source {
                        if src.starts_with('/') && pool.is_none() && path != "/" && !path.is_empty()
                        {
                            let readonly = dev
                                .get("readonly")
                                .and_then(|v| v.as_str())
                                .map(|s| s == "true")
                                .unwrap_or(false);
                            mounts.push(HostMount {
                                name: dev_name.clone(),
                                source: src.clone(),
                                path: path.into(),
                                readonly,
                            });
                        }
                    }
                    disks.push(DiskInfo {
                        name: dev_name.clone(),
                        source,
                        size_bytes: None,
                        pool,
                    });
                }
                "proxy" => {
                    proxies.push(ProxyDevice {
                        name: dev_name.clone(),
                        listen: dev
                            .get("listen")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .into(),
                        connect: dev
                            .get("connect")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .into(),
                        protocol: None,
                    });
                }
                "unix-char" | "unix-block" | "gpu" | "pci" | "usb" => {
                    passthrough.push(DevicePassthrough {
                        name: dev_name.clone(),
                        device_type: dtype.into(),
                        source: dev.get("source").and_then(|v| v.as_str()).map(|s| s.into()),
                        path: dev.get("path").and_then(|v| v.as_str()).map(|s| s.into()),
                    });
                }
                _ => {}
            }
        }
    }

    let kind = if itype == "container" {
        GuestKind::IncusLxc
    } else if itype == "virtual-machine" {
        if is_nat {
            GuestKind::IncusVmNat
        } else {
            GuestKind::IncusVmOther
        }
    } else {
        GuestKind::Unknown
    };

    let cpu = config
        .get("limits.cpu")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse().ok());
    let memory_bytes = config
        .get("limits.memory")
        .and_then(|v| v.as_str())
        .and_then(parse_size);

    let autostart = config
        .get("boot.autostart")
        .and_then(|v| v.as_str())
        .map(|s| s == "true");

    let snapshots = inst
        .get("snapshots")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|s| {
                    Some(SnapshotInfo {
                        name: s.get("name")?.as_str()?.to_string(),
                        created_at: None,
                        stateful: s.get("stateful").and_then(|v| v.as_bool()).unwrap_or(false),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let canon = serde_json::json!({
        "name": name,
        "project": project,
        "type": itype,
        "config": config,
        "devices": devices,
    });
    let raw_config_hash = hash_json(&canon);

    Ok(GuestRecord {
        id: format!("incus:{project}:{name}"),
        name,
        project: Some(project),
        kind,
        status,
        autostart,
        architecture: inst
            .get("architecture")
            .and_then(|v| v.as_str())
            .map(|s| s.into()),
        description: inst
            .get("description")
            .and_then(|v| v.as_str())
            .map(|s| s.into()),
        created_at: None,
        spec: ResourceSpec {
            cpu,
            memory_bytes,
            disk_bytes: None,
        },
        usage,
        nics,
        disks,
        mounts,
        passthrough,
        proxies,
        snapshots,
        security,
        raw_config_hash,
        capability: Capability::Collected,
        capability_note: None,
        collected_at: Utc::now(),
        rx_bytes: saw_counters.then_some(rx_bytes),
        tx_bytes: saw_counters.then_some(tx_bytes),
    })
}

fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim().to_uppercase();
    let mult = if s.ends_with("GIB") || s.ends_with('G') {
        1u64 << 30
    } else if s.ends_with("MIB") || s.ends_with('M') {
        1u64 << 20
    } else if s.ends_with("KIB") || s.ends_with('K') {
        1u64 << 10
    } else {
        1
    };
    let num: String = s
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let n: f64 = num.parse().ok()?;
    Some((n * mult as f64) as u64)
}
