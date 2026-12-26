//! Local, read-only CloudShlii inventory. Never follow a PID supplied by metadata
//! until its systemd unit, executable and namespace have been checked.
use anyhow::{ensure, Result};
use serde_json::Value;
use std::{collections::BTreeSet, fs, path::Path};
use virtmirror_common::{GuestRecord, GuestStatus, NicInfo};

const LAYOUTS: [(&str, &str, &str, &str); 2] = [
    (
        "/var/lib/cloudshlii-pppoe-vms/instances",
        "/run/cloudshlii-pppoe-vms",
        "cloudshlii-pppoe-vm-v1",
        "cloudshlii-vps-vm@",
    ),
    (
        "/var/lib/cloudshlii-krkt-agent/storage/instances",
        "/run/cloudshlii-krkt-agent/vms",
        "cloudshlii-krkt-vm-v1",
        "cloudshlii-krkt-vm@",
    ),
];

fn metadata(path: &Path) -> Result<Value> {
    let info = fs::symlink_metadata(path)?;
    ensure!(info.is_file() && info.len() <= 65536, "无效元数据");
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}
fn field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.as_object()
        .and_then(|obj| obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)))
        .and_then(|(_, v)| v.as_str())
        .unwrap_or("")
}
fn slot_ok(slot: &str, krkt: bool) -> bool {
    if krkt {
        return slot.strip_prefix("krkt-").is_some_and(|s| {
            s.len() == 32
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        });
    }
    let Some((wan, n)) = slot.strip_prefix("wan").and_then(|v| v.split_once('-')) else {
        return false;
    };
    wan.len() == 1
        && matches!(wan.as_bytes()[0], b'1'..=b'8')
        && n.parse::<u8>()
            .is_ok_and(|v| (1..=32).contains(&v) && v.to_string() == n)
}

pub fn enumerate(guests: &mut Vec<GuestRecord>, errors: &mut Vec<String>) -> BTreeSet<u32> {
    let mut managed = BTreeSet::new();
    for (inventory, run, owner, unit) in LAYOUTS {
        let entries = match fs::read_dir(inventory) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                errors.push(format!("{owner} 清单不可读"));
                continue;
            }
        };
        for entry in entries {
            let Ok(entry) = entry else {
                errors.push(format!("{owner} 清单不完整"));
                continue;
            };
            let slot = entry.file_name().to_string_lossy().into_owned();
            if !slot_ok(&slot, owner.contains("krkt")) {
                continue;
            }
            let result = (|| -> Result<GuestRecord> {
                ensure!(entry.file_type()?.is_dir(), "槽位目录无效");
                let file = entry.path().join("owner.json");
                let meta = metadata(&file)?;
                let runtime = field(&meta, "PanelRuntimeID");
                let runtime = if runtime.is_empty() {
                    field(&meta, "panel_runtime_id")
                } else {
                    runtime
                };
                ensure!(
                    field(&meta, "owner") == owner
                        && field(&meta, "id") == slot
                        && (8..=128).contains(&runtime.len())
                        && runtime
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')),
                    "身份不一致"
                );
                let state_file = Path::new(run).join(&slot).join("status.json");
                let state = metadata(&state_file)?;
                ensure!(
                    field(&state, "owner") == owner
                        && field(&state, "id") == slot
                        && field(&state, "panel_runtime_id") == runtime,
                    "运行标识不一致"
                );
                let mut g = super::qemu::parse_cmdline(&format!("qemu -name {runtime}"), 0);
                g.id = format!("dedicated:{owner}:{runtime}");
                g.description = Some(format!("{owner} · {slot}"));
                if field(&state, "state") == "stopped" {
                    g.status = GuestStatus::Stopped;
                    return Ok(g);
                }
                ensure!(
                    field(&state, "state") == "running"
                        && state
                            .get("kvm")
                            .or_else(|| state.get("KVM"))
                            .and_then(Value::as_bool)
                            == Some(true),
                    "运行状态不明"
                );
                let pid = u32::try_from(state["qemu_pid"].as_u64().unwrap_or_default())?;
                ensure!(pid > 1, "PID 无效");
                let proc = format!("/proc/{pid}");
                let group = fs::read_to_string(format!("{proc}/cgroup"))?;
                let rel = group.trim().strip_prefix("0::/").unwrap_or("");
                let service = format!("{unit}{slot}.service");
                ensure!(
                    !rel.contains("..")
                        && !rel.contains('\n')
                        && !rel.starts_with('/')
                        && rel.rsplit('/').next() == Some(service.as_str()),
                    "cgroup 不匹配"
                );
                let exe = fs::read_link(format!("{proc}/exe"))?;
                ensure!(
                    exe.file_name()
                        .is_some_and(|s| s.to_string_lossy().starts_with("qemu")),
                    "进程不匹配"
                );
                managed.insert(pid);
                g.usage.init_pid = Some(pid);
                let ns = fs::read_link(format!("{proc}/ns/net"))?;
                ensure!(ns != fs::read_link("/proc/self/ns/net")?, "未隔离网络空间");
                let dev = fs::read_to_string(format!("{proc}/net/dev"))?;
                let cols = dev
                    .lines()
                    .find_map(|l| l.trim().strip_prefix("cv-tap:"))
                    .unwrap_or("")
                    .split_whitespace()
                    .collect::<Vec<_>>();
                ensure!(cols.len() >= 16, "缺少 cv-tap");
                g.rx_bytes = Some(cols[8].parse()?);
                g.tx_bytes = Some(cols[0].parse()?);
                g.usage.packets = [cols[9].parse().ok(), cols[1].parse().ok()];
                let base = Path::new("/sys/fs/cgroup").join(rel);
                g.usage.memory_bytes = fs::read_to_string(base.join("memory.current"))
                    .ok()
                    .and_then(|v| v.trim().parse().ok());
                g.usage.cpu_ns = fs::read_to_string(base.join("cpu.stat"))
                    .ok()
                    .and_then(|s| {
                        s.lines()
                            .find_map(|l| l.strip_prefix("usage_usec ")?.parse::<u64>().ok())
                    })
                    .and_then(|v| v.checked_mul(1000));
                let mut nic = NicInfo {
                    name: "cv-tap".into(),
                    ..Default::default()
                };
                if field(&state, "network") == "online" {
                    if let Ok(ip) = field(&state, "public")
                        .split('/')
                        .next()
                        .unwrap_or("")
                        .parse::<std::net::IpAddr>()
                    {
                        if ip.is_ipv4() {
                            nic.ipv4.push(ip.to_string());
                        } else {
                            nic.ipv6.push(ip.to_string());
                        }
                    }
                }
                g.nics.push(nic);
                g.capability_note = Some("私有网络空间，只读 cv-tap 和 cgroup 计数。".into());
                ensure!(
                    metadata(&state_file)? == state
                        && metadata(&file)? == meta
                        && fs::read_to_string(format!("{proc}/cgroup"))? == group
                        && fs::read_link(format!("{proc}/ns/net"))? == ns,
                    "采集期间实例变化"
                );
                Ok(g)
            })();
            match result {
                Ok(g) => guests.push(g),
                Err(e) => errors.push(format!("{slot}: {e}")),
            }
        }
    }
    managed
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_only_known_inventory_slots() {
        assert!(slot_ok("wan8-32", false));
        assert!(!slot_ok("wan2-33", false));
        assert!(!slot_ok("wan1-01", false));
        assert!(slot_ok("krkt-00112233445566778899aabbccddeeff", true));
        assert!(!slot_ok("../wan1-1", false));
    }
}
