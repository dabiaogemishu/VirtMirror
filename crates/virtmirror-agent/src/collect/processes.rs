//! Read-only host /proc snapshot. No incus exec, no guest agent, bounded rows.

use std::collections::BTreeMap;
use std::path::Path;
use virtmirror_common::{GuestKind, GuestRecord, ProcessHint, TrafficReport};

const MAX_PIDS: usize = 4000;
const MAX_PROC_PER_GUEST: usize = 24;
const MAX_HOST_PROC: usize = 40;

const WATCH_NAMES: &[&str] = &[
    "xmrig",
    "minerd",
    "cpuminer",
    "xmr-stak",
    "ethminer",
    "nbminer",
    "t-rex",
    "lolminer",
    "gminer",
    "phoenixminer",
    "kdevtmpfsi",
    "kinsing",
    "kworkerds",
    "kthreaddi",
    "watchdogs",
    "sysupdate",
    "networkservice",
    "xray",
    "v2ray",
    "v2ray-plugin",
    "sing-box",
    "singbox",
    "mihomo",
    "clash",
    "clash-meta",
    "ss-server",
    "ssserver",
    "ss-local",
    "sslocal",
    "hysteria",
    "hysteria2",
    "trojan",
    "trojan-go",
    "tuic",
    "tuic-server",
    "naive",
    "brook",
    "gost",
    "frps",
    "frpc",
    "nps",
    "npc",
    "cloudflared",
    "ngrok",
    "iodine",
    "dns2tcp",
    "dnscat",
    "masscan",
    "zmap",
    "nmap",
    "unicornscan",
    "hping3",
    "hydra",
    "medusa",
    "ncrack",
    "sqlmap",
    "nikto",
    "slowloris",
    "torsocks",
    "tor",
    "billgates",
    "dbused",
    "pnscan",
];

pub fn attach_processes(
    guests: &[GuestRecord],
    traffic: &mut TrafficReport,
    fixtures: Option<&Path>,
) {
    let (rows, mut partial) = if let Some(fx) = fixtures {
        (read_fixture_processes(fx), false)
    } else {
        scan_proc()
    };

    let mut by_guest: BTreeMap<String, Vec<ProcessHint>> = BTreeMap::new();
    let mut host = Vec::new();
    let mut lxc_by_name: BTreeMap<String, String> = BTreeMap::new();
    for g in guests {
        if g.kind == GuestKind::IncusLxc {
            if let Some(pid) = g.usage.init_pid {
                if let Some(payload) = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
                    .ok()
                    .and_then(|cg| guest_from_cgroup(&cg))
                {
                    lxc_by_name
                        .entry(payload)
                        .and_modify(|id| {
                            if id.as_str() != g.id.as_str() {
                                id.clear();
                            }
                        })
                        .or_insert_with(|| g.id.clone());
                    continue;
                }
            }
            lxc_by_name
                .entry(g.name.clone())
                .and_modify(|id| id.clear())
                .or_insert_with(|| g.id.clone());
        }
    }

    for mut row in rows {
        let mapped = row.guest_id.as_ref().and_then(|hint| {
            guests
                .iter()
                .find(|g| g.kind == GuestKind::IncusLxc && g.id == *hint)
                .map(|g| g.id.clone())
                .or_else(|| lxc_by_name.get(hint).filter(|id| !id.is_empty()).cloned())
        });
        if row.guest_id.is_some() && mapped.is_none() {
            // An unresolved container process must not become a host finding.
            partial = true;
            continue;
        }
        if let Some(gid) = mapped {
            row.guest_id = Some(gid.clone());
            by_guest.entry(gid).or_default().push(row);
            continue;
        }
        if interesting_host(&row) {
            host.push(row);
        }
    }

    for gt in &mut traffic.guests {
        let guest = guests.iter().find(|g| g.id == gt.guest_id);
        match guest.map(|g| g.kind) {
            Some(GuestKind::IncusLxc) => {
                let mut list = by_guest.remove(&gt.guest_id).unwrap_or_default();
                list.retain(interesting);
                let incomplete = partial || list.len() > MAX_PROC_PER_GUEST;
                list.truncate(MAX_PROC_PER_GUEST);
                gt.process_capability = "collected".into();
                gt.process_note = Some(
                    "仅保留名称命中关注名单、可执行文件已删除、或位于临时目录的进程摘要。未进入客户机执行命令。"
                        .into(),
                );
                if incomplete {
                    gt.process_capability = "partial".into();
                    gt.process_note =
                        Some("进程采集受限或存在未归属的容器进程，仅展示可确认的线索。".into());
                }
                gt.processes = list;
            }
            Some(GuestKind::IncusVmNat)
            | Some(GuestKind::IncusVmOther)
            | Some(GuestKind::QemuLibvirt)
            | Some(GuestKind::QemuStandalone) => {
                gt.process_capability = "not_collected".into();
                gt.process_note = Some(
                    "虚拟机客户机进程对宿主机 /proc 不可见。未使用 guest agent，也未执行客户机命令。"
                        .into(),
                );
            }
            _ => {
                gt.process_capability = "not_collected".into();
                gt.process_note = Some("未知实例类型，未采集进程。".into());
            }
        }
    }

    partial |= host.len() > MAX_HOST_PROC;
    host.truncate(MAX_HOST_PROC);
    traffic.host_processes = host;
    traffic.host_process_note = Some(
        "宿主机进程为一次只读 /proc 快照，仅上报关注名单或可疑路径，不是完整进程清单。".into(),
    );
    if partial {
        traffic.host_process_note =
            Some("partial: 进程扫描不完整，无法据此确认风险已恢复。".into());
    }
}

fn interesting(p: &ProcessHint) -> bool {
    if p.flags.iter().any(|f| f == "stratum_cmdline") {
        return true;
    }
    if p.flags.iter().any(|f| f == "deleted_exe" || f == "tmp_exe") {
        return true;
    }
    watched_name(p)
}

fn interesting_host(p: &ProcessHint) -> bool {
    if p.flags.iter().any(|f| f == "stratum_cmdline") {
        return true;
    }
    if p.flags.iter().any(|f| f == "tmp_exe") {
        return true;
    }
    if p.flags.iter().any(|f| f == "deleted_exe")
        && !ordinary_system_exe(p.exe.as_deref())
        && !lxc_runtime_memfd(p.exe.as_deref())
    {
        return true;
    }
    watched_name(p)
}

fn watched_name(p: &ProcessHint) -> bool {
    let name = p.name.to_ascii_lowercase();
    let exe = p
        .exe
        .as_deref()
        .unwrap_or("")
        .trim_end_matches(" (deleted)")
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    WATCH_NAMES.iter().any(|w| name == *w || exe == *w)
}

fn lxc_runtime_memfd(exe: Option<&str>) -> bool {
    let path = exe.unwrap_or("").trim_end_matches(" (deleted)");
    path == "/memfd:liblxc" || path == "memfd:liblxc"
}

pub fn ordinary_system_exe(exe: Option<&str>) -> bool {
    let path = exe.unwrap_or("").trim_end_matches(" (deleted)");
    path.starts_with("/usr/")
        || path.starts_with("/lib/")
        || path.starts_with("/lib64/")
        || path.starts_with("/bin/")
        || path.starts_with("/sbin/")
}

fn scan_proc() -> (Vec<ProcessHint>, bool) {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return (out, true);
    };
    let mut n = 0usize;
    for ent in rd.flatten() {
        let name = ent.file_name();
        let pid_s = name.to_string_lossy();
        if !pid_s.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        n += 1;
        if n > MAX_PIDS {
            break;
        }
        let pid: u32 = match pid_s.parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        if let Some(hint) = read_pid(pid) {
            out.push(hint);
        }
    }
    (out, n > MAX_PIDS)
}

fn read_pid(pid: u32) -> Option<ProcessHint> {
    let base = format!("/proc/{pid}");
    let comm = std::fs::read_to_string(format!("{base}/comm"))
        .ok()?
        .trim()
        .to_string();
    let exe_raw = std::fs::read_link(format!("{base}/exe"))
        .ok()
        .map(|p| p.to_string_lossy().to_string());
    let mut flags = Vec::new();
    if let Some(ref e) = exe_raw {
        if e.ends_with(" (deleted)") {
            flags.push("deleted_exe".into());
        }
        let path = e.trim_end_matches(" (deleted)");
        if path.starts_with("/tmp/")
            || path.starts_with("/var/tmp/")
            || path.starts_with("/dev/shm/")
        {
            flags.push("tmp_exe".into());
        }
    }
    use std::io::Read;
    let cmdline = std::fs::File::open(format!("{base}/cmdline"))
        .ok()
        .and_then(|f| {
            let mut raw = Vec::new();
            f.take(512).read_to_end(&mut raw).ok()?;
            let text = String::from_utf8_lossy(&raw).replace('\0', " ");
            Some(text.chars().take(160).collect::<String>())
        });
    if cmdline
        .as_deref()
        .map(|c| c.contains("stratum+tcp") || c.contains("stratum+ssl") || c.contains("stratum2+"))
        .unwrap_or(false)
    {
        flags.push("stratum_cmdline".into());
    }
    let cgroup = std::fs::read_to_string(format!("{base}/cgroup")).unwrap_or_default();
    let guest_id = guest_from_cgroup(&cgroup);
    Some(ProcessHint {
        pid,
        name: comm,
        exe: exe_raw,
        cmdline: None, // Keep only locally derived indicators, never arguments or tokens.
        guest_id,
        flags,
    })
}

fn guest_from_cgroup(cgroup: &str) -> Option<String> {
    // Common patterns: lxc.payload.NAME  incus/NAME  lxc/NAME
    for line in cgroup.lines() {
        let path = line.rsplit(':').next().unwrap_or(line);
        for part in path.split('/') {
            if let Some(name) = part.strip_prefix("lxc.payload.") {
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            }
        }
        if let Some(idx) = path.find("/lxc.payload.") {
            let rest = &path[idx + "/lxc.payload.".len()..];
            let name = rest.split('/').next().unwrap_or("");
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    None
}

fn read_fixture_processes(fx: &Path) -> Vec<ProcessHint> {
    let p = fx.join("processes/list.txt");
    let Ok(text) = std::fs::read_to_string(p) else {
        return vec![];
    };
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        // pid|name|exe|guest_id|flags
        let cols: Vec<_> = line.split('|').collect();
        if cols.len() < 2 {
            continue;
        }
        out.push(ProcessHint {
            pid: cols[0].parse().unwrap_or(0),
            name: cols[1].into(),
            exe: cols.get(2).filter(|s| !s.is_empty()).map(|s| s.to_string()),
            cmdline: cols.get(2).map(|s| s.to_string()),
            guest_id: cols.get(3).filter(|s| !s.is_empty()).map(|s| s.to_string()),
            flags: cols
                .get(4)
                .map(|s| {
                    s.split(',')
                        .filter(|x| !x.is_empty())
                        .map(|x| x.to_string())
                        .collect()
                })
                .unwrap_or_default(),
        });
    }
    out
}

/// Inspect a single isolated LXC network namespace via procfs. No guest commands.
pub fn focus(guests: &[GuestRecord], id: &str) -> String {
    use std::{
        collections::BTreeSet,
        fs,
        io::{BufRead, BufReader},
    };
    let Some(g) = guests.iter().find(|g| g.id == id) else {
        return "未找到实例".into();
    };
    if g.kind != GuestKind::IncusLxc {
        return "虚拟机内部监听不可见，已刷新宿主机证据。".into();
    }
    let Some(pid) = g.usage.init_pid else {
        return "未取得容器 init PID".into();
    };
    let identity = || -> Option<_> {
        let net = fs::read_link(format!("/proc/{pid}/ns/net")).ok()?;
        if net == fs::read_link("/proc/self/ns/net").ok()? {
            return None;
        }
        let cg = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
        let payload = guest_from_cgroup(&cg)?;
        let project = g.project.as_deref().unwrap_or("default");
        let expected = if project == "default" {
            g.name.clone()
        } else {
            format!("{project}_{}", g.name)
        };
        if payload != expected {
            return None;
        }
        Some((net, cg))
    };
    let Some(before) = identity() else {
        return "无法确认独立网络或容器身份，未读取监听信息".into();
    };
    let mut ports = BTreeSet::new();
    let mut partial = false;
    for name in ["tcp", "tcp6", "udp", "udp6"] {
        let Ok(file) = fs::File::open(format!("/proc/{pid}/net/{name}")) else {
            partial = true;
            continue;
        };
        for (i, line) in BufReader::new(file).lines().skip(1).enumerate() {
            if i >= 1024 || ports.len() >= 64 {
                partial = true;
                break;
            }
            let Ok(line) = line else {
                partial = true;
                break;
            };
            let mut fields = line.split_whitespace();
            let Some((_, hex)) = fields.nth(1).and_then(|x| x.rsplit_once(':')) else {
                continue;
            };
            let state = fields.nth(1);
            if state == Some(if name.starts_with("tcp") { "0A" } else { "07" }) {
                if let Ok(port) = u16::from_str_radix(hex, 16) {
                    ports.insert(format!("{name}/{port}"));
                }
            }
        }
    }
    if identity() != Some(before) {
        return "采集期间容器身份变化，已丢弃结果".into();
    }
    format!(
        "TCP 监听及 UDP 未连接端口{}：{}",
        if partial { "（部分）" } else { "" },
        if ports.is_empty() {
            "未观察到".to_owned()
        } else {
            ports.into_iter().collect::<Vec<_>>().join("，")
        }
    )
}
