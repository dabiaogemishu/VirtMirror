//! Infrequent, read-only traffic snapshot from conntrack / ARP / DHCP leases.
//! No packet capture, no guest exec, bounded output.

use chrono::Utc;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::Path;
use virtmirror_common::{FlowObservation, GuestRecord, GuestTraffic, IpObservation, TrafficReport};

const MAX_CONNTRACK_LINES: usize = 20_000;
const MAX_FLOWS_PER_GUEST: usize = 40;
const MAX_IPS_PER_DIR: usize = 50;

pub fn collect_traffic(guests: &mut [GuestRecord], fixtures: Option<&Path>) -> TrafficReport {
    enrich_guest_addresses(guests, fixtures);
    enrich_nic_counters(guests, fixtures);
    if fixtures.is_none() {
        super::metrics::rates(guests);
    }

    let now = Utc::now();
    let (lines, source, limitation) = read_conntrack(fixtures);
    let conntrack_available = limitation.is_none() && source.is_some();
    let truncated_lines = lines.len() >= MAX_CONNTRACK_LINES;

    let mut ip_owner: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, g) in guests.iter().enumerate() {
        if g.id.starts_with("dedicated:") {
            continue;
        }
        for ip in guest_ips(g) {
            ip_owner.entry(ip).or_default().push(idx);
        }
    }

    // A repeated address across projects is not proof of ownership.
    let local_sets: Vec<_> = guests.iter().map(guest_ip_set).collect();
    for ids in ip_owner.values_mut() {
        ids.sort_unstable();
        ids.dedup();
    }
    let mut conflicts = vec![false; guests.len()];
    for ids in ip_owner.values().filter(|v| v.len() > 1) {
        for &idx in ids {
            conflicts[idx] = true;
        }
    }
    let mut per: Vec<GuestAccum> = guests.iter().map(|_| GuestAccum::default()).collect();

    if conntrack_available {
        for line in &lines {
            if let Some(parsed) = parse_conntrack_line(line) {
                let owners = match_owners(&parsed, &ip_owner);
                for idx in owners {
                    if conflicts[idx] {
                        continue;
                    }
                    per[idx].add(&parsed, guests[idx].id.as_str(), &local_sets[idx]);
                }
            }
        }
    }

    let mut guest_traffic = Vec::new();
    for (idx, g) in guests.iter().enumerate() {
        let ips = guest_ips(g);
        let mut note = None;
        let mut cap = "collected".to_string();
        if g.id.starts_with("dedicated:") {
            cap = "not_collected".into();
            note = Some("独立网络空间，宿主机连接表不能证明客户机连接。".into());
        } else if !conntrack_available {
            cap = "not_collected".into();
            note = limitation.clone().or_else(|| {
                Some("宿主机 conntrack 不可用，无法观察来源/去向 IP。未伪造数据。".into())
            });
        } else if conflicts[idx] {
            cap = "not_collected".into();
            note = Some("多个实例使用相同 IP，缺少网络隔离信息，已暂停归属。".into());
        } else if ips.is_empty() {
            cap = "not_collected".into();
            note = Some(guest_ip_limitation(g));
        }
        let finished = per[idx].finish(now);
        guest_traffic.push(GuestTraffic {
            usage: g.usage.clone(),
            guest_id: g.id.clone(),
            guest_name: g.name.clone(),
            rx_bytes: g.rx_bytes,
            tx_bytes: g.tx_bytes,
            syn_in: per[idx].syn_in,
            syn_out: per[idx].syn_out,
            connection_total: finished.total,
            tcp: finished.tcp,
            udp: finished.udp,
            established: finished.established,
            syn: finished.syn,
            source_ips: finished.source_ips,
            dest_ips: finished.dest_ips,
            flows: finished.flows,
            processes: vec![],
            traffic_capability: cap,
            traffic_note: note,
            process_capability: "not_collected".into(),
            process_note: None,
            truncated: finished.truncated || truncated_lines,
        });
    }

    TrafficReport {
        base_batch: None,
        focus: None,
        collected_at: Some(now),
        conntrack_available,
        conntrack_source: source,
        truncated: truncated_lines,
        lines_read: lines.len() as u32,
        limitation,
        guests: guest_traffic,
        host_processes: vec![],
        host_process_note: None,
    }
}

fn guest_ip_limitation(g: &GuestRecord) -> String {
    match g.kind {
        virtmirror_common::GuestKind::QemuLibvirt | virtmirror_common::GuestKind::QemuStandalone => {
            "未能从 DHCP 租约或 ARP 表解析该虚拟机地址。客户机内部地址在无客体助手时对宿主机不可见，因此来源/去向 IP 未采集。".into()
        }
        virtmirror_common::GuestKind::IncusVmNat | virtmirror_common::GuestKind::IncusVmOther => {
            "Incus 未报告该虚拟机地址（可能缺少 guest agent 或实例未运行），无法把 conntrack 归属到此实例。".into()
        }
        _ => "实例当前没有可用地址，无法归属 conntrack 连接。".into(),
    }
}

fn guest_ips(g: &GuestRecord) -> Vec<String> {
    let mut out = Vec::new();
    for nic in &g.nics {
        for ip in nic.ipv4.iter().chain(nic.ipv6.iter()) {
            if let Some(n) = normalize_ip(ip) {
                if !is_unusable_guest_ip(&n) {
                    out.push(n);
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn guest_ip_set(g: &GuestRecord) -> BTreeSet<String> {
    guest_ips(g).into_iter().collect()
}

fn is_unusable_guest_ip(ip: &str) -> bool {
    ip == "127.0.0.1" || ip == "::1" || ip.starts_with("fe80:") || ip.starts_with("169.254.")
}

pub fn normalize_ip(raw: &str) -> Option<String> {
    let s = raw.trim().trim_matches(|c| c == '[' || c == ']');
    s.parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

pub fn ip_scope(ip: &str) -> String {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v)) => {
            if v.is_loopback() {
                "loopback".into()
            } else if v.is_private() || v.is_link_local() || v.is_unspecified() {
                "private".into()
            } else {
                "public".into()
            }
        }
        Ok(IpAddr::V6(v)) => {
            if v.is_loopback() {
                "loopback".into()
            } else if v.is_unique_local() || v.is_unicast_link_local() || v.is_unspecified() {
                "private".into()
            } else {
                "public".into()
            }
        }
        Err(_) => "unknown".into(),
    }
}

fn match_owners(parsed: &ParsedCt, ip_owner: &HashMap<String, Vec<usize>>) -> BTreeSet<usize> {
    let mut out = BTreeSet::new();
    for ip in [
        &parsed.orig_src,
        &parsed.orig_dst,
        &parsed.reply_src,
        &parsed.reply_dst,
    ] {
        if let Some(ids) = ip_owner.get(ip) {
            if let [idx] = ids.as_slice() {
                out.insert(*idx);
            }
        }
    }
    out
}

#[derive(Default)]
struct GuestAccum {
    syn_in: u32,
    syn_out: u32,
    total: u32,
    tcp: u32,
    udp: u32,
    established: u32,
    syn: u32,
    src: BTreeMap<String, u32>,
    dst: BTreeMap<String, u32>,
    flows: BTreeMap<String, FlowObservation>,
}

struct Finished {
    total: u32,
    tcp: u32,
    udp: u32,
    established: u32,
    syn: u32,
    source_ips: Vec<IpObservation>,
    dest_ips: Vec<IpObservation>,
    flows: Vec<FlowObservation>,
    truncated: bool,
}

impl GuestAccum {
    fn add(&mut self, parsed: &ParsedCt, _guest_id: &str, local: &BTreeSet<String>) {
        self.total += 1;
        match parsed.protocol.as_str() {
            "tcp" => self.tcp += 1,
            "udp" => self.udp += 1,
            _ => {}
        }
        if parsed.state.contains("ESTABLISHED") {
            self.established += 1;
        }
        if parsed.state.contains("SYN") {
            self.syn += 1;
        }

        let orig_src_local = local.contains(&parsed.orig_src);
        let orig_dst_local = local.contains(&parsed.orig_dst);
        let (direction, local_ip, local_port, remote_ip, remote_port) =
            if orig_src_local && !orig_dst_local {
                (
                    "outbound",
                    parsed.orig_src.clone(),
                    parsed.orig_sport,
                    parsed.orig_dst.clone(),
                    parsed.orig_dport,
                )
            } else if orig_dst_local && !orig_src_local {
                (
                    "inbound",
                    parsed.orig_dst.clone(),
                    parsed.orig_dport,
                    parsed.orig_src.clone(),
                    parsed.orig_sport,
                )
            } else if local.contains(&parsed.reply_src) && !local.contains(&parsed.reply_dst) {
                // DNAT: original client -> public endpoint, guest -> client.
                (
                    "inbound",
                    parsed.reply_src.clone(),
                    parsed.reply_sport,
                    parsed.orig_src.clone(),
                    parsed.orig_sport,
                )
            } else if local.contains(&parsed.reply_dst) && !local.contains(&parsed.reply_src) {
                (
                    "outbound",
                    parsed.reply_dst.clone(),
                    parsed.reply_dport,
                    parsed.orig_dst.clone(),
                    parsed.orig_dport,
                )
            } else {
                return;
            };

        if remote_ip.is_empty() || local.contains(&remote_ip) {
            return;
        }
        if parsed.state.contains("SYN") {
            if direction == "inbound" {
                self.syn_in += 1;
            } else {
                self.syn_out += 1;
            }
        }
        if direction == "inbound" {
            *self.src.entry(remote_ip.clone()).or_insert(0) += 1;
        } else if direction == "outbound" {
            *self.dst.entry(remote_ip.clone()).or_insert(0) += 1;
        }
        let translated = if direction == "inbound" && parsed.orig_dst != local_ip {
            Some((parsed.orig_dst.clone(), parsed.orig_dport))
        } else if direction == "outbound"
            && !parsed.reply_dst.is_empty()
            && (parsed.reply_dst != local_ip || parsed.reply_dport != local_port)
        {
            Some((parsed.reply_dst.clone(), parsed.reply_dport))
        } else {
            None
        };
        let key = format!(
            "{translated:?}|{local_ip}|{direction}|{}|{remote_ip}|{local_port}|{remote_port}|{}",
            parsed.protocol, parsed.state
        );
        let entry = self.flows.entry(key).or_insert_with(|| FlowObservation {
            translated,
            direction: direction.into(),
            protocol: parsed.protocol.clone(),
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            state: parsed.state.clone(),
            count: 0,
            bytes: None,
            first_seen: None,
            last_seen: None,
        });
        entry.count += 1;
        if let (Some(a), Some(b)) = (entry.bytes, parsed.bytes) {
            entry.bytes = Some(a.saturating_add(b));
        } else if entry.bytes.is_none() {
            entry.bytes = parsed.bytes;
        }
    }

    fn finish(&self, now: chrono::DateTime<Utc>) -> Finished {
        let source_ips = top_ips(&self.src, now);
        let dest_ips = top_ips(&self.dst, now);
        // Rank references, cloning only the retained sample. Keep some room
        // for low-volume mail/SSH observations amongst busy HTTPS traffic.
        let mut ranked: Vec<_> = self.flows.values().collect();
        ranked.sort_unstable_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then(a.remote_ip.cmp(&b.remote_ip))
                .then(a.local_port.cmp(&b.local_port))
        });
        let mut priority = BTreeSet::new();
        for (i, flow) in ranked.iter().enumerate() {
            if flow.direction == "outbound"
                && matches!(flow.remote_port, 22 | 25 | 465 | 587 | 3333 | 4444 | 14444)
            {
                priority.insert(i);
                if priority.len() >= 12 {
                    break;
                }
            }
        }
        let mut flows: Vec<_> = priority
            .iter()
            .copied()
            .chain((0..ranked.len()).filter(|i| !priority.contains(i)))
            .take(MAX_FLOWS_PER_GUEST)
            .map(|i| (*ranked[i]).clone())
            .collect();
        let truncated = ranked.len() > MAX_FLOWS_PER_GUEST
            || self.src.len() > MAX_IPS_PER_DIR
            || self.dst.len() > MAX_IPS_PER_DIR;
        flows.truncate(MAX_FLOWS_PER_GUEST);
        for f in &mut flows {
            f.first_seen = Some(now);
            f.last_seen = Some(now);
        }
        Finished {
            total: self.total,
            tcp: self.tcp,
            udp: self.udp,
            established: self.established,
            syn: self.syn,
            source_ips,
            dest_ips,
            flows,
            truncated,
        }
    }
}

fn top_ips(map: &BTreeMap<String, u32>, now: chrono::DateTime<Utc>) -> Vec<IpObservation> {
    let mut items: Vec<_> = map.iter().collect();
    items.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    items
        .into_iter()
        .take(MAX_IPS_PER_DIR)
        .map(|(ip, count)| IpObservation {
            ip: ip.clone(),
            count: *count,
            scope: ip_scope(ip),
            first_seen: Some(now),
            last_seen: Some(now),
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct ParsedCt {
    pub protocol: String,
    pub state: String,
    pub orig_src: String,
    pub orig_dst: String,
    pub orig_sport: u16,
    pub orig_dport: u16,
    pub reply_src: String,
    pub reply_dst: String,
    pub reply_sport: u16,
    pub reply_dport: u16,
    pub bytes: Option<u64>,
}

pub fn parse_conntrack_line(line: &str) -> Option<ParsedCt> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 5 {
        return None;
    }
    // Typical: ipv4 2 tcp 6 431999 ESTABLISHED src=... dst=...
    // Also:    tcp 6 431999 ESTABLISHED src=...
    let protocol = fields
        .iter()
        .find(|f| {
            matches!(
                **f,
                "tcp" | "udp" | "icmp" | "icmpv6" | "sctp" | "dccp" | "gre"
            )
        })
        .copied()
        .unwrap_or(fields[0])
        .to_string();

    let mut srcs = Vec::new();
    let mut dsts = Vec::new();
    let mut sports = Vec::new();
    let mut dports = Vec::new();
    let mut bytes_sum = 0u64;
    let mut saw_bytes = false;
    for f in &fields {
        if let Some(v) = f.strip_prefix("src=") {
            if let Some(ip) = normalize_ip(v) {
                srcs.push(ip);
            }
        } else if let Some(v) = f.strip_prefix("dst=") {
            if let Some(ip) = normalize_ip(v) {
                dsts.push(ip);
            }
        } else if let Some(v) = f.strip_prefix("sport=") {
            if let Ok(p) = v.parse() {
                sports.push(p);
            }
        } else if let Some(v) = f.strip_prefix("dport=") {
            if let Ok(p) = v.parse() {
                dports.push(p);
            }
        } else if let Some(v) = f.strip_prefix("bytes=") {
            if let Ok(n) = v.parse::<u64>() {
                bytes_sum = bytes_sum.saturating_add(n);
                saw_bytes = true;
            }
        }
    }
    if srcs.is_empty() || dsts.is_empty() {
        return None;
    }
    let upper = line.to_ascii_uppercase();
    let state = [
        "ESTABLISHED",
        "TIME_WAIT",
        "SYN_SENT",
        "SYN_RECV",
        "CLOSE_WAIT",
        "FIN_WAIT",
        "LAST_ACK",
        "CLOSE",
        "UNREPLIED",
    ]
    .into_iter()
    .find(|s| upper.contains(s))
    .unwrap_or("UNKNOWN")
    .to_string();

    Some(ParsedCt {
        protocol,
        state,
        orig_src: srcs.first().cloned().unwrap_or_default(),
        orig_dst: dsts.first().cloned().unwrap_or_default(),
        orig_sport: *sports.first().unwrap_or(&0),
        orig_dport: *dports.first().unwrap_or(&0),
        reply_src: srcs.get(1).cloned().unwrap_or_default(),
        reply_dst: dsts.get(1).cloned().unwrap_or_default(),
        reply_sport: *sports.get(1).unwrap_or(&0),
        reply_dport: *dports.get(1).unwrap_or(&0),
        bytes: saw_bytes.then_some(bytes_sum),
    })
}

fn read_conntrack(fixtures: Option<&Path>) -> (Vec<String>, Option<String>, Option<String>) {
    if let Some(fx) = fixtures {
        let p = fx.join("conntrack/table.txt");
        if p.exists() {
            match std::fs::read_to_string(&p) {
                Ok(text) => return (cap_lines(&text), Some("fixture".into()), None),
                Err(e) => return (vec![], None, Some(format!("读取 conntrack 夹具失败: {e}"))),
            }
        }
        return (
            vec![],
            None,
            Some("夹具未提供 conntrack 表，流量去向未采集。".into()),
        );
    }

    for path in ["/proc/net/nf_conntrack", "/proc/net/ip_conntrack"] {
        if let Ok(lines) = std::fs::File::open(path).and_then(read_lines) {
            return (lines, Some(path.into()), None);
        }
    }
    for bin in ["conntrack", "/usr/sbin/conntrack", "/sbin/conntrack"] {
        use std::process::Stdio;
        if let Ok(mut child) = super::helper(bin)
            .arg("-L")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            let lines = child.stdout.take().map(read_lines);
            let capped = matches!(&lines, Some(Ok(v)) if v.len() >= MAX_CONNTRACK_LINES);
            // Dropping the reader closes the pipe. Let timeout reap its child.
            let success = child.wait().is_ok_and(|s| s.success());
            if let Some(Ok(lines)) = lines {
                if capped || success {
                    return (lines, Some(format!("{bin} -L")), None);
                }
            }
        }
    }
    (
        vec![],
        None,
        Some(
            "无法读取 /proc/net/nf_conntrack 或 conntrack -L。通常需要加载 nf_conntrack 且 Agent 具备读取权限。未进行抓包。"
                .into(),
        ),
    )
}

fn read_lines(input: impl std::io::Read) -> std::io::Result<Vec<String>> {
    use std::io::BufRead;
    std::io::BufReader::new(input)
        .lines()
        .take(MAX_CONNTRACK_LINES)
        .collect()
}

fn cap_lines(text: &str) -> Vec<String> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .take(MAX_CONNTRACK_LINES)
        .map(|s| s.to_string())
        .collect()
}

fn enrich_guest_addresses(guests: &mut [GuestRecord], fixtures: Option<&Path>) {
    let mac_ip = load_mac_ip_map(fixtures);
    if mac_ip.is_empty() {
        return;
    }
    for g in guests.iter_mut() {
        for nic in &mut g.nics {
            let Some(mac) = nic.mac.as_ref() else {
                continue;
            };
            let key = mac.to_ascii_lowercase();
            if let Some(ips) = mac_ip.get(&key) {
                for ip in ips {
                    if ip.contains(':') {
                        if !nic.ipv6.iter().any(|x| x == ip) {
                            nic.ipv6.push(ip.clone());
                        }
                    } else if !nic.ipv4.iter().any(|x| x == ip) {
                        nic.ipv4.push(ip.clone());
                    }
                }
            }
        }
    }
}

fn load_mac_ip_map(fixtures: Option<&Path>) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    let arp = if let Some(fx) = fixtures {
        std::fs::read_to_string(fx.join("net/arp.txt")).unwrap_or_default()
    } else {
        std::fs::read_to_string("/proc/net/arp").unwrap_or_default()
    };
    for line in arp.lines().skip(1) {
        let cols: Vec<_> = line.split_whitespace().collect();
        if cols.len() >= 4 {
            if let Some(ip) = normalize_ip(cols[0]) {
                map.entry(cols[3].to_ascii_lowercase())
                    .or_default()
                    .push(ip);
            }
        }
    }
    // libvirt / dnsmasq leases: expiry mac ip hostname clientid
    let lease_texts = if let Some(fx) = fixtures {
        std::fs::read_to_string(fx.join("net/dhcp-leases.txt"))
            .ok()
            .into_iter()
            .collect::<Vec<_>>()
    } else {
        read_host_leases()
    };
    for text in lease_texts {
        for line in text.lines() {
            let cols: Vec<_> = line.split_whitespace().collect();
            if cols.len() >= 3 && cols[1].contains(':') {
                let Ok(expiry) = cols[0].parse::<i64>() else {
                    continue;
                };
                if fixtures.is_none() && expiry != 0 && expiry < Utc::now().timestamp() {
                    continue;
                }
                if let Some(ip) = normalize_ip(cols[2]) {
                    map.entry(cols[1].to_ascii_lowercase())
                        .or_default()
                        .push(ip);
                }
            }
        }
    }
    for addresses in map.values_mut() {
        addresses.sort_unstable();
        addresses.dedup();
    }
    map
}

fn read_host_leases() -> Vec<String> {
    let mut out = Vec::new();
    for dir in [
        "/var/lib/libvirt/dnsmasq",
        "/var/lib/incus/networks",
        "/var/lib/lxd/networks",
    ] {
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.extension().and_then(|s| s.to_str()) == Some("leases")
                || p.file_name()
                    .and_then(|s| s.to_str())
                    .map(|n| n.contains("lease"))
                    .unwrap_or(false)
            {
                if let Ok(t) = std::fs::read_to_string(&p) {
                    out.push(t);
                }
            }
            // incus: .../networks/<name>/dnsmasq.leases or similar nested
            if p.is_dir() {
                if let Ok(inner) = std::fs::read_dir(&p) {
                    for e2 in inner.flatten() {
                        let p2 = e2.path();
                        let name = p2.file_name().and_then(|s| s.to_str()).unwrap_or("");
                        if name.contains("lease") {
                            if let Ok(t) = std::fs::read_to_string(&p2) {
                                out.push(t);
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

fn enrich_nic_counters(guests: &mut [GuestRecord], fixtures: Option<&Path>) {
    if fixtures.is_some() {
        return;
    }
    for g in guests.iter_mut() {
        if g.id.starts_with("dedicated:") || g.rx_bytes.is_some() || g.tx_bytes.is_some() {
            continue;
        }
        // Best-effort: match host TAP/veth counters by MAC via /sys/class/net/*/address
        let mut rx = 0u64;
        let mut tx = 0u64;
        let mut hit = false;
        for nic in &g.nics {
            if let Some(ifname) = find_iface_for_guest(g, nic) {
                if let (Some(r), Some(t)) = iface_bytes(&ifname) {
                    for (idx, key) in ["tx_packets", "rx_packets"].iter().enumerate() {
                        if let Some(n) = std::fs::read_to_string(format!(
                            "/sys/class/net/{ifname}/statistics/{key}"
                        ))
                        .ok()
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        {
                            g.usage.packets[idx] =
                                Some(g.usage.packets[idx].unwrap_or(0).saturating_add(n));
                        }
                    }
                    // Host TAP receive is guest transmit, and vice versa.
                    rx = rx.saturating_add(t);
                    tx = tx.saturating_add(r);
                    hit = true;
                }
            }
        }
        if hit {
            g.rx_bytes = Some(rx);
            g.tx_bytes = Some(tx);
        }
    }
}

fn find_iface_for_guest(g: &GuestRecord, nic: &virtmirror_common::NicInfo) -> Option<String> {
    use virtmirror_common::GuestKind;
    if !matches!(g.kind, GuestKind::QemuLibvirt | GuestKind::QemuStandalone)
        || nic.name.is_empty()
        || nic.name.contains('/')
        || matches!(nic.name.as_str(), "." | "..")
    {
        return None;
    }
    let flags = std::fs::read_to_string(
        Path::new("/sys/class/net")
            .join(&nic.name)
            .join("tun_flags"),
    )
    .ok()?;
    if u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).ok()? & 2 != 0 {
        return Some(nic.name.clone());
    }
    None
}

fn iface_bytes(ifname: &str) -> (Option<u64>, Option<u64>) {
    let base = format!("/sys/class/net/{ifname}/statistics");
    let rx = std::fs::read_to_string(format!("{base}/rx_bytes"))
        .ok()
        .and_then(|s| s.trim().parse().ok());
    let tx = std::fs::read_to_string(format!("{base}/tx_bytes"))
        .ok()
        .and_then(|s| s.trim().parse().ok());
    (rx, tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use virtmirror_common::{Capability, GuestKind, GuestStatus, NicInfo};

    fn guest(id: &str, ip: &str) -> GuestRecord {
        GuestRecord {
            id: id.into(),
            name: id.into(),
            project: None,
            kind: GuestKind::IncusLxc,
            status: GuestStatus::Running,
            autostart: None,
            architecture: None,
            description: None,
            created_at: None,
            spec: Default::default(),
            usage: Default::default(),
            nics: vec![NicInfo {
                name: "eth0".into(),
                ipv4: vec![ip.into()],
                ..Default::default()
            }],
            disks: vec![],
            mounts: vec![],
            passthrough: vec![],
            proxies: vec![],
            snapshots: vec![],
            security: Default::default(),
            raw_config_hash: "x".into(),
            capability: Capability::Collected,
            capability_note: None,
            collected_at: Utc::now(),
            rx_bytes: None,
            tx_bytes: None,
        }
    }

    #[test]
    fn parses_nat_conntrack_and_attributes_direction() {
        let line = "ipv4 2 tcp 6 431999 ESTABLISHED src=10.0.0.2 dst=1.1.1.1 sport=54321 dport=443 src=1.1.1.1 dst=203.0.113.8 sport=443 dport=54321 [ASSURED] mark=0 use=1";
        let parsed = parse_conntrack_line(line).unwrap();
        assert_eq!(parsed.orig_src, "10.0.0.2");
        assert_eq!(parsed.orig_dport, 443);
        let mut guests = vec![guest("g1", "10.0.0.2")];
        // Directly exercise accumulator
        let mut acc = GuestAccum::default();
        acc.add(&parsed, "g1", &guest_ip_set(&guests[0]));
        let fin = acc.finish(Utc::now());
        assert_eq!(fin.total, 1);
        assert_eq!(fin.dest_ips[0].ip, "1.1.1.1");
        assert_eq!(fin.flows[0].direction, "outbound");
        assert_eq!(fin.flows[0].remote_port, 443);
        let _ = guests.pop();
    }

    #[test]
    fn inbound_source_ip() {
        let line = "ipv4 2 tcp 6 100 ESTABLISHED src=198.51.100.9 dst=10.0.0.2 sport=44444 dport=22 src=10.0.0.2 dst=198.51.100.9 sport=22 dport=44444";
        let parsed = parse_conntrack_line(line).unwrap();
        let g = guest("g1", "10.0.0.2");
        let mut acc = GuestAccum::default();
        acc.add(&parsed, "g1", &guest_ip_set(&g));
        let fin = acc.finish(Utc::now());
        assert_eq!(fin.source_ips[0].ip, "198.51.100.9");
        assert_eq!(fin.flows[0].direction, "inbound");
        assert_eq!(fin.flows[0].local_port, 22);
    }

    #[test]
    fn dnat_preserves_client_and_counts_each_byte_once() {
        let parsed = parse_conntrack_line("tcp 6 100 ESTABLISHED src=198.51.100.9 dst=203.0.113.1 sport=44444 dport=30022 bytes=10 src=10.0.0.2 dst=198.51.100.9 sport=22 dport=44444 bytes=20").unwrap();
        let mut acc = GuestAccum::default();
        acc.add(&parsed, "g", &guest_ip_set(&guest("g", "10.0.0.2")));
        let f = acc.finish(Utc::now());
        assert_eq!(f.source_ips[0].ip, "198.51.100.9");
        assert_eq!(f.flows[0].local_port, 22);
        assert_eq!(f.flows[0].remote_port, 44444);
        assert_eq!(f.flows[0].bytes, Some(30));
        assert_eq!(
            f.flows[0].translated,
            Some(("203.0.113.1".to_owned(), 30022))
        );
        let owners = HashMap::from([("10.0.0.2".to_owned(), vec![0, 1])]);
        assert!(match_owners(&parsed, &owners).is_empty());
    }
}
