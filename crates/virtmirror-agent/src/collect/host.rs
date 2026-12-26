use anyhow::Result;
use std::path::Path;
use virtmirror_common::{FirewallRuleSummary, HostListeningPort};

/// Read the host ephemeral port range used to tell client UDP sockets from services.
pub fn udp_ephemeral_range() -> (u16, u16) {
    let text =
        std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").unwrap_or_default();
    let mut parts = text.split_whitespace();
    let low = parts.next().and_then(|v| v.parse().ok()).unwrap_or(32768);
    let high = parts.next().and_then(|v| v.parse().ok()).unwrap_or(60999);
    if low > 0 && high >= low {
        (low, high)
    } else {
        (32768, 60999)
    }
}

pub fn listening_ports() -> Result<Vec<HostListeningPort>> {
    let mut ports = Vec::new();
    // Prefer ss
    if let Ok(out) = super::helper("ss").args(["-lntupH"]).output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if let Some(p) = parse_ss_line(line) {
                    ports.push(p);
                }
            }
            return Ok(ports);
        }
    }
    anyhow::bail!("ss 读取失败")
}

fn parse_ss_line(line: &str) -> Option<HostListeningPort> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 5 {
        return None;
    }
    let protocol = cols[0].to_string();
    let local = cols[4];
    let (address, port) = split_host_port(local)?;
    let mut process = None;
    let mut pid = None;
    if let Some(users) = cols.iter().find(|c| c.starts_with("users:(")) {
        if let Some(start) = users.find('"') {
            let rest = &users[start + 1..];
            if let Some(end) = rest.find('"') {
                process = Some(rest[..end].to_string());
            }
        }
        if let Some(idx) = users.find("pid=") {
            let rest = &users[idx + 4..];
            let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            pid = num.parse().ok();
        }
    }
    Some(HostListeningPort {
        protocol,
        address,
        port,
        process,
        pid,
    })
}

fn split_host_port(local: &str) -> Option<(String, u16)> {
    if let Some(stripped) = local.strip_prefix('[') {
        let end = stripped.find(']')?;
        let addr = stripped[..end].to_string();
        let port = stripped[end + 1..].trim_start_matches(':').parse().ok()?;
        return Some((addr, port));
    }
    let idx = local.rfind(':')?;
    let addr = local[..idx].to_string();
    let port = local[idx + 1..].parse().ok()?;
    Some((addr, port))
}

pub fn firewall_rules(fixtures: Option<&Path>) -> Result<Vec<FirewallRuleSummary>> {
    if let Some(fx) = fixtures {
        let p = fx.join("nftables/rules.txt");
        if p.exists() {
            let text = std::fs::read_to_string(p)?;
            return Ok(parse_nft_listing(&text));
        }
        return Ok(vec![]);
    }
    if let Ok(out) = super::helper("nft")
        .args(["list", "ruleset"])
        .output()
    {
        if out.status.success() {
            return Ok(parse_nft_listing(&String::from_utf8_lossy(&out.stdout)));
        }
    }
    if let Ok(out) = super::helper("iptables-save").output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            return Ok(text
                .lines()
                .filter(|l| l.starts_with("-A"))
                .take(200)
                .map(|l| FirewallRuleSummary {
                    family: "ip".into(),
                    table: "filter".into(),
                    chain: l.split_whitespace().nth(1).unwrap_or("?").into(),
                    handle: None,
                    expression: l.to_string(),
                    related_guest: None,
                })
                .collect());
        }
    }
    anyhow::bail!("nft 和 iptables-save 均不可用")
}

fn parse_nft_listing(text: &str) -> Vec<FirewallRuleSummary> {
    let mut out = Vec::new();
    let mut table = String::new();
    let mut chain = String::new();
    let mut family = String::from("ip");
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("table ") {
            let parts: Vec<_> = t.split_whitespace().collect();
            if parts.len() >= 3 {
                family = parts[1].to_string();
                table = parts[2].trim_end_matches('{').to_string();
            }
        } else if t.starts_with("chain ") {
            chain = t
                .trim_start_matches("chain ")
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_string();
        } else if !t.is_empty()
            && !t.starts_with('#')
            && !t.starts_with('}')
            && !t.starts_with("type ")
            && !t.starts_with("hook ")
            && !t.starts_with("policy ")
        {
            let related = if t.contains("dnat") || t.contains("redirect") || t.contains("dport") {
                None
            } else {
                None
            };
            out.push(FirewallRuleSummary {
                family: family.clone(),
                table: table.clone(),
                chain: chain.clone(),
                handle: None,
                expression: t.to_string(),
                related_guest: related,
            });
            if out.len() >= 300 {
                break;
            }
        }
    }
    out
}
