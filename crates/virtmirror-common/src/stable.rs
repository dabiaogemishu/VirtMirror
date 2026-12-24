//! Stable configuration hashing. Timestamps, counters and traffic are excluded.

use crate::hash::hash_json;
use crate::types::HostSnapshot;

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
    let started = cur;
    if let Some(next) = cur.strip_prefix("packets") {
        cur = next.trim_start();
        cur = skip_number(cur)?;
        cur = cur.trim_start();
    }
    if let Some(next) = cur.strip_prefix("bytes") {
        cur = next.trim_start();
        cur = skip_number(cur)?;
    } else if cur.as_ptr() == started.as_ptr() {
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

/// Kernel default when the host range cannot be read.
pub const DEFAULT_EPHEMERAL_LOW: u16 = 32768;
pub const DEFAULT_EPHEMERAL_HIGH: u16 = 60999;

/// UDP clients whose local port is assigned from the ephemeral range.
/// `ss` truncates process names to 15 characters.
pub fn transient_udp_client(process: &str) -> bool {
    let name = process.trim();
    const NAMES: &[&str] = &[
        "systemd-timesyncd",
        "systemd-timesyn",
        "systemd-resolved",
        "systemd-resolve",
        "systemd-networkd",
        "systemd-network",
        "NetworkManager",
        "dhclient",
        "dhcpcd",
        "chronyd",
        "ntpd",
        "rpc.statd",
    ];
    NAMES.contains(&name)
}

/// Whether a UDP socket is host configuration rather than a transient client port.
///
/// A port outside the host ephemeral range is configuration. Inside that range,
/// an unconnected UDP socket looks the same whether the process bound a fixed
/// port or asked the kernel for any free port, so the owning process decides:
/// known outbound clients are transient, a named service is configuration, and
/// an unattributed socket is treated as transient.
pub fn udp_port_is_configuration(
    port: u16,
    process: Option<&str>,
    ephemeral_low: Option<u16>,
    ephemeral_high: Option<u16>,
) -> bool {
    let (low, high) = match (ephemeral_low, ephemeral_high) {
        (Some(low), Some(high)) if low > 0 && high >= low => (low, high),
        // Older snapshots did not record the host range. Privileged ports stay
        // configuration; an unattributed port at or above 1024 does not.
        _ => {
            if port < 1024 {
                return true;
            }
            return match process {
                Some(name) if transient_udp_client(name) => false,
                Some(_) => true,
                None => false,
            };
        }
    };
    if port < low || port > high {
        return true;
    }
    match process {
        Some(name) if transient_udp_client(name) => false,
        Some(_) => true,
        None => false,
    }
}

fn port_counts(
    protocol: &str,
    port: u16,
    process: Option<&str>,
    ephemeral_low: Option<u16>,
    ephemeral_high: Option<u16>,
) -> bool {
    if protocol.to_ascii_lowercase().starts_with("udp") {
        udp_port_is_configuration(port, process, ephemeral_low, ephemeral_high)
    } else {
        true
    }
}

/// Normalize a firewall expression for configuration identity.
/// Packet counters and Docker bridge container addresses are runtime state.
pub fn stable_firewall_identity(expr: &str) -> String {
    normalize_docker_addrs(&stable_firewall_expr(expr))
}

fn normalize_docker_addrs(expr: &str) -> String {
    let mut out = String::with_capacity(expr.len());
    let mut i = 0;
    while i < expr.len() {
        if let Some((end, _)) = docker_addr_at(expr, i) {
            out.push_str("<docker-addr>");
            i = end;
        } else {
            let ch = expr[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn docker_addr_at(expr: &str, start: usize) -> Option<(usize, ())> {
    let rest = &expr[start..];
    let mut parts = rest.splitn(4, '.');
    let a = parts.next()?;
    let b = parts.next()?;
    let c = parts.next()?;
    let d = parts.next()?;
    let d_digits: String = d.chars().take_while(|ch| ch.is_ascii_digit()).collect();
    if a.is_empty()
        || b.is_empty()
        || c.is_empty()
        || d_digits.is_empty()
        || !a.chars().all(|ch| ch.is_ascii_digit())
        || !b.chars().all(|ch| ch.is_ascii_digit())
        || !c.chars().all(|ch| ch.is_ascii_digit())
    {
        return None;
    }
    if start > 0 {
        let prev = expr.as_bytes()[start - 1];
        if prev.is_ascii_digit() || prev == b'.' {
            return None;
        }
    }
    let octet = |s: &str| s.parse::<u8>().ok();
    let (oa, ob) = (octet(a)?, octet(b)?);
    octet(c)?;
    octet(&d_digits)?;
    // Docker's default address pools live in 172.16.0.0/12.
    if oa != 172 || !(16..=31).contains(&ob) {
        return None;
    }
    let consumed = a.len() + 1 + b.len() + 1 + c.len() + 1 + d_digits.len();
    Some((start + consumed, ()))
}

fn stable_port_keys(
    ports: impl IntoIterator<Item = (String, String, u16, Option<String>)>,
    ephemeral_low: Option<u16>,
    ephemeral_high: Option<u16>,
) -> Vec<String> {
    let mut keys: Vec<String> = ports
        .into_iter()
        .filter(|(protocol, _, port, process)| {
            port_counts(
                protocol,
                *port,
                process.as_deref(),
                ephemeral_low,
                ephemeral_high,
            )
        })
        .map(|(protocol, address, port, _)| format!("{protocol}:{address}:{port}"))
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

fn stable_fw_keys(rules: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut keys: Vec<String> = rules
        .into_iter()
        .map(|r| stable_firewall_identity(&r))
        .collect();
    keys.sort();
    // Docker recreates the same rule once per container address. After address
    // normalization those copies are identical, and the copy count is runtime churn.
    keys.dedup();
    keys
}

/// Hash only the stable host configuration carried by a snapshot.
pub fn stable_inventory_hash(snap: &HostSnapshot) -> String {
    let mut guests: Vec<_> = snap
        .guests
        .iter()
        .map(|g| {
            serde_json::json!({
                "id": g.id,
                "hash": g.raw_config_hash,
                "status": g.status.as_str(),
            })
        })
        .collect();
    guests.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    let hash_input = serde_json::json!({
        "guests": guests,
        "ports": stable_port_keys(
            snap.listening_ports.iter().map(|p| {
                (
                    p.protocol.clone(),
                    p.address.clone(),
                    p.port,
                    p.process.clone(),
                )
            }),
            snap.udp_ephemeral_low,
            snap.udp_ephemeral_high,
        ),
        "fw": stable_fw_keys(snap.firewall_rules.iter().map(|r| r.expression.clone())),
    });
    hash_json(&hash_input)
}

/// Recompute a stable hash from a stored snapshot JSON blob.
/// Historical rows may omit newer fields, so this reads the configuration
/// fields directly instead of requiring a full snapshot deserialize.
pub fn stable_inventory_hash_json(raw: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(raw).ok()?;
    let guests = value.get("guests")?.as_array()?;
    let ports = value
        .get("listening_ports")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let rules = value
        .get("firewall_rules")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut guest_keys: Vec<_> = guests
        .iter()
        .map(|g| {
            serde_json::json!({
                "id": g.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                "hash": g.get("raw_config_hash").and_then(|v| v.as_str()).unwrap_or(""),
                "status": g.get("status").and_then(|v| v.as_str()).unwrap_or(""),
            })
        })
        .collect();
    guest_keys.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    let hash_input = serde_json::json!({
        "guests": guest_keys,
        "ports": stable_port_keys(
            ports.iter().map(|p| (
                p.get("protocol").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                p.get("address").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                p.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16,
                p.get("process").and_then(|v| v.as_str()).map(|s| s.to_string()),
            )),
            value.get("udp_ephemeral_low").and_then(|v| v.as_u64()).map(|v| v as u16),
            value.get("udp_ephemeral_high").and_then(|v| v.as_u64()).map(|v| v as u16),
        ),
        "fw": stable_fw_keys(rules.iter().map(|r| {
            r.get("expression").and_then(|v| v.as_str()).unwrap_or("").to_string()
        })),
    });
    Some(hash_json(&hash_input))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_nft_counters() {
        let a = stable_firewall_expr("tcp dport 22 counter packets 10 bytes 800 accept");
        let b = stable_firewall_expr("tcp dport 22 counter packets 99 bytes 12000 accept");
        assert_eq!(a, b);
        assert_eq!(a, "tcp dport 22 accept");
    }

    #[test]
    fn ignores_ephemeral_udp_and_docker_address_churn() {
        // Host range 1024-65535: timesyncd client ports are transient, a named
        // UDP service on a high port is still configuration.
        assert!(!udp_port_is_configuration(
            1404,
            Some("systemd-timesyn"),
            Some(1024),
            Some(65535)
        ));
        assert!(udp_port_is_configuration(
            51820,
            Some("wireguard"),
            Some(1024),
            Some(65535)
        ));
        assert!(udp_port_is_configuration(
            53,
            Some("dnsmasq"),
            Some(1024),
            Some(65535)
        ));
        assert!(!udp_port_is_configuration(
            19090,
            None,
            Some(1024),
            Some(65535)
        ));
        let a = stable_firewall_identity("ip saddr 172.17.0.2 counter packets 3 bytes 9 accept");
        let b = stable_firewall_identity("ip saddr 172.17.0.3 counter packets 8 bytes 90 accept");
        assert_eq!(a, b);
        assert!(a.contains("<docker-addr>"));
        let kept = stable_firewall_identity("ip saddr 10.120.0.114 accept");
        assert!(kept.contains("10.120.0.114"));
    }

    #[test]
    fn duplicate_normalized_firewall_rules_do_not_change_identity() {
        let once = stable_fw_keys([
            "ip daddr 172.17.0.2 iifname != \"docker0\" counter packets 1 bytes 2 drop".into(),
            "tcp dport 22 accept".into(),
        ]);
        let thrice = stable_fw_keys([
            "ip daddr 172.17.0.2 iifname != \"docker0\" counter packets 3 bytes 4 drop".into(),
            "ip daddr 172.18.0.3 iifname != \"docker0\" counter packets 5 bytes 6 drop".into(),
            "ip daddr 172.19.0.4 iifname != \"docker0\" counter packets 7 bytes 8 drop".into(),
            "tcp dport 22 accept".into(),
        ]);
        assert_eq!(once, thrice);
        let changed = stable_fw_keys([
            "ip daddr 172.17.0.2 iifname != \"docker0\" counter packets 1 bytes 2 drop".into(),
            "tcp dport 22 accept".into(),
            "tcp dport 443 accept".into(),
        ]);
        assert_ne!(once, changed);
    }
}
