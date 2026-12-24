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

/// Hash only the stable host configuration carried by a snapshot.
pub fn stable_inventory_hash(snap: &HostSnapshot) -> String {
    let hash_input = serde_json::json!({
        "guests": snap.guests.iter().map(|g| serde_json::json!({
            "id": g.id,
            "hash": g.raw_config_hash,
            "status": g.status.as_str(),
        })).collect::<Vec<_>>(),
        "ports": snap.listening_ports.iter().map(|p| format!("{}:{}:{}", p.protocol, p.address, p.port)).collect::<Vec<_>>(),
        "fw": snap.firewall_rules.iter().map(|r| stable_firewall_expr(&r.expression)).collect::<Vec<_>>(),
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
    let hash_input = serde_json::json!({
        "guests": guests.iter().map(|g| serde_json::json!({
            "id": g.get("id").and_then(|v| v.as_str()).unwrap_or(""),
            "hash": g.get("raw_config_hash").and_then(|v| v.as_str()).unwrap_or(""),
            "status": g.get("status").and_then(|v| v.as_str()).unwrap_or(""),
        })).collect::<Vec<_>>(),
        "ports": ports.iter().map(|p| format!(
            "{}:{}:{}",
            p.get("protocol").and_then(|v| v.as_str()).unwrap_or(""),
            p.get("address").and_then(|v| v.as_str()).unwrap_or(""),
            p.get("port").and_then(|v| v.as_u64()).unwrap_or(0)
        )).collect::<Vec<_>>(),
        "fw": rules.iter().map(|r| stable_firewall_expr(r.get("expression").and_then(|v| v.as_str()).unwrap_or(""))).collect::<Vec<_>>(),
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
}
