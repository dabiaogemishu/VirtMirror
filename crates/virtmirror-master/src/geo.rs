//! Read-only offline geo.db. No per-IP network requests.
use rusqlite::{params, Connection, OpenFlags};
use serde_json::Value;
use std::path::Path;
pub fn enrich(root: &Path, detail: &mut Value) {
    let Ok(c) = Connection::open_with_flags(root.join("geo.db"), OpenFlags::SQLITE_OPEN_READ_ONLY)
    else {
        return;
    };
    let Ok(mut stmt)=c.prepare("SELECT country,asn,org,finish FROM blocks WHERE family=?1 AND start<=?2 ORDER BY start DESC LIMIT 1") else {return;};
    let mut cache = std::collections::BTreeMap::new();
    for path in ["/traffic/source_ips", "/traffic/dest_ips", "/ip_history"] {
        let Some(rows) = detail.pointer_mut(path).and_then(Value::as_array_mut) else {
            continue;
        };
        for row in rows.iter_mut().take(160) {
            let Some(ip) = row["ip"]
                .as_str()
                .and_then(|v| v.parse::<std::net::IpAddr>().ok())
            else {
                continue;
            };
            let result = cache.entry(ip).or_insert_with(|| {
                let key = match ip {
                    std::net::IpAddr::V4(a) => a.octets().to_vec(),
                    std::net::IpAddr::V6(a) => a.octets().to_vec(),
                };
                stmt.query_row(params![if ip.is_ipv4() { 4 } else { 6 }, key], |r| {
                    let end: Vec<u8> = r.get(3)?;
                    if end < key {
                        return Ok(Value::Null);
                    }
                    Ok(Value::String(format!(
                        "{} · {} · {}",
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?
                    )))
                })
                .unwrap_or(Value::Null)
            });
            row["network_label"] = result.clone();
        }
    }
}
