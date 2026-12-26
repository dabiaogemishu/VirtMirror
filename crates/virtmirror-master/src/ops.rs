//! Bounded observation storage and local policy decisions. No external calls in ingest.
use crate::db::Db;
use anyhow::{ensure, Result};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use virtmirror_common::{Finding, HostSnapshot, Severity};

pub fn migrate(c: &Connection) -> Result<()> {
    c.execute_batch("
CREATE TABLE IF NOT EXISTS vm_presence(agent TEXT PRIMARY KEY, offline INTEGER);
CREATE TABLE IF NOT EXISTS vm_focus(agent TEXT PRIMARY KEY,guest TEXT,expires INTEGER);
CREATE TABLE IF NOT EXISTS vm_evidence(agent TEXT,guest TEXT,ts INTEGER,note TEXT,PRIMARY KEY(agent,guest));
CREATE TABLE IF NOT EXISTS vm_base(agent TEXT PRIMARY KEY,batch TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS vm_otp(actor TEXT PRIMARY KEY,step INTEGER);
CREATE TABLE IF NOT EXISTS vm_policy(agent TEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS vm_refresh(agent TEXT PRIMARY KEY, requested INTEGER, expires INTEGER);
CREATE TABLE IF NOT EXISTS vm_allow(agent TEXT, guest TEXT, rule TEXT, until_ts INTEGER, reason TEXT,
 PRIMARY KEY(agent,guest,rule));
CREATE TABLE IF NOT EXISTS vm_samples(agent TEXT, guest TEXT, bucket INTEGER, ts INTEGER,
 conns INTEGER, cpu REAL, mem INTEGER, rx REAL, tx REAL, pps REAL, PRIMARY KEY(agent,guest,bucket)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS vm_sample_age ON vm_samples(bucket);
CREATE TABLE IF NOT EXISTS vm_nat(id INTEGER PRIMARY KEY, ts INTEGER, agent TEXT, guest TEXT, proto TEXT,
 dir TEXT, public TEXT, port INTEGER, local TEXT, local_port INTEGER, remote TEXT, remote_port INTEGER);
CREATE INDEX IF NOT EXISTS vm_nat_ip ON vm_nat(public,port,ts);
CREATE INDEX IF NOT EXISTS vm_nat_ts ON vm_nat(ts);
CREATE TABLE IF NOT EXISTS vm_log(id INTEGER PRIMARY KEY, ts INTEGER, actor TEXT, action TEXT, target TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS vm_notify(id INTEGER PRIMARY KEY, ts INTEGER, message TEXT, attempts INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS vm_cooldown(agent TEXT,guest TEXT,rule TEXT,ts INTEGER, PRIMARY KEY(agent,guest,rule));
")?;
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    pub group: String,
    pub collect: u64,
    pub heartbeat: u64,
    pub connections: u32,
    pub cpu: u32,
    pub pps: u32,
    pub mbps: u32,
    pub nat: bool,
    pub disabled: Vec<String>,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            group: String::new(),
            collect: 0,
            heartbeat: 0,
            connections: 400,
            cpu: 180,
            pps: 20000,
            mbps: 500,
            nat: false,
            disabled: vec![],
        }
    }
}
fn policy(c: &Connection, id: &str) -> Result<Policy> {
    let raw: Option<String> = c
        .query_row("SELECT body FROM vm_policy WHERE agent=?1", [id], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(match raw {
        Some(s) => serde_json::from_str(&s)?,
        None => Policy::default(),
    })
}
pub fn cadence(
    db: &Db,
    id: &str,
    collect: u64,
    heartbeat: u64,
) -> (u64, u64, bool, Option<String>) {
    let c = db.conn.lock().unwrap();
    let p = policy(&c, id).unwrap_or_default();
    let force = c
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM vm_refresh WHERE agent=?1 AND expires>unixepoch())",
            [id],
            |r| r.get::<_, bool>(0),
        )
        .unwrap_or(false);
    let focus = c
        .query_row(
            "SELECT guest FROM vm_focus WHERE agent=?1 AND expires>unixepoch()",
            [id],
            |r| r.get::<_, String>(0),
        )
        .ok();
    (
        if p.collect == 0 { collect } else { p.collect },
        if p.heartbeat == 0 {
            heartbeat
        } else {
            p.heartbeat
        },
        force,
        focus,
    )
}

pub fn observe(
    c: &Connection,
    id: &str,
    s: &HostSnapshot,
    findings: &mut Vec<Finding>,
    compact: bool,
) -> Result<()> {
    let p = policy(c, id)?;
    let ts = s.collected_at.timestamp();
    if let Some((guest, note)) = &s.traffic.focus {
        if note.len() <= 4096 && s.guests.iter().any(|g| g.id == *guest) {
            c.execute(
                "INSERT OR REPLACE INTO vm_evidence VALUES(?1,?2,?3,?4)",
                params![id, guest, ts, note],
            )?;
        }
        c.execute(
            "DELETE FROM vm_focus WHERE agent=?1 AND guest=?2",
            params![id, guest],
        )?;
    }
    if !compact && s.inventory_complete && s.traffic.focus.is_some() {
        c.execute("DELETE FROM vm_refresh WHERE agent=?1", [id])?;
    } else if !compact
        && s.inventory_complete
        && !c.query_row(
            "SELECT EXISTS(SELECT 1 FROM vm_focus WHERE agent=?1 AND expires>unixepoch())",
            [id],
            |r| r.get::<_, bool>(0),
        )?
    {
        c.execute(
            "DELETE FROM vm_refresh WHERE agent=?1 AND requested<=?2",
            params![id, ts],
        )?;
    }
    let mut add = c.prepare_cached(
        "INSERT INTO vm_samples VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
        ON CONFLICT(agent,guest,bucket) DO UPDATE SET ts=excluded.ts,conns=excluded.conns,
        cpu=excluded.cpu,mem=excluded.mem,rx=excluded.rx,tx=excluded.tx,pps=excluded.pps",
    )?;
    let mut window = c.prepare_cached(
        "SELECT count(*),sum(cpu>=?4),sum(pps>=?5),sum(tx>=?6),sum(conns>=?7)
        FROM vm_samples WHERE agent=?1 AND guest=?2 AND bucket BETWEEN ?3-2 AND ?3",
    )?;
    let mut nat=c.prepare_cached("INSERT INTO vm_nat(ts,agent,guest,proto,dir,public,port,local,local_port,remote,remote_port)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)")?;
    let mut remaining = if p.nat { 64usize } else { 0 };
    let mut inserted = 0usize;
    let bucket = ts / 300;
    let total = s.traffic.guests.len();
    let start = if total == 0 {
        0
    } else {
        ts.unsigned_abs() as usize / 30 % total
    };
    for t in s.traffic.guests.iter().cycle().skip(start).take(total) {
        let g = &t.guest_id;
        let u = &t.usage;
        let conns = (t.traffic_capability == "collected").then_some(t.connection_total);
        add.execute(params![
            id,
            g,
            bucket,
            ts,
            conns,
            u.cpu_percent,
            u.memory_bytes,
            u.rx_mbps,
            u.tx_mbps,
            u.tx_pps
        ])?;
        let candidates = [
            u.cpu_percent.is_some_and(|v| v >= p.cpu as f64),
            u.tx_pps.is_some_and(|v| v >= p.pps as f64),
            u.tx_mbps.is_some_and(|v| v >= p.mbps as f64),
            conns.is_some_and(|n| n >= p.connections),
        ];
        if candidates.iter().any(|v| *v) {
            let counts = window.query_row(
                params![id, g, bucket, p.cpu, p.pps, p.mbps, p.connections],
                |r| {
                    let mut values = [0i64; 4];
                    for (i, n) in values.iter_mut().enumerate() {
                        *n = r.get::<_, Option<i64>>(i + 1)?.unwrap_or(0);
                    }
                    Ok(values)
                },
            )?;
            for (i, (rule, label)) in [
                ("window.cpu", "CPU 使用偏高"),
                ("window.pps", "出站包速率偏高"),
                ("window.tx", "出站带宽偏高"),
                ("window.connections", "连接规模偏高"),
            ]
            .iter()
            .enumerate()
            {
                if !candidates[i] || counts[i] < 2 {
                    continue;
                }
                let threshold = [p.cpu, p.pps, p.mbps, p.connections][i];
                findings.push(Finding {
                    rule_key: rule.to_string(),
                    rule_version: 1,
                    severity: Severity::Medium,
                    guest_id: Some(g.clone()),
                    guest_name: Some(t.guest_name.clone()),
                    title: label.to_string(),
                    detail: format!(
                        "最近三个 5 分钟时段中有 {} 个时段的末次样本达到阈值，请结合业务复核。",
                        counts[i]
                    ),
                    expected: None,
                    actual: None,
                    detected_at: s.collected_at,
                    category: "traffic".into(),
                    evidence: Some(json!({"periods":counts[i],"usage":u,"connections":conns,
                        "threshold":threshold})),
                });
            }
        }
        if remaining > 0 && conns.is_some() {
            for f in t
                .flows
                .iter()
                .filter(|f| f.translated.is_some())
                .take(remaining.min(8))
            {
                let Some((ip, port)) = &f.translated else {
                    continue;
                };
                if *port == 0 || ip.parse::<std::net::IpAddr>().is_err() {
                    continue;
                }
                nat.execute(params![
                    ts,
                    id,
                    g,
                    f.protocol,
                    f.direction,
                    ip,
                    port,
                    f.local_ip,
                    f.local_port,
                    f.remote_ip,
                    f.remote_port
                ])?;
                remaining -= 1;
                inserted += 1;
            }
        }
    }
    if inserted > 0 {
        c.execute(
            "DELETE FROM vm_nat WHERE id IN (SELECT id FROM vm_nat WHERE id <=
            (SELECT max(id)-150000 FROM vm_nat) ORDER BY id LIMIT 128)",
            [],
        )?;
    }
    let mut allow = c.prepare_cached(
        "SELECT guest,rule FROM vm_allow WHERE agent=?1 AND until_ts>unixepoch()",
    )?;
    let allowed = allow
        .query_map([id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<std::collections::BTreeSet<_>>>()?;
    for f in findings {
        if p.disabled.contains(&f.rule_key)
            || allowed.contains(&(f.guest_id.clone().unwrap_or_default(), f.rule_key.clone()))
        {
            f.severity = Severity::Info;
            f.detail = format!("【策略静默，保留观测】{}", f.detail);
        }
    }
    Ok(())
}

pub fn notify(c: &Connection, id: &str, f: &Finding) -> Result<()> {
    if !matches!(f.severity, Severity::High | Severity::Critical) || !channels_enabled() {
        return Ok(());
    }
    let g = f.guest_id.as_deref().unwrap_or("");
    let n = c.execute(
        "INSERT INTO vm_cooldown VALUES(?1,?2,?3,unixepoch())
        ON CONFLICT(agent,guest,rule) DO UPDATE SET ts=unixepoch() WHERE ts<unixepoch()-3600",
        params![id, g, f.rule_key],
    )?;
    if n > 0 {
        let msg = format!(
            "VirtMirror · {} · {} · {} · {}",
            f.severity.as_str(),
            id,
            g,
            f.title
        );
        c.execute("INSERT INTO vm_notify(ts,message) SELECT unixepoch(),?1 WHERE (SELECT count(*) FROM vm_notify)<500",
            [msg.chars().take(500).collect::<String>()])?;
    }
    Ok(())
}
fn setting(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.trim().is_empty())
}
fn channels_enabled() -> bool {
    setting("VM_WEBHOOK").is_some()
        || (setting("VM_TELEGRAM_TOKEN").is_some() && setting("VM_TELEGRAM_CHAT").is_some())
}

fn presence(c: &Connection, heartbeat: u64) -> Result<()> {
    let mut stmt = c.prepare(
        "SELECT a.id,a.hostname,unixepoch()-unixepoch(a.last_seen_at),
        coalesce(nullif(json_extract(p.body,'$.heartbeat'),0),?1),v.offline
        FROM agents a LEFT JOIN vm_policy p ON p.agent=a.id LEFT JOIN vm_presence v ON v.agent=a.id
        WHERE a.revoked_at IS NULL AND a.last_seen_at IS NOT NULL",
    )?;
    let states = stmt
        .query_map([heartbeat], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, Option<bool>>(4)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (id, name, age, interval, old) in states {
        let offline = age > std::cmp::max(180, interval * 3);
        if old == Some(offline) {
            continue;
        }
        c.execute(
            "INSERT OR REPLACE INTO vm_presence VALUES(?1,?2)",
            params![id, offline],
        )?;
        if old.is_some() || offline {
            let event = if offline {
                "宿主机联系超时"
            } else {
                "宿主机恢复联系"
            };
            c.execute("INSERT INTO vm_notify(ts,message) SELECT unixepoch(),?1 WHERE (SELECT count(*) FROM vm_notify)<500",
                [format!("VirtMirror · {event} · {id} · {}",name.chars().filter(|v|!v.is_control()).take(80).collect::<String>())])?;
        }
    }
    Ok(())
}

pub async fn worker(db: std::sync::Arc<Db>, heartbeat: u64) {
    if !channels_enabled() {
        return;
    }
    let Ok(http) = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10))
        .build()
    else {
        return;
    };
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        let batch: Vec<(i64, String)> = {
            let c = db.conn.lock().unwrap();
            if let Err(e) = presence(&c, heartbeat) {
                tracing::warn!("检查节点联系状态失败: {e}");
            }
            let Ok(mut stmt)=c.prepare("SELECT id,message FROM vm_notify WHERE attempts<5 AND ts>unixepoch()-3600 ORDER BY id LIMIT 6") else {continue;};
            let Ok(rows) = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))) else {
                continue;
            };
            rows.flatten().collect()
        };
        if batch.is_empty() {
            continue;
        }
        let text = batch
            .iter()
            .map(|v| v.1.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let mut ok = true;
        if let Some(url) = setting("VM_WEBHOOK") {
            ok &= http
                .post(url)
                .json(&json!({"text":text}))
                .send()
                .await
                .is_ok_and(|r| r.status().is_success());
        }
        if let (Some(token), Some(chat)) =
            (setting("VM_TELEGRAM_TOKEN"), setting("VM_TELEGRAM_CHAT"))
        {
            ok &= http
                .post(format!("https://api.telegram.org/bot{token}/sendMessage"))
                .json(&json!({"chat_id":chat,"text":text}))
                .send()
                .await
                .is_ok_and(|r| r.status().is_success());
        }
        let c = db.conn.lock().unwrap();
        for (id, _) in batch {
            let _ = c.execute(
                if ok {
                    "DELETE FROM vm_notify WHERE id=?1"
                } else {
                    "UPDATE vm_notify SET attempts=attempts+1 WHERE id=?1"
                },
                [id],
            );
        }
    }
}

pub fn prune(c: &Connection) -> Result<()> {
    c.execute_batch(
        "
DELETE FROM vm_samples WHERE bucket < unixepoch()/300-12;
DELETE FROM vm_nat WHERE ts<unixepoch()-86400 OR id<=(SELECT max(id)-150000 FROM vm_nat);
DELETE FROM vm_allow WHERE until_ts<=unixepoch();
DELETE FROM vm_cooldown WHERE ts<unixepoch()-3600;
DELETE FROM vm_notify WHERE attempts>=5 OR ts<unixepoch()-3600;
DELETE FROM vm_refresh WHERE expires<=unixepoch();
DELETE FROM vm_focus WHERE expires<=unixepoch();
DELETE FROM vm_evidence WHERE ts<unixepoch()-86400;
DELETE FROM vm_log WHERE id<=(SELECT max(id)-10000);
",
    )?;
    Ok(())
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Query {
    pub agent: String,
    pub guest: String,
    pub ip: String,
    pub remote: String,
    pub port: Option<u16>,
    pub peer_port: Option<u16>,
    pub proto: String,
    pub at: Option<i64>,
    pub event: Option<i64>,
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Change {
    Policy {
        agent: String,
        policy: Policy,
    },
    Refresh {
        agent: String,
        guest: Option<String>,
    },
    Allow {
        agent: String,
        guest: String,
        rule: String,
        minutes: u32,
        reason: String,
    },
}
fn rows(c: &Connection, sql: &str, args: impl rusqlite::Params) -> Result<Vec<Value>> {
    let mut stmt = c.prepare(sql)?;
    let values = stmt.query_map(args, |r| r.get::<_, String>(0))?;
    let mut out = Vec::new();
    for row in values {
        out.push(serde_json::from_str(&row?)?);
    }
    Ok(out)
}
pub fn log(c: &Connection, actor: &str, action: &str, target: &str, detail: &str) -> Result<()> {
    c.execute(
        "INSERT INTO vm_log(ts,actor,action,target,detail) VALUES(unixepoch(),?1,?2,?3,?4)",
        params![actor, action, target, detail],
    )?;
    Ok(())
}

pub fn change(db: &Db, actor: &str, req: Change) -> Result<()> {
    let c = db.conn.lock().unwrap();
    let tx = c.unchecked_transaction()?;
    let agent = match &req {
        Change::Policy { agent, .. }
        | Change::Refresh { agent, .. }
        | Change::Allow { agent, .. } => agent,
    };
    ensure!(
        tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM agents WHERE id=?1 AND revoked_at IS NULL)",
            [agent],
            |r| r.get::<_, bool>(0)
        )?,
        "宿主机不可用"
    );
    match &req {
        Change::Policy { policy: p, .. } => {
            ensure!(
                p.group.len() <= 80
                    && p.disabled.len() <= 64
                    && p.disabled.iter().all(|v| v.len() <= 90)
                    && [p.collect, p.heartbeat]
                        .iter()
                        .all(|&x| x == 0 || (30..=3600).contains(&x))
                    && [p.cpu, p.mbps, p.pps, p.connections].iter().all(|&x| x > 0),
                "周期须为 0 或 30–3600 秒，阈值必须为正"
            );
            let body = serde_json::to_string(p)?;
            tx.execute(
                "INSERT OR REPLACE INTO vm_policy VALUES(?1,?2)",
                params![agent, body],
            )?;
            log(&tx, actor, "策略", agent, &body)?;
        }
        Change::Refresh { guest, .. } => {
            if let Some(g) = guest {
                ensure!(tx.query_row("SELECT EXISTS(SELECT 1 FROM guests WHERE agent_id=?1 AND guest_id=?2 AND deleted_at IS NULL)",
                    params![agent,g],|r|r.get::<_,bool>(0))?,"实例不存在");
                tx.execute(
                    "INSERT OR REPLACE INTO vm_focus VALUES(?1,?2,unixepoch()+600)",
                    params![agent, g],
                )?;
                log(&tx, actor, "实例专项采集", agent, g)?;
            }
            tx.execute(
                "INSERT OR REPLACE INTO vm_refresh VALUES(?1,unixepoch(),unixepoch()+600)",
                [agent],
            )?;
            log(&tx, actor, "请求完整快照", agent, "有效期 10 分钟")?;
        }
        Change::Allow {
            guest,
            rule,
            minutes,
            reason,
            ..
        } => {
            ensure!(
                *minutes <= 43200
                    && !rule.is_empty()
                    && rule.len() < 100
                    && guest.len() < 512
                    && reason.len() <= 500
                    && !reason.trim().is_empty(),
                "静默最长 30 天，需填写原因"
            );
            tx.execute(
                "INSERT OR REPLACE INTO vm_allow VALUES(?1,?2,?3,unixepoch()+?4,?5)",
                params![agent, guest, rule, minutes * 60, reason],
            )?;
            log(
                &tx,
                actor,
                "规则静默",
                agent,
                &format!("{guest} {rule} {minutes} min {reason}"),
            )?;
        }
    }
    tx.commit()?;
    Ok(())
}

pub fn query(db: &Db, actor: &str, q: Query, root: &std::path::Path) -> Result<Value> {
    let c = db.conn.lock().unwrap();
    if let Some(id) = q.event {
        let records=rows(&c,"SELECT json_object('id',id,'agent',agent_id,'guest',guest_id,'rule',rule_key,
            'version',rule_version,'severity',severity,'title',title,'detail',detail,'first',detected_at,
            'last',coalesce(last_hit_at,detected_at),'resolved',resolved_at,'hits',sample_hits,'gap',coverage_gap,
            'evidence',evidence_json,'review',review_status,'note',review_note,'reviewed',reviewed_at)
            FROM findings WHERE id=?1",[id])?;
        ensure!(!records.is_empty(), "记录不存在");
        let actions = rows(
            &c,
            "SELECT json_object('ts',ts,'actor',actor,'action',action,'detail',detail)
            FROM vm_log WHERE target=?1 ORDER BY id DESC LIMIT 100",
            [id.to_string()],
        )?;
        let payload = serde_json::to_string(
            &json!({"record":records[0],"actions":actions,"exported_at":Utc::now()}),
        )?;
        let mut result =
            json!({"payload":payload,"sha256":virtmirror_common::sha256_hex(payload.as_bytes())});
        if setting("VM_SIGN_EXPORTS").as_deref() == Some("1") {
            use ring::signature::{Ed25519KeyPair, KeyPair};
            let raw = std::fs::read(root.join("evidence.pk8"))?;
            let key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&raw)
                .map_err(|_| anyhow::anyhow!("证据签名密钥格式错误"))?;
            result["ed25519"] = hex::encode(key.sign(payload.as_bytes()).as_ref()).into();
            result["public_key"] = hex::encode(key.public_key().as_ref()).into();
        }
        log(&c, actor, "证据导出", &id.to_string(), "JSON")?;
        return Ok(result);
    }
    if !q.ip.is_empty() {
        let ip = q.ip.parse::<std::net::IpAddr>()?.to_string();
        let remote = if q.remote.is_empty() {
            None
        } else {
            Some(q.remote.parse::<std::net::IpAddr>()?.to_string())
        };
        let found=rows(&c,"SELECT json_object('ts',ts,'agent',agent,'guest',guest,'protocol',proto,'direction',dir,
            'public',public,'port',port,'local',local,'local_port',local_port,'remote',remote,'remote_port',remote_port)
            FROM vm_nat WHERE public=?1 AND (?2 IS NULL OR port=?2) AND (?3='' OR proto=?3)
            AND (?4 IS NULL OR remote=?4) AND (?5 IS NULL OR remote_port=?5)
            AND (?6 IS NULL OR ts BETWEEN ?6-300 AND ?6+300) AND ts>unixepoch()-86400
            AND (?7='' OR agent=?7) ORDER BY ts DESC LIMIT 100",
            params![ip,q.port,q.proto.to_ascii_lowercase(),remote,q.peer_port,q.at,q.agent])?;
        return Ok(json!({"nat":found}));
    }
    if !q.guest.is_empty() {
        let series = rows(
            &c,
            "SELECT json_object('ts',ts,'connections',conns,'cpu',cpu,'memory',mem,
            'rx',rx,'tx',tx,'pps',pps) FROM vm_samples WHERE agent=?1 AND guest=?2
            AND ts>unixepoch()-3600 ORDER BY bucket DESC LIMIT 13",
            params![q.agent, q.guest],
        )?;
        let evidence = rows(
            &c,
            "SELECT json_object('ts',ts,'note',note) FROM vm_evidence
            WHERE agent=?1 AND guest=?2 AND ts>unixepoch()-86400",
            params![q.agent, q.guest],
        )?;
        return Ok(json!({"samples":series,"evidence":evidence}));
    }
    let logs = rows(
        &c,
        "SELECT json_object('ts',ts,'actor',actor,'action',action,'target',target,'detail',detail)
        FROM vm_log ORDER BY id DESC LIMIT 50",
        [],
    )?;
    let allows=rows(&c,"SELECT json_object('agent',agent,'guest',guest,'rule',rule,'until',until_ts,'reason',reason)
        FROM vm_allow WHERE until_ts>unixepoch() AND (?1='' OR agent=?1) ORDER BY until_ts LIMIT 100",[&q.agent])?;
    let pending: bool = c.query_row(
        "SELECT EXISTS(SELECT 1 FROM vm_refresh WHERE agent=?1 AND expires>unixepoch())",
        [&q.agent],
        |r| r.get(0),
    )?;
    let queued: i64 = c.query_row("SELECT count(*) FROM vm_notify", [], |r| r.get(0))?;
    let bytes: i64 = c.query_row(
        "SELECT page_count*page_size FROM pragma_page_count(),pragma_page_size()",
        [],
        |r| r.get(0),
    )?;
    Ok(
        json!({"policy":policy(&c,&q.agent)?,"logs":logs,"allows":allows,"pending":pending,
        "queued":queued,"notifications":channels_enabled(),"database_bytes":bytes}),
    )
}
