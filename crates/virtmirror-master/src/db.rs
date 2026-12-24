use anyhow::{anyhow, Context, Result};
use chrono::{Duration, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;
use virtmirror_common::{
    sha256_hex, AgentCapabilities, ChangeEvent, Finding, GuestRecord, HostSnapshot, IpObservation,
};

pub struct Db {
    pub(crate) conn: Mutex<Connection>,
}

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path).with_context(|| format!("open db {}", path.display()))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA foreign_keys=ON;
             PRAGMA temp_store=MEMORY;
             PRAGMA cache_size=-2000;
             PRAGMA mmap_size=0;",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn migrate(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            r#"
CREATE TABLE IF NOT EXISTS schema_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS enroll_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token_hash TEXT NOT NULL UNIQUE,
  label TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  used_by_agent TEXT
);

CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  secret_hash TEXT NOT NULL,
  hostname TEXT NOT NULL,
  label TEXT,
  agent_version TEXT,
  arch TEXT,
  os TEXT,
  has_incus INTEGER NOT NULL DEFAULT 0,
  has_libvirt INTEGER NOT NULL DEFAULT 0,
  has_qemu INTEGER NOT NULL DEFAULT 0,
  inventory_hash TEXT,
  last_seen_at TEXT,
  enrolled_at TEXT NOT NULL,
  revoked_at TEXT,
  last_snapshot_json TEXT
);

CREATE TABLE IF NOT EXISTS nonces (
  nonce TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  used_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS guests (
  agent_id TEXT NOT NULL,
  guest_id TEXT NOT NULL,
  name TEXT NOT NULL,
  project TEXT,
  kind TEXT NOT NULL,
  status TEXT NOT NULL,
  autostart INTEGER,
  config_hash TEXT NOT NULL,
  capability TEXT NOT NULL,
  capability_note TEXT,
  record_json TEXT NOT NULL,
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  deleted_at TEXT,
  PRIMARY KEY (agent_id, guest_id)
);

CREATE TABLE IF NOT EXISTS config_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_id TEXT NOT NULL,
  guest_id TEXT,
  config_hash TEXT NOT NULL,
  snapshot_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_id TEXT NOT NULL,
  guest_id TEXT,
  guest_name TEXT,
  rule_key TEXT NOT NULL,
  rule_version INTEGER NOT NULL,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  detail TEXT NOT NULL,
  expected TEXT,
  actual TEXT,
  detected_at TEXT NOT NULL,
  resolved_at TEXT,
  category TEXT,
  evidence_json TEXT,
  review_status TEXT,
  review_note TEXT,
  reviewed_at TEXT
);

CREATE TABLE IF NOT EXISTS changes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_id TEXT NOT NULL,
  guest_id TEXT,
  guest_name TEXT,
  kind TEXT NOT NULL,
  summary TEXT NOT NULL,
  before_hash TEXT,
  after_hash TEXT,
  diff_json TEXT,
  detected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ingest_batches (
  batch_id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  body_hash TEXT NOT NULL,
  persisted_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_guests_agent ON guests(agent_id);
CREATE INDEX IF NOT EXISTS idx_findings_agent ON findings(agent_id, resolved_at);
CREATE INDEX IF NOT EXISTS idx_changes_agent ON changes(agent_id, detected_at);
CREATE INDEX IF NOT EXISTS idx_nonces_used ON nonces(used_at);
CREATE INDEX IF NOT EXISTS idx_snapshots_agent ON config_snapshots(agent_id, created_at);

CREATE TABLE IF NOT EXISTS guest_traffic (
  agent_id TEXT NOT NULL,
  guest_id TEXT NOT NULL,
  snapshot_json TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (agent_id, guest_id)
);

CREATE TABLE IF NOT EXISTS ip_observations (
  agent_id TEXT NOT NULL,
  guest_id TEXT NOT NULL,
  direction TEXT NOT NULL,
  ip TEXT NOT NULL,
  scope TEXT,
  hit_count INTEGER NOT NULL DEFAULT 0,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  PRIMARY KEY (agent_id, guest_id, direction, ip)
);

CREATE TABLE IF NOT EXISTS host_traffic (
  agent_id TEXT PRIMARY KEY,
  snapshot_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
"#,
        )?;
        // Additive columns for upgrades from 1.0.x
        let _ = conn.execute("ALTER TABLE findings ADD COLUMN category TEXT", []);
        let _ = conn.execute("ALTER TABLE findings ADD COLUMN evidence_json TEXT", []);
        let _ = conn.execute("ALTER TABLE findings ADD COLUMN review_status TEXT", []);
        let _ = conn.execute("ALTER TABLE findings ADD COLUMN review_note TEXT", []);
        let _ = conn.execute("ALTER TABLE findings ADD COLUMN reviewed_at TEXT", []);
        conn.execute(
            "INSERT OR REPLACE INTO schema_meta(key, value) VALUES('version', '2')",
            [],
        )?;
        crate::ai::migrate_ai(&conn)?;
        Self::dedupe_history(&conn)?;
        Self::collapse_duplicate_hosts(&conn)?;
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA shrink_memory;");
        Ok(())
    }

    /// Keep one active registration per hostname. The registration that reported
    /// most recently stays; older duplicates are revoked without touching it.
    fn collapse_duplicate_hosts(conn: &Connection) -> Result<()> {
        let hostnames: Vec<String> = {
            let mut stmt = conn.prepare(
                "SELECT hostname FROM agents WHERE revoked_at IS NULL GROUP BY hostname HAVING COUNT(*) > 1",
            )?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        let now = Utc::now().to_rfc3339();
        for hostname in hostnames {
            let ids: Vec<String> = {
                let mut stmt = conn.prepare(
                    "SELECT id FROM agents
                      WHERE hostname=?1 AND revoked_at IS NULL
                      ORDER BY COALESCE(last_seen_at, enrolled_at) DESC, enrolled_at DESC",
                )?;
                let rows = stmt.query_map(params![hostname], |r| r.get(0))?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            for stale in ids.into_iter().skip(1) {
                conn.execute(
                    "UPDATE agents SET revoked_at=?1 WHERE id=?2 AND revoked_at IS NULL",
                    params![now, stale],
                )?;
                conn.execute(
                    "UPDATE guests SET deleted_at=?1 WHERE agent_id=?2 AND deleted_at IS NULL",
                    params![now, stale],
                )?;
                conn.execute(
                    "UPDATE findings SET resolved_at=?1 WHERE agent_id=?2 AND resolved_at IS NULL",
                    params![now, stale],
                )?;
            }
        }
        Ok(())
    }

    pub fn release_memory(&self) {
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute_batch("PRAGMA shrink_memory;");
        }
        #[cfg(target_os = "linux")]
        unsafe {
            libc_malloc_trim();
        }
    }

    /// Collapse historical write amplification from earlier 1.0.2 candidates.
    fn dedupe_history(conn: &Connection) -> Result<()> {
        // Older host snapshots hashed timestamps, counters and traffic, so identical
        // configurations received a new hash every cycle. Recompute the stable hash
        // from the stored JSON before collapsing duplicates.
        let ids: Vec<i64> = {
            let mut stmt =
                conn.prepare("SELECT id FROM config_snapshots WHERE guest_id IS NULL")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        for id in ids {
            let raw: String = conn.query_row(
                "SELECT snapshot_json FROM config_snapshots WHERE id=?1",
                params![id],
                |r| r.get(0),
            )?;
            if let Some(hash) = virtmirror_common::stable_inventory_hash_json(&raw) {
                conn.execute(
                    "UPDATE config_snapshots SET config_hash=?1 WHERE id=?2",
                    params![hash, id],
                )?;
            }
        }
        conn.execute_batch(
            r#"
DELETE FROM config_snapshots
 WHERE id NOT IN (
   SELECT MAX(id) FROM config_snapshots GROUP BY agent_id, IFNULL(guest_id, ''), config_hash
 );
DELETE FROM findings
 WHERE resolved_at IS NOT NULL
   AND EXISTS (
     SELECT 1 FROM findings open
      WHERE open.resolved_at IS NULL
        AND open.agent_id = findings.agent_id
        AND IFNULL(open.guest_id, '') = IFNULL(findings.guest_id, '')
        AND open.rule_key = findings.rule_key
        AND IFNULL(open.actual, '') = IFNULL(findings.actual, '')
   );
"#,
        )?;
        Ok(())
    }

    pub fn ensure_admin(&self, username: &str, password: &str) -> Result<()> {
        use argon2::{
            password_hash::{PasswordHasher, SaltString},
            Argon2,
        };
        let conn = self.conn.lock().unwrap();
        let exists: Option<i64> = conn
            .query_row(
                "SELECT id FROM admins WHERE username=?1",
                params![username],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_some() {
            return Ok(());
        }
        let salt = SaltString::generate(&mut rand::thread_rng());
        let hash = Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| anyhow!("hash password: {e}"))?
            .to_string();
        conn.execute(
            "INSERT INTO admins(username, password_hash, created_at) VALUES(?1,?2,?3)",
            params![username, hash, Utc::now().to_rfc3339()],
        )?;
        tracing::info!("已创建管理员账号 {}", username);
        Ok(())
    }

    pub fn verify_admin(&self, username: &str, password: &str) -> Result<bool> {
        use argon2::{
            password_hash::{PasswordHash, PasswordVerifier},
            Argon2,
        };
        let conn = self.conn.lock().unwrap();
        let hash: Option<String> = conn
            .query_row(
                "SELECT password_hash FROM admins WHERE username=?1",
                params![username],
                |r| r.get(0),
            )
            .optional()?;
        let Some(hash) = hash else {
            return Ok(false);
        };
        let parsed = PasswordHash::new(&hash).map_err(|e| anyhow!("{e}"))?;
        Ok(Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok())
    }

    pub fn create_enroll_token(
        &self,
        label: Option<&str>,
        ttl_secs: i64,
    ) -> Result<(String, String)> {
        let token = virtmirror_common::random_token(24);
        let token_hash = sha256_hex(token.as_bytes());
        let now = Utc::now();
        let expires = now + Duration::seconds(ttl_secs);
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO enroll_tokens(token_hash, label, created_at, expires_at) VALUES(?1,?2,?3,?4)",
            params![
                token_hash,
                label,
                now.to_rfc3339(),
                expires.to_rfc3339()
            ],
        )?;
        Ok((token, expires.to_rfc3339()))
    }

    pub fn consume_enroll_token(&self, token: &str) -> Result<()> {
        let token_hash = sha256_hex(token.as_bytes());
        let conn = self.conn.lock().unwrap();
        let row: Option<(i64, String, Option<String>)> = conn
            .query_row(
                "SELECT id, expires_at, used_at FROM enroll_tokens WHERE token_hash=?1",
                params![token_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((id, expires_at, used_at)) = row else {
            return Err(anyhow!("登记令牌无效"));
        };
        if used_at.is_some() {
            return Err(anyhow!("登记令牌已使用"));
        }
        let expires = chrono::DateTime::parse_from_rfc3339(&expires_at)
            .map_err(|e| anyhow!("bad expires: {e}"))?
            .with_timezone(&Utc);
        if Utc::now() > expires {
            return Err(anyhow!("登记令牌已过期"));
        }
        conn.execute(
            "UPDATE enroll_tokens SET used_at=?1 WHERE id=?2",
            params![Utc::now().to_rfc3339(), id],
        )?;
        Ok(())
    }

    pub fn create_agent(
        &self,
        hostname: &str,
        version: &str,
        arch: &str,
        os: &str,
        caps: &AgentCapabilities,
    ) -> Result<(String, String)> {
        let agent_id = format!("agt_{}", uuid::Uuid::new_v4().simple());
        let secret = virtmirror_common::random_token(32);
        // v0.1: column secret_hash stores the shared HMAC secret itself (high-entropy).
        // Enroll tokens remain hashed. Rename in a later migration if needed.
        let secret_hash = secret.clone();
        let conn = self.conn.lock().unwrap();
        // A reinstall of the same host must not leave the previous registration active.
        conn.execute(
            "UPDATE agents SET revoked_at=?1 WHERE hostname=?2 AND revoked_at IS NULL",
            params![Utc::now().to_rfc3339(), hostname],
        )?;
        conn.execute(
            "INSERT INTO agents(id, secret_hash, hostname, agent_version, arch, os, has_incus, has_libvirt, has_qemu, enrolled_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                agent_id,
                secret_hash,
                hostname,
                version,
                arch,
                os,
                caps.has_incus as i64,
                caps.has_libvirt as i64,
                caps.has_qemu as i64,
                Utc::now().to_rfc3339()
            ],
        )?;
        Ok((agent_id, secret))
    }

    pub fn agent_secret_hash(&self, agent_id: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, Option<String>)> = conn
            .query_row(
                "SELECT secret_hash, revoked_at FROM agents WHERE id=?1",
                params![agent_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((_, Some(_))) => Ok(None),
            Some((h, None)) => Ok(Some(h)),
            None => Ok(None),
        }
    }

    pub fn check_and_store_nonce(&self, agent_id: &str, nonce: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let exists: Option<String> = conn
            .query_row(
                "SELECT nonce FROM nonces WHERE nonce=?1",
                params![nonce],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_some() {
            return Ok(false);
        }
        conn.execute(
            "INSERT INTO nonces(nonce, agent_id, used_at) VALUES(?1,?2,?3)",
            params![nonce, agent_id, Utc::now().to_rfc3339()],
        )?;
        // prune old nonces (>1 day)
        let cutoff = (Utc::now() - Duration::days(1)).to_rfc3339();
        let _ = conn.execute("DELETE FROM nonces WHERE used_at < ?1", params![cutoff]);
        Ok(true)
    }

    pub fn batch_already_persisted(&self, batch_id: &str, body_hash: &str) -> Result<Option<bool>> {
        let conn = self.conn.lock().unwrap();
        let row: Option<String> = conn
            .query_row(
                "SELECT body_hash FROM ingest_batches WHERE batch_id=?1",
                params![batch_id],
                |r| r.get(0),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some(h) if h == body_hash => Ok(Some(true)),
            Some(_) => Err(anyhow!("Batch content changed")),
        }
    }

    pub fn mark_batch(&self, batch_id: &str, agent_id: &str, body_hash: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO ingest_batches(batch_id, agent_id, body_hash, persisted_at) VALUES(?1,?2,?3,?4)",
            params![batch_id, agent_id, body_hash, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn touch_agent_heartbeat(
        &self,
        agent_id: &str,
        hostname: &str,
        version: &str,
        inventory_hash: &str,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE agents SET last_seen_at=?1, hostname=?2, agent_version=?3, inventory_hash=?4 WHERE id=?5",
            params![
                Utc::now().to_rfc3339(),
                hostname,
                version,
                inventory_hash,
                agent_id
            ],
        )?;
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        Ok(())
    }

    pub fn apply_snapshot(
        &self,
        agent_id: &str,
        snapshot: &HostSnapshot,
        findings: &[Finding],
        changes: &[ChangeEvent],
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let tx = conn.unchecked_transaction()?;
        let now = Utc::now().to_rfc3339();
        let snap_json = serde_json::to_string(snapshot)?;
        // Recompute on the master so an older agent cannot reintroduce volatile hashes.
        let inventory_hash = virtmirror_common::stable_inventory_hash(snapshot);

        tx.execute(
            "UPDATE agents SET last_seen_at=?1, hostname=?2, agent_version=?3, inventory_hash=?4,
             has_incus=?5, has_libvirt=?6, has_qemu=?7, last_snapshot_json=?8 WHERE id=?9",
            params![
                now,
                snapshot.hostname,
                snapshot.agent_version,
                inventory_hash,
                snapshot.has_incus as i64,
                snapshot.has_libvirt as i64,
                snapshot.has_qemu as i64,
                snap_json,
                agent_id
            ],
        )?;

        // Store host config snapshot only when the stable configuration hash changed.
        let prev_host_hash: Option<String> = tx
            .query_row(
                "SELECT config_hash FROM config_snapshots WHERE agent_id=?1 AND guest_id IS NULL ORDER BY id DESC LIMIT 1",
                params![agent_id],
                |r| r.get(0),
            )
            .optional()?;
        if prev_host_hash.as_deref() != Some(inventory_hash.as_str()) {
            tx.execute(
                "INSERT INTO config_snapshots(agent_id, guest_id, config_hash, snapshot_json, created_at) VALUES(?1,NULL,?2,?3,?4)",
                params![agent_id, inventory_hash, snap_json, now],
            )?;
        }

        let seen_ids: Vec<String> = snapshot.guests.iter().map(|g| g.id.clone()).collect();

        for g in &snapshot.guests {
            let rec = serde_json::to_string(g)?;
            let exists: Option<String> = tx
                .query_row(
                    "SELECT config_hash FROM guests WHERE agent_id=?1 AND guest_id=?2",
                    params![agent_id, g.id],
                    |r| r.get(0),
                )
                .optional()?;
            let config_changed = exists.as_deref() != Some(g.raw_config_hash.as_str());
            if exists.is_some() {
                tx.execute(
                    "UPDATE guests SET name=?1, project=?2, kind=?3, status=?4, autostart=?5, config_hash=?6,
                     capability=?7, capability_note=?8, record_json=?9, last_seen_at=?10, deleted_at=NULL
                     WHERE agent_id=?11 AND guest_id=?12",
                    params![
                        g.name,
                        g.project,
                        g.kind.as_str(),
                        g.status.as_str(),
                        g.autostart.map(|b| b as i64),
                        g.raw_config_hash,
                        g.capability.as_str(),
                        g.capability_note,
                        rec,
                        now,
                        agent_id,
                        g.id
                    ],
                )?;
            } else {
                tx.execute(
                    "INSERT INTO guests(agent_id, guest_id, name, project, kind, status, autostart, config_hash,
                     capability, capability_note, record_json, first_seen_at, last_seen_at)
                     VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?12)",
                    params![
                        agent_id,
                        g.id,
                        g.name,
                        g.project,
                        g.kind.as_str(),
                        g.status.as_str(),
                        g.autostart.map(|b| b as i64),
                        g.raw_config_hash,
                        g.capability.as_str(),
                        g.capability_note,
                        rec,
                        now
                    ],
                )?;
            }
            if config_changed {
                tx.execute(
                    "INSERT INTO config_snapshots(agent_id, guest_id, config_hash, snapshot_json, created_at) VALUES(?1,?2,?3,?4,?5)",
                    params![agent_id, g.id, g.raw_config_hash, rec, now],
                )?;
            }
        }

        // Only mark missing guests when inventory is complete & trustworthy
        if snapshot.inventory_complete {
            if seen_ids.is_empty() {
                tx.execute(
                    "UPDATE guests SET deleted_at=?1 WHERE agent_id=?2 AND deleted_at IS NULL",
                    params![now, agent_id],
                )?;
            } else {
                let placeholders: Vec<String> = seen_ids.iter().map(|_| "?".into()).collect();
                let sql = format!(
                    "UPDATE guests SET deleted_at=?1 WHERE agent_id=?2 AND deleted_at IS NULL AND guest_id NOT IN ({})",
                    placeholders.join(",")
                );
                let mut stmt = tx.prepare(&sql)?;
                let mut vals: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
                vals.push(Box::new(now.clone()));
                vals.push(Box::new(agent_id.to_string()));
                for id in &seen_ids {
                    vals.push(Box::new(id.clone()));
                }
                let refs: Vec<&dyn rusqlite::types::ToSql> =
                    vals.iter().map(|v| v.as_ref()).collect();
                stmt.execute(refs.as_slice())?;
            }
        }

        // Keep unchanged open findings in place. Resolve only those no longer observed.
        let mut open_ids: BTreeMap<(String, String, String), i64> = BTreeMap::new();
        {
            let mut stmt = tx.prepare(
                "SELECT id, guest_id, rule_key, actual, title FROM findings
                 WHERE agent_id=?1 AND resolved_at IS NULL",
            )?;
            let rows = stmt.query_map(params![agent_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })?;
            for row in rows {
                let (id, gid, rule, actual, title) = row?;
                open_ids.insert((gid, rule, actual.unwrap_or(title)), id);
            }
        }
        let mut seen_ids = Vec::new();
        for f in findings {
            let key = (
                f.guest_id.clone().unwrap_or_default(),
                f.rule_key.clone(),
                f.actual.clone().unwrap_or_else(|| f.title.clone()),
            );
            if let Some(id) = open_ids.remove(&key) {
                tx.execute(
                    "UPDATE findings SET guest_name=?1, rule_version=?2, severity=?3, title=?4, detail=?5,
                     expected=?6, actual=?7, category=?8, evidence_json=?9 WHERE id=?10",
                    params![
                        f.guest_name,
                        f.rule_version as i64,
                        f.severity.as_str(),
                        f.title,
                        f.detail,
                        f.expected,
                        f.actual,
                        f.category,
                        f.evidence.as_ref().map(|v| v.to_string()),
                        id
                    ],
                )?;
                seen_ids.push(id);
            } else {
                tx.execute(
                    "INSERT INTO findings(agent_id, guest_id, guest_name, rule_key, rule_version, severity, title, detail, expected, actual, detected_at, category, evidence_json, review_status)
                     VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,'pending')",
                    params![
                        agent_id,
                        f.guest_id,
                        f.guest_name,
                        f.rule_key,
                        f.rule_version as i64,
                        f.severity.as_str(),
                        f.title,
                        f.detail,
                        f.expected,
                        f.actual,
                        f.detected_at.to_rfc3339(),
                        f.category,
                        f.evidence.as_ref().map(|v| v.to_string())
                    ],
                )?;
            }
        }
        for id in open_ids.values() {
            tx.execute(
                "UPDATE findings SET resolved_at=?1 WHERE id=?2",
                params![now, id],
            )?;
        }
        let _ = seen_ids;

        self.persist_traffic_tx(&tx, agent_id, snapshot, &now)?;

        for c in changes {
            tx.execute(
                "INSERT INTO changes(agent_id, guest_id, guest_name, kind, summary, before_hash, after_hash, diff_json, detected_at)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    agent_id,
                    c.guest_id,
                    c.guest_name,
                    c.kind.as_str(),
                    c.summary,
                    c.before_hash,
                    c.after_hash,
                    c.diff_json.as_ref().map(|v| v.to_string()),
                    c.detected_at.to_rfc3339()
                ],
            )?;
        }

        tx.commit()?;
        // Passive checkpoint avoids rewriting the whole WAL on every report.
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        Ok(())
    }

    pub fn previous_guests(&self, agent_id: &str) -> Result<Vec<GuestRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT record_json FROM guests WHERE agent_id=?1 AND deleted_at IS NULL")?;
        let rows = stmt.query_map(params![agent_id], |r| {
            let s: String = r.get(0)?;
            Ok(s)
        })?;
        let mut out = Vec::new();
        for row in rows {
            let s = row?;
            if let Ok(g) = serde_json::from_str::<GuestRecord>(&s) {
                out.push(g);
            }
        }
        Ok(out)
    }

    pub fn list_agents(&self) -> Result<Vec<serde_json::Value>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, hostname, label, agent_version, arch, os, has_incus, has_libvirt, has_qemu,
                    inventory_hash, last_seen_at, enrolled_at, revoked_at,
                    (SELECT COUNT(*) FROM guests g WHERE g.agent_id=agents.id AND g.deleted_at IS NULL) as guest_count,
                    (SELECT COUNT(*) FROM findings f WHERE f.agent_id=agents.id AND f.resolved_at IS NULL) as open_findings
             FROM agents WHERE revoked_at IS NULL ORDER BY hostname",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(serde_json::json!({
                "id": r.get::<_, String>(0)?,
                "hostname": r.get::<_, String>(1)?,
                "label": r.get::<_, Option<String>>(2)?,
                "agent_version": r.get::<_, Option<String>>(3)?,
                "arch": r.get::<_, Option<String>>(4)?,
                "os": r.get::<_, Option<String>>(5)?,
                "has_incus": r.get::<_, i64>(6)? == 1,
                "has_libvirt": r.get::<_, i64>(7)? == 1,
                "has_qemu": r.get::<_, i64>(8)? == 1,
                "inventory_hash": r.get::<_, Option<String>>(9)?,
                "last_seen_at": r.get::<_, Option<String>>(10)?,
                "enrolled_at": r.get::<_, String>(11)?,
                "revoked_at": r.get::<_, Option<String>>(12)?,
                "guest_count": r.get::<_, i64>(13)?,
                "open_findings": r.get::<_, i64>(14)?,
            }))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_guests(&self, agent_id: Option<&str>) -> Result<Vec<serde_json::Value>> {
        let conn = self.conn.lock().unwrap();
        let sql = if agent_id.is_some() {
            "SELECT agent_id, guest_id, name, project, kind, status, autostart, config_hash, capability, capability_note, record_json, last_seen_at
             FROM guests WHERE deleted_at IS NULL AND agent_id=?1 ORDER BY name"
        } else {
            "SELECT agent_id, guest_id, name, project, kind, status, autostart, config_hash, capability, capability_note, record_json, last_seen_at
             FROM guests WHERE deleted_at IS NULL
               AND agent_id IN (SELECT id FROM agents WHERE revoked_at IS NULL)
             ORDER BY name"
        };
        let mut stmt = conn.prepare(sql)?;
        let map_row = |r: &rusqlite::Row| -> rusqlite::Result<serde_json::Value> {
            let record_json: String = r.get(10)?;
            let record: serde_json::Value =
                serde_json::from_str(&record_json).unwrap_or(serde_json::Value::Null);
            Ok(serde_json::json!({
                "agent_id": r.get::<_, String>(0)?,
                "guest_id": r.get::<_, String>(1)?,
                "name": r.get::<_, String>(2)?,
                "project": r.get::<_, Option<String>>(3)?,
                "kind": r.get::<_, String>(4)?,
                "status": r.get::<_, String>(5)?,
                "autostart": r.get::<_, Option<i64>>(6)?.map(|v| v == 1),
                "config_hash": r.get::<_, String>(7)?,
                "capability": r.get::<_, String>(8)?,
                "capability_note": r.get::<_, Option<String>>(9)?,
                "record": record,
                "last_seen_at": r.get::<_, String>(11)?,
            }))
        };
        let mut out = Vec::new();
        if let Some(aid) = agent_id {
            for row in stmt.query_map(params![aid], map_row)? {
                out.push(row?);
            }
        } else {
            for row in stmt.query_map([], map_row)? {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn list_findings(&self, open_only: bool) -> Result<Vec<serde_json::Value>> {
        let conn = self.conn.lock().unwrap();
        let sql = if open_only {
            "SELECT id, agent_id, guest_id, guest_name, rule_key, rule_version, severity, title, detail, expected, actual, detected_at, resolved_at, category, evidence_json, review_status, review_note, reviewed_at
             FROM findings WHERE resolved_at IS NULL
               AND agent_id IN (SELECT id FROM agents WHERE revoked_at IS NULL)
             ORDER BY detected_at DESC LIMIT 800"
        } else {
            "SELECT id, agent_id, guest_id, guest_name, rule_key, rule_version, severity, title, detail, expected, actual, detected_at, resolved_at, category, evidence_json, review_status, review_note, reviewed_at
             FROM findings ORDER BY detected_at DESC LIMIT 800"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([], |r| {
            let ev: Option<String> = r.get(14)?;
            Ok(serde_json::json!({
                "id": r.get::<_, i64>(0)?,
                "agent_id": r.get::<_, String>(1)?,
                "guest_id": r.get::<_, Option<String>>(2)?,
                "guest_name": r.get::<_, Option<String>>(3)?,
                "rule_key": r.get::<_, String>(4)?,
                "rule_version": r.get::<_, i64>(5)?,
                "severity": r.get::<_, String>(6)?,
                "title": r.get::<_, String>(7)?,
                "detail": r.get::<_, String>(8)?,
                "expected": r.get::<_, Option<String>>(9)?,
                "actual": r.get::<_, Option<String>>(10)?,
                "detected_at": r.get::<_, String>(11)?,
                "resolved_at": r.get::<_, Option<String>>(12)?,
                "category": r.get::<_, Option<String>>(13)?,
                "evidence": ev.and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok()),
                "review_status": r.get::<_, Option<String>>(15)?.unwrap_or_else(|| "pending".into()),
                "review_note": r.get::<_, Option<String>>(16)?,
                "reviewed_at": r.get::<_, Option<String>>(17)?,
            }))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_changes(&self, limit: i64) -> Result<Vec<serde_json::Value>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, agent_id, guest_id, guest_name, kind, summary, before_hash, after_hash, diff_json, detected_at
             FROM changes ORDER BY detected_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], |r| {
            let diff: Option<String> = r.get(8)?;
            Ok(serde_json::json!({
                "id": r.get::<_, i64>(0)?,
                "agent_id": r.get::<_, String>(1)?,
                "guest_id": r.get::<_, Option<String>>(2)?,
                "guest_name": r.get::<_, Option<String>>(3)?,
                "kind": r.get::<_, String>(4)?,
                "summary": r.get::<_, String>(5)?,
                "before_hash": r.get::<_, Option<String>>(6)?,
                "after_hash": r.get::<_, Option<String>>(7)?,
                "diff": diff.and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok()),
                "detected_at": r.get::<_, String>(9)?,
            }))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn dashboard_stats(&self) -> Result<serde_json::Value> {
        let conn = self.conn.lock().unwrap();
        let agents: i64 = conn.query_row(
            "SELECT COUNT(*) FROM agents WHERE revoked_at IS NULL",
            [],
            |r| r.get(0),
        )?;
        let guests: i64 = conn.query_row(
            "SELECT COUNT(*) FROM guests WHERE deleted_at IS NULL
               AND agent_id IN (SELECT id FROM agents WHERE revoked_at IS NULL)",
            [],
            |r| r.get(0),
        )?;
        let findings: i64 = conn.query_row(
            "SELECT COUNT(*) FROM findings WHERE resolved_at IS NULL
               AND agent_id IN (SELECT id FROM agents WHERE revoked_at IS NULL)",
            [],
            |r| r.get(0),
        )?;
        let critical: i64 = conn.query_row(
            "SELECT COUNT(*) FROM findings WHERE resolved_at IS NULL AND severity IN ('high','critical')
               AND agent_id IN (SELECT id FROM agents WHERE revoked_at IS NULL)",
            [],
            |r| r.get(0),
        )?;
        let changes_24h: i64 = conn.query_row(
            "SELECT COUNT(*) FROM changes WHERE detected_at >= ?1",
            params![(Utc::now() - Duration::hours(24)).to_rfc3339()],
            |r| r.get(0),
        )?;
        Ok(serde_json::json!({
            "agents": agents,
            "guests": guests,
            "open_findings": findings,
            "high_findings": critical,
            "changes_24h": changes_24h,
        }))
    }

    pub fn revoke_agent(&self, agent_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE agents SET revoked_at=?1 WHERE id=?2",
            params![Utc::now().to_rfc3339(), agent_id],
        )?;
        Ok(())
    }

    pub fn compact_history(&self, retention_days: i64) -> Result<u64> {
        let cutoff = (Utc::now() - Duration::days(retention_days)).to_rfc3339();
        let conn = self.conn.lock().unwrap();
        let mut n = 0u64;
        n += conn.execute(
            "DELETE FROM config_snapshots WHERE created_at < ?1 AND id NOT IN (
                SELECT MAX(id) FROM config_snapshots GROUP BY agent_id, guest_id
             )",
            params![cutoff],
        )? as u64;
        n += conn.execute(
            "DELETE FROM findings WHERE resolved_at IS NOT NULL AND resolved_at < ?1",
            params![cutoff],
        )? as u64;
        n += conn.execute("DELETE FROM nonces WHERE used_at < ?1", params![cutoff])? as u64;
        let ip_cut = (Utc::now() - Duration::days(7)).to_rfc3339();
        n += conn.execute(
            "DELETE FROM ip_observations WHERE last_seen < ?1",
            params![ip_cut],
        )? as u64;
        Ok(n)
    }

    fn persist_traffic_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        agent_id: &str,
        snapshot: &HostSnapshot,
        now: &str,
    ) -> Result<()> {
        let host_json = serde_json::to_string(&snapshot.traffic)?;
        tx.execute(
            "INSERT INTO host_traffic(agent_id, snapshot_json, updated_at) VALUES(?1,?2,?3)
             ON CONFLICT(agent_id) DO UPDATE SET snapshot_json=excluded.snapshot_json, updated_at=excluded.updated_at",
            params![agent_id, host_json, now],
        )?;
        for g in &snapshot.traffic.guests {
            let rec = serde_json::to_string(g)?;
            tx.execute(
                "INSERT INTO guest_traffic(agent_id, guest_id, snapshot_json, updated_at) VALUES(?1,?2,?3,?4)
                 ON CONFLICT(agent_id, guest_id) DO UPDATE SET snapshot_json=excluded.snapshot_json, updated_at=excluded.updated_at",
                params![agent_id, g.guest_id, rec, now],
            )?;
            merge_ips(tx, agent_id, &g.guest_id, "source", &g.source_ips, now)?;
            merge_ips(tx, agent_id, &g.guest_id, "dest", &g.dest_ips, now)?;
            prune_ips(tx, agent_id, &g.guest_id, "source")?;
            prune_ips(tx, agent_id, &g.guest_id, "dest")?;
        }
        Ok(())
    }

    pub fn list_traffic(&self, agent_id: Option<&str>) -> Result<Vec<serde_json::Value>> {
        let conn = self.conn.lock().unwrap();
        let sql = if agent_id.is_some() {
            "SELECT t.agent_id, t.guest_id, t.snapshot_json, t.updated_at, g.name, g.kind, g.status
             FROM guest_traffic t LEFT JOIN guests g ON g.agent_id=t.agent_id AND g.guest_id=t.guest_id
             WHERE t.agent_id=?1 ORDER BY g.name"
        } else {
            "SELECT t.agent_id, t.guest_id, t.snapshot_json, t.updated_at, g.name, g.kind, g.status
             FROM guest_traffic t LEFT JOIN guests g ON g.agent_id=t.agent_id AND g.guest_id=t.guest_id
             ORDER BY g.name"
        };
        let mut stmt = conn.prepare(sql)?;
        let map_row = |r: &rusqlite::Row| -> rusqlite::Result<serde_json::Value> {
            let snap: String = r.get(2)?;
            let traffic: serde_json::Value =
                serde_json::from_str(&snap).unwrap_or(serde_json::Value::Null);
            Ok(serde_json::json!({
                "agent_id": r.get::<_, String>(0)?,
                "guest_id": r.get::<_, String>(1)?,
                "updated_at": r.get::<_, String>(3)?,
                "name": r.get::<_, Option<String>>(4)?,
                "kind": r.get::<_, Option<String>>(5)?,
                "status": r.get::<_, Option<String>>(6)?,
                "traffic": traffic,
            }))
        };
        let mut out = Vec::new();
        if let Some(aid) = agent_id {
            for row in stmt.query_map(params![aid], map_row)? {
                out.push(row?);
            }
        } else {
            for row in stmt.query_map([], map_row)? {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn guest_detail(
        &self,
        agent_id: &str,
        guest_id: &str,
    ) -> Result<Option<serde_json::Value>> {
        let conn = self.conn.lock().unwrap();
        let rec: Option<(String, String, String, String, String)> = conn
            .query_row(
                "SELECT name, kind, status, record_json, last_seen_at FROM guests WHERE agent_id=?1 AND guest_id=?2",
                params![agent_id, guest_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((name, kind, status, record_json, last_seen)) = rec else {
            return Ok(None);
        };
        let traffic_json: Option<String> = conn
            .query_row(
                "SELECT snapshot_json FROM guest_traffic WHERE agent_id=?1 AND guest_id=?2",
                params![agent_id, guest_id],
                |r| r.get(0),
            )
            .optional()?;
        let mut ip_stmt = conn.prepare(
            "SELECT direction, ip, scope, hit_count, first_seen, last_seen FROM ip_observations
             WHERE agent_id=?1 AND guest_id=?2 ORDER BY last_seen DESC LIMIT 200",
        )?;
        let ips: Vec<serde_json::Value> = ip_stmt
            .query_map(params![agent_id, guest_id], |r| {
                Ok(serde_json::json!({
                    "direction": r.get::<_, String>(0)?,
                    "ip": r.get::<_, String>(1)?,
                    "scope": r.get::<_, Option<String>>(2)?,
                    "hit_count": r.get::<_, i64>(3)?,
                    "first_seen": r.get::<_, String>(4)?,
                    "last_seen": r.get::<_, String>(5)?,
                }))
            })?
            .filter_map(|r| r.ok())
            .collect();
        let findings: Vec<serde_json::Value> = {
            let mut stmt = conn.prepare(
                "SELECT id, rule_key, severity, title, detail, category, review_status, detected_at
                 FROM findings WHERE agent_id=?1 AND guest_id=?2 AND resolved_at IS NULL ORDER BY id DESC LIMIT 80",
            )?;
            let rows = stmt.query_map(params![agent_id, guest_id], |r| {
                Ok(serde_json::json!({
                    "id": r.get::<_, i64>(0)?,
                    "rule_key": r.get::<_, String>(1)?,
                    "severity": r.get::<_, String>(2)?,
                    "title": r.get::<_, String>(3)?,
                    "detail": r.get::<_, String>(4)?,
                    "category": r.get::<_, Option<String>>(5)?,
                    "review_status": r.get::<_, Option<String>>(6)?,
                    "detected_at": r.get::<_, String>(7)?,
                }))
            })?;
            rows.filter_map(|r| r.ok()).collect()
        };
        Ok(Some(serde_json::json!({
            "agent_id": agent_id,
            "guest_id": guest_id,
            "name": name,
            "kind": kind,
            "status": status,
            "last_seen_at": last_seen,
            "record": serde_json::from_str::<serde_json::Value>(&record_json).unwrap_or(serde_json::Value::Null),
            "traffic": traffic_json.and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok()),
            "ip_history": ips,
            "findings": findings,
        })))
    }

    pub fn host_traffic(&self, agent_id: &str) -> Result<Option<serde_json::Value>> {
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT snapshot_json, updated_at FROM host_traffic WHERE agent_id=?1",
                params![agent_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(s, t)| {
            serde_json::json!({
                "updated_at": t,
                "traffic": serde_json::from_str::<serde_json::Value>(&s).unwrap_or(serde_json::Value::Null),
            })
        }))
    }

    pub fn review_finding(&self, id: i64, status: &str, note: Option<&str>) -> Result<()> {
        let allowed = ["pending", "confirmed", "false_positive", "accepted"];
        if !allowed.contains(&status) {
            anyhow::bail!("无效复核状态");
        }
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "UPDATE findings SET review_status=?1, review_note=?2, reviewed_at=?3 WHERE id=?4",
            params![status, note, Utc::now().to_rfc3339(), id],
        )?;
        if n == 0 {
            anyhow::bail!("发现不存在");
        }
        Ok(())
    }

    pub fn dashboard_stats_ext(&self) -> Result<serde_json::Value> {
        let mut v = self.dashboard_stats()?;
        let conn = self.conn.lock().unwrap();
        let pending: i64 = conn.query_row(
            "SELECT COUNT(*) FROM findings WHERE resolved_at IS NULL AND IFNULL(review_status,'pending')='pending'
               AND agent_id IN (SELECT id FROM agents WHERE revoked_at IS NULL)",
            [],
            |r| r.get(0),
        )?;
        let traffic_hosts: i64 =
            conn.query_row("SELECT COUNT(*) FROM host_traffic", [], |r| r.get(0))?;
        if let Some(obj) = v.as_object_mut() {
            obj.insert("pending_reviews".into(), serde_json::json!(pending));
            obj.insert("traffic_hosts".into(), serde_json::json!(traffic_hosts));
        }
        Ok(v)
    }
}

fn merge_ips(
    tx: &rusqlite::Transaction<'_>,
    agent_id: &str,
    guest_id: &str,
    direction: &str,
    ips: &[IpObservation],
    now: &str,
) -> Result<()> {
    for ip in ips {
        tx.execute(
            "INSERT INTO ip_observations(agent_id, guest_id, direction, ip, scope, hit_count, first_seen, last_seen)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?7)
             ON CONFLICT(agent_id, guest_id, direction, ip) DO UPDATE SET
               hit_count=hit_count+excluded.hit_count,
               last_seen=excluded.last_seen,
               scope=excluded.scope",
            params![
                agent_id,
                guest_id,
                direction,
                ip.ip,
                ip.scope,
                ip.count as i64,
                now
            ],
        )?;
    }
    Ok(())
}

fn prune_ips(
    tx: &rusqlite::Transaction<'_>,
    agent_id: &str,
    guest_id: &str,
    direction: &str,
) -> Result<()> {
    tx.execute(
        "DELETE FROM ip_observations WHERE agent_id=?1 AND guest_id=?2 AND direction=?3 AND ip NOT IN (
            SELECT ip FROM ip_observations WHERE agent_id=?1 AND guest_id=?2 AND direction=?3
            ORDER BY last_seen DESC LIMIT 80
         )",
        params![agent_id, guest_id, direction],
    )?;
    Ok(())
}

#[cfg(target_os = "linux")]
unsafe fn libc_malloc_trim() {
    extern "C" {
        fn malloc_trim(pad: usize) -> i32;
    }
    let _ = malloc_trim(0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use virtmirror_common::{
        AgentCapabilities, Capability, GuestKind, GuestRecord, GuestStatus, HostSnapshot, Severity,
        TrafficReport,
    };

    fn guest(hash: &str) -> GuestRecord {
        GuestRecord {
            id: "incus:default:u24-priv".into(),
            name: "u24-priv".into(),
            project: Some("default".into()),
            kind: GuestKind::IncusLxc,
            status: GuestStatus::Running,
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
            security: Default::default(),
            raw_config_hash: hash.into(),
            capability: Capability::Collected,
            capability_note: None,
            collected_at: Utc::now(),
            rx_bytes: Some(1),
            tx_bytes: Some(2),
        }
    }

    fn snap(hash: &str, cfg: &str) -> HostSnapshot {
        HostSnapshot {
            hostname: "h1".into(),
            collected_at: Utc::now(),
            agent_version: "1.0.2".into(),
            has_incus: true,
            has_libvirt: false,
            has_qemu: false,
            guests: vec![guest(cfg)],
            listening_ports: vec![],
            firewall_rules: vec![],
            inventory_complete: true,
            inventory_errors: vec![],
            inventory_hash: hash.into(),
            traffic_hash: "t".into(),
            traffic: TrafficReport::default(),
            udp_ephemeral_low: Some(1024),
            udp_ephemeral_high: Some(65535),
        }
    }

    fn finding() -> Finding {
        Finding {
            rule_key: "incus.privileged".into(),
            rule_version: 2,
            severity: Severity::Critical,
            guest_id: Some("incus:default:u24-priv".into()),
            guest_name: Some("u24-priv".into()),
            title: "特权容器".into(),
            detail: "privileged".into(),
            expected: Some("false".into()),
            actual: Some("true".into()),
            detected_at: Utc::now(),
            category: "isolation".into(),
            evidence: None,
        }
    }

    #[test]
    fn unchanged_config_does_not_multiply_snapshots_or_findings() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        db.migrate().unwrap();
        let s = snap("cfg-host", "cfg-guest");
        let f = finding();
        db.apply_snapshot("agt", &s, std::slice::from_ref(&f), &[])
            .unwrap();
        db.apply_snapshot("agt", &s, std::slice::from_ref(&f), &[])
            .unwrap();
        db.apply_snapshot("agt", &s, &[f], &[]).unwrap();
        let conn = db.conn.lock().unwrap();
        let snaps: i64 = conn
            .query_row("SELECT COUNT(*) FROM config_snapshots", [], |r| r.get(0))
            .unwrap();
        let open: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM findings WHERE resolved_at IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let resolved: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM findings WHERE resolved_at IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(snaps, 2, "one host snapshot and one guest snapshot");
        assert_eq!(open, 1);
        assert_eq!(resolved, 0);
    }

    #[test]
    fn collapses_host_snapshots_that_only_differed_by_volatile_fields() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        db.migrate().unwrap();
        let mut first = snap("old-volatile-1", "cfg");
        first
            .firewall_rules
            .push(virtmirror_common::FirewallRuleSummary {
                family: "ip".into(),
                table: "filter".into(),
                chain: "FORWARD".into(),
                handle: None,
                expression: "tcp dport 22 counter packets 1 bytes 10 accept".into(),
                related_guest: None,
            });
        let mut second = first.clone();
        second.collected_at = Utc::now() + Duration::seconds(30);
        second.inventory_hash = "old-volatile-2".into();
        second.firewall_rules[0].expression =
            "tcp dport 22 counter packets 9 bytes 900 accept".into();
        first.udp_ephemeral_low = Some(1024);
        first.udp_ephemeral_high = Some(65535);
        second.udp_ephemeral_low = Some(1024);
        second.udp_ephemeral_high = Some(65535);
        first
            .listening_ports
            .push(virtmirror_common::HostListeningPort {
                protocol: "udp".into(),
                address: "0.0.0.0".into(),
                port: 1404,
                process: Some("systemd-timesyn".into()),
                pid: Some(11),
            });
        second
            .listening_ports
            .push(virtmirror_common::HostListeningPort {
                protocol: "udp".into(),
                address: "0.0.0.0".into(),
                port: 30948,
                process: Some("systemd-timesyn".into()),
                pid: Some(11),
            });
        {
            let conn = db.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO agents(id, secret_hash, hostname, enrolled_at) VALUES('agt','s','h',?1)",
                params![Utc::now().to_rfc3339()],
            )
            .unwrap();
            for snap in [&first, &second] {
                conn.execute(
                    "INSERT INTO config_snapshots(agent_id, guest_id, config_hash, snapshot_json, created_at)
                     VALUES('agt', NULL, ?1, ?2, ?3)",
                    params![
                        snap.inventory_hash,
                        serde_json::to_string(snap).unwrap(),
                        snap.collected_at.to_rfc3339()
                    ],
                )
                .unwrap();
            }
        }
        db.migrate().unwrap();
        let conn = db.conn.lock().unwrap();
        let snaps: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM config_snapshots WHERE guest_id IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(snaps, 1);
    }

    #[test]
    fn collapses_host_snapshots_that_only_differed_by_duplicate_docker_rules() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        db.migrate().unwrap();
        let mut once = snap("dup-fw-1", "cfg");
        once.firewall_rules
            .push(virtmirror_common::FirewallRuleSummary {
                family: "ip".into(),
                table: "filter".into(),
                chain: "DOCKER".into(),
                handle: None,
                expression:
                    "ip daddr 172.17.0.2 iifname != \"docker0\" counter packets 1 bytes 2 drop"
                        .into(),
                related_guest: None,
            });
        let mut thrice = once.clone();
        thrice.inventory_hash = "dup-fw-3".into();
        thrice.collected_at = Utc::now() + Duration::seconds(30);
        for addr in ["172.18.0.3", "172.19.0.4"] {
            thrice
                .firewall_rules
                .push(virtmirror_common::FirewallRuleSummary {
                    family: "ip".into(),
                    table: "filter".into(),
                    chain: "DOCKER".into(),
                    handle: None,
                    expression: format!(
                        "ip daddr {addr} iifname != \"docker0\" counter packets 3 bytes 4 drop"
                    ),
                    related_guest: None,
                });
        }
        let mut changed = once.clone();
        changed.inventory_hash = "dup-fw-real".into();
        changed.collected_at = Utc::now() + Duration::seconds(60);
        changed
            .firewall_rules
            .push(virtmirror_common::FirewallRuleSummary {
                family: "ip".into(),
                table: "filter".into(),
                chain: "DOCKER".into(),
                handle: None,
                expression: "tcp dport 443 accept".into(),
                related_guest: None,
            });
        {
            let conn = db.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO agents(id, secret_hash, hostname, enrolled_at) VALUES('agt','s','h',?1)",
                params![Utc::now().to_rfc3339()],
            )
            .unwrap();
            for item in [&once, &thrice, &changed] {
                conn.execute(
                    "INSERT INTO config_snapshots(agent_id, guest_id, config_hash, snapshot_json, created_at)
                     VALUES('agt', NULL, ?1, ?2, ?3)",
                    params![
                        item.inventory_hash,
                        serde_json::to_string(item).unwrap(),
                        item.collected_at.to_rfc3339()
                    ],
                )
                .unwrap();
            }
        }
        db.migrate().unwrap();
        let conn = db.conn.lock().unwrap();
        let snaps: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM config_snapshots WHERE guest_id IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(snaps, 2, "multiplicity collapses, a distinct rule remains");
    }

    #[test]
    fn reenroll_same_hostname_revokes_previous_agent() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        db.migrate().unwrap();
        let caps = AgentCapabilities {
            has_incus: true,
            has_libvirt: false,
            has_qemu: false,
        };
        let (first, _) = db
            .create_agent("same-host", "1.0.2", "x86_64", "linux", &caps)
            .unwrap();
        let (second, _) = db
            .create_agent("same-host", "1.0.2", "x86_64", "linux", &caps)
            .unwrap();
        assert_ne!(first, second);
        let listed = db.list_agents().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["id"], second);
        let conn = db.conn.lock().unwrap();
        let revoked: Option<String> = conn
            .query_row(
                "SELECT revoked_at FROM agents WHERE id=?1",
                params![first],
                |r| r.get(0),
            )
            .unwrap();
        assert!(revoked.is_some());
    }

    #[test]
    fn startup_keeps_the_registration_that_reported_last() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        db.migrate().unwrap();
        {
            let conn = db.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO agents(id, secret_hash, hostname, enrolled_at, last_seen_at)
                 VALUES('agt_old','s','vm-2','2026-12-24T09:00:00Z','2026-12-24T09:39:00Z')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO agents(id, secret_hash, hostname, enrolled_at, last_seen_at)
                 VALUES('agt_new','s','vm-2','2026-12-24T09:40:00Z','2026-12-24T10:10:00Z')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO guests(agent_id, guest_id, name, kind, status, config_hash, capability, record_json, first_seen_at, last_seen_at)
                 VALUES('agt_new','g1','u24','incus_lxc','running','h','collected','{}','2026-12-24T10:10:00Z','2026-12-24T10:10:00Z')",
                [],
            )
            .unwrap();
        }
        db.migrate().unwrap();
        let listed = db.list_agents().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["id"], "agt_new");
        let guests = db.list_guests(None).unwrap();
        assert_eq!(guests.len(), 1);
        assert_eq!(guests[0]["agent_id"], "agt_new");
    }
}
