//! Bounded local outbox. Permanent failures are quarantined so they never block the queue head.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use virtmirror_common::sha256_hex;

const MAX_BATCHES: usize = 64;
const MAX_BATCH_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
struct Meta {
    id: String,
    body_sha256: String,
    created_at: String,
    bytes: usize,
}

pub struct Batch {
    pub id: String,
    hash: String,
}

impl Batch {
    pub fn read(&self, dir: &Path) -> Result<Vec<u8>> {
        use std::io::Read;
        let mut body = Vec::new();
        std::fs::File::open(dir.join(format!("{}.bin", self.id)))?
            .take(MAX_BATCH_BYTES as u64 + 1)
            .read_to_end(&mut body)?;
        anyhow::ensure!(
            body.len() <= MAX_BATCH_BYTES && sha256_hex(&body) == self.hash,
            "补传数据校验失败"
        );
        Ok(body)
    }
}

pub fn enqueue(dir: &Path, id: &str, body: &[u8]) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    if body.len() > MAX_BATCH_BYTES {
        anyhow::bail!("批次过大 {} bytes", body.len());
    }
    // Evict oldest if over capacity
    let mut existing = list(dir)?;
    while existing.len() >= MAX_BATCHES {
        if let Some(old) = existing.first() {
            remove(dir, &old.id)?;
            existing.remove(0);
        } else {
            break;
        }
    }
    let meta = Meta {
        id: id.to_string(),
        body_sha256: sha256_hex(body),
        created_at: chrono::Utc::now().to_rfc3339(),
        bytes: body.len(),
    };
    let body_path = dir.join(format!("{id}.bin"));
    let meta_path = dir.join(format!("{id}.json"));
    std::fs::write(&body_path, body)?;
    std::fs::write(&meta_path, serde_json::to_vec_pretty(&meta)?)?;
    Ok(())
}

pub fn list(dir: &Path) -> Result<Vec<Batch>> {
    if !dir.exists() {
        return Ok(vec![]);
    }
    let mut metas: Vec<(PathBuf, Meta)> = Vec::new();
    for ent in std::fs::read_dir(dir)? {
        let ent = ent?;
        let path = ent.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        // skip quarantine folder entries
        let data = std::fs::read_to_string(&path)?;
        if let Ok(m) = serde_json::from_str::<Meta>(&data) {
            metas.push((path, m));
        }
    }
    metas.sort_by(|a, b| a.1.created_at.cmp(&b.1.created_at));
    let mut out = Vec::new();
    for (_, m) in metas {
        if !m.id.is_empty()
            && m.id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        {
            out.push(Batch {
                id: m.id,
                hash: m.body_sha256,
            });
        }
    }
    Ok(out)
}

pub fn remove(dir: &Path, id: &str) -> Result<()> {
    let _ = std::fs::remove_file(dir.join(format!("{id}.bin")));
    let _ = std::fs::remove_file(dir.join(format!("{id}.json")));
    Ok(())
}

pub fn quarantine(dir: &Path, id: &str) -> Result<()> {
    let q = dir.join("quarantine");
    std::fs::create_dir_all(&q)?;
    let _ = std::fs::rename(dir.join(format!("{id}.bin")), q.join(format!("{id}.bin")));
    let _ = std::fs::rename(dir.join(format!("{id}.json")), q.join(format!("{id}.json")));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn enqueue_list_remove() {
        let dir = tempdir().unwrap();
        enqueue(dir.path(), "b1", b"hello").unwrap();
        enqueue(dir.path(), "b2", b"world").unwrap();
        let items = list(dir.path()).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].id, "b1");
        remove(dir.path(), "b1").unwrap();
        assert_eq!(list(dir.path()).unwrap().len(), 1);
    }

    #[test]
    fn quarantine_unblocks_head() {
        let dir = tempdir().unwrap();
        enqueue(dir.path(), "bad", b"x").unwrap();
        enqueue(dir.path(), "good", b"y").unwrap();
        quarantine(dir.path(), "bad").unwrap();
        let items = list(dir.path()).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "good");
    }
}
