use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;
use virtmirror_common::{hmac_sign, random_nonce, signing_string, IngestResponse};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub master_url: String,
    pub agent_id: String,
    pub agent_secret: String,
    pub collect_interval_secs: u64,
    pub heartbeat_interval_secs: u64,
}

pub fn save_config(data_dir: &Path, cfg: &AgentConfig) -> Result<()> {
    std::fs::create_dir_all(data_dir)?;
    let path = data_dir.join("config.json");
    let tmp = data_dir.join("config.json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(cfg)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&tmp)?.permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(&tmp, perms)?;
    }
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

pub fn load_config(data_dir: &Path) -> Result<AgentConfig> {
    let path = data_dir.join("config.json");
    let data =
        std::fs::read_to_string(&path).with_context(|| format!("读取 {}", path.display()))?;
    Ok(serde_json::from_str(&data)?)
}

pub struct AgentHttp {
    cfg: AgentConfig,
    client: reqwest::Client,
}

#[derive(Debug, Error)]
pub enum IngestError {
    #[error("permanent HTTP {status}: {body}")]
    Permanent { status: u16, body: String },
    #[error("transient HTTP {status}: {body}")]
    Transient { status: u16, body: String },
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl IngestError {
    pub fn is_permanent(&self) -> bool {
        matches!(self, Self::Permanent { .. })
    }
}

impl AgentHttp {
    pub fn new(cfg: AgentConfig) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .build()?;
        Ok(Self { cfg, client })
    }

    pub async fn ingest(&self, body: &[u8]) -> Result<IngestResponse, IngestError> {
        let path = "/api/agent/ingest";
        let url = format!("{}{}", self.cfg.master_url.trim_end_matches('/'), path);
        let ts = chrono::Utc::now().timestamp();
        let nonce = random_nonce();
        let msg = signing_string("POST", path, ts, &nonce, body);
        let sig = hmac_sign(self.cfg.agent_secret.as_bytes(), &msg)
            .map_err(|e| IngestError::Other(anyhow::anyhow!(e)))?;

        let resp = self
            .client
            .post(&url)
            .header(virtmirror_common::headers::AGENT_ID, &self.cfg.agent_id)
            .header(virtmirror_common::headers::TIMESTAMP, ts.to_string())
            .header(virtmirror_common::headers::NONCE, &nonce)
            .header(virtmirror_common::headers::SIGNATURE, &sig)
            .header("content-type", "application/json")
            .body(body.to_vec())
            .send()
            .await
            .map_err(|e| IngestError::Other(e.into()))?;

        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        if status == 200 {
            let parsed: IngestResponse =
                serde_json::from_str(&text).map_err(|e| IngestError::Other(e.into()))?;
            return Ok(parsed);
        }
        // Permanent: 400, 401, 413, 422, specific 409 content changed
        if matches!(status, 400 | 401 | 413 | 422) || (status == 409 && text.contains("changed")) {
            return Err(IngestError::Permanent { status, body: text });
        }
        Err(IngestError::Transient { status, body: text })
    }
}
