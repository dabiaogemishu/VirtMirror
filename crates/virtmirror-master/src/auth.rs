use anyhow::{anyhow, Result};
use axum::http::HeaderMap;
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use virtmirror_common::{
    check_timestamp_skew, hmac_verify, sha256_hex, signing_string, CryptoError,
};

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub exp: i64,
    pub iat: i64,
}

pub fn issue_jwt(username: &str, secret: &str, ttl_hours: i64) -> Result<String> {
    let now = Utc::now();
    let claims = Claims {
        sub: username.to_string(),
        iat: now.timestamp(),
        exp: (now + Duration::hours(ttl_hours)).timestamp(),
    };
    Ok(encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )?)
}

pub fn verify_jwt(token: &str, secret: &str) -> Result<Claims> {
    let data = decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &Validation::default(),
    )?;
    Ok(data.claims)
}

pub fn bearer_user(headers: &HeaderMap, secret: &str) -> Result<String> {
    let auth = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| anyhow!("缺少 Authorization"))?;
    let token = auth
        .strip_prefix("Bearer ")
        .ok_or_else(|| anyhow!("Authorization 格式错误"))?;
    let claims = verify_jwt(token, secret)?;
    Ok(claims.sub)
}

pub struct AgentAuth {
    pub agent_id: String,
    pub timestamp: i64,
    pub nonce: String,
}

pub fn verify_agent_request(
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
    secret_hash_stored: &str,
    raw_secret_candidate: Option<&str>,
    max_skew: i64,
) -> Result<AgentAuth, AuthError> {
    let agent_id = header_str(headers, virtmirror_common::headers::AGENT_ID)?;
    let timestamp: i64 = header_str(headers, virtmirror_common::headers::TIMESTAMP)?
        .parse()
        .map_err(|_| AuthError::BadHeader("timestamp".into()))?;
    let nonce = header_str(headers, virtmirror_common::headers::NONCE)?;
    let signature = header_str(headers, virtmirror_common::headers::SIGNATURE)?;

    check_timestamp_skew(Utc::now().timestamp(), timestamp, max_skew).map_err(|e| match e {
        CryptoError::TimestampSkew => AuthError::Skew,
        _ => AuthError::BadSignature,
    })?;

    // Agents store the raw secret; we store sha256(secret). Reconstruct verification
    // by hashing candidate... but agent signs with raw secret. So we need the raw secret
    // at verify time OR store raw (encrypted). For v0.1 we store sha256 and also keep
    // a derived approach: agent sends secret only at enroll; afterwards master looks up
    // sha256(secret) and verifies by having agent sign with secret, and we compare
    // sha256 of a recovered approach.
    //
    // Practical approach for v0.1: store the secret hashed, but verification uses
    // HMAC with the raw secret which only the agent has. Master must store the raw
    // secret (or an HMAC key derived at enroll). We'll store secret_hash for display
    // revocation checks, and also store secret in a separate column...
    // Simpler: treat secret_hash field as the actual shared HMAC key hex (the raw secret).
    // Naming: we keep calling it secret; hashing is for enroll tokens only.
    let _ = secret_hash_stored;
    let secret = raw_secret_candidate
        .ok_or(AuthError::UnknownAgent)?
        .as_bytes();

    let msg = signing_string(method, path, timestamp, nonce, body);
    hmac_verify(secret, &msg, signature).map_err(|_| AuthError::BadSignature)?;

    Ok(AgentAuth {
        agent_id: agent_id.to_string(),
        timestamp,
        nonce: nonce.to_string(),
    })
}

/// Verify using the stored shared secret (we store the secret itself hex-encoded as secret_hash field for v0.1;
/// enroll token is the one that is hashed).
pub fn verify_agent_hmac(
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
    shared_secret: &str,
    max_skew: i64,
) -> Result<AgentAuth, AuthError> {
    let agent_id = header_str(headers, virtmirror_common::headers::AGENT_ID)?;
    let timestamp: i64 = header_str(headers, virtmirror_common::headers::TIMESTAMP)?
        .parse()
        .map_err(|_| AuthError::BadHeader("timestamp".into()))?;
    let nonce = header_str(headers, virtmirror_common::headers::NONCE)?;
    let signature = header_str(headers, virtmirror_common::headers::SIGNATURE)?;

    check_timestamp_skew(Utc::now().timestamp(), timestamp, max_skew)
        .map_err(|_| AuthError::Skew)?;
    let msg = signing_string(method, path, timestamp, nonce, body);
    hmac_verify(shared_secret.as_bytes(), &msg, signature).map_err(|_| AuthError::BadSignature)?;
    Ok(AgentAuth {
        agent_id: agent_id.to_string(),
        timestamp,
        nonce: nonce.to_string(),
    })
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, AuthError> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| AuthError::BadHeader(name.to_string()))
}

#[derive(Debug)]
pub enum AuthError {
    BadHeader(String),
    BadSignature,
    Skew,
    UnknownAgent,
    NonceReuse,
}

impl AuthError {
    pub fn status(&self) -> axum::http::StatusCode {
        use axum::http::StatusCode;
        match self {
            Self::BadHeader(_)
            | Self::BadSignature
            | Self::UnknownAgent
            | Self::Skew
            | Self::NonceReuse => StatusCode::UNAUTHORIZED,
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            Self::BadHeader(_) => "缺少或错误的认证头",
            Self::BadSignature => "签名无效",
            Self::Skew => "时钟偏差过大",
            Self::UnknownAgent => "未知或已吊销的 Agent",
            Self::NonceReuse => "nonce 重用",
        }
    }
}

pub fn hash_secret(secret: &str) -> String {
    sha256_hex(secret.as_bytes())
}

/// Optional six-digit authenticator code. A configured invalid secret fails closed.
pub fn second_factor(db: &crate::db::Db, user: &str, code: &str, viewer: bool) -> bool {
    let key = if viewer {
        "VM_VIEWER_TOTP"
    } else {
        "VM_ADMIN_TOTP"
    };
    let Ok(secret) = std::env::var(key) else {
        return true;
    };
    if secret.is_empty() {
        return true;
    }
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut bytes = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0usize;
    for b in secret
        .trim()
        .trim_end_matches('=')
        .bytes()
        .map(|b| b.to_ascii_uppercase())
    {
        let n = match b {
            b'A'..=b'Z' => b - b'A',
            b'2'..=b'7' => 26 + b - b'2',
            _ => return false,
        };
        acc = (acc << 5) | u32::from(n);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push((acc >> bits) as u8);
        }
    }
    if bytes.len() < 16 || bits >= 5 || acc & ((1 << bits) - 1) != 0 {
        return false;
    }
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &bytes);
    let step = Utc::now().timestamp() / 30;
    for n in [step, step - 1, step + 1] {
        let tag = ring::hmac::sign(&key, &n.to_be_bytes());
        let v = tag.as_ref();
        let pos = (v[19] & 15) as usize;
        let value = u32::from_be_bytes([v[pos], v[pos + 1], v[pos + 2], v[pos + 3]]) & 0x7fffffff;
        if format!("{:06}", value % 1000000) == code {
            let c = db.conn.lock().unwrap();
            return c
                .execute(
                    "INSERT INTO vm_otp VALUES(?1,?2) ON CONFLICT(actor)
                DO UPDATE SET step=excluded.step WHERE step<excluded.step",
                    rusqlite::params![user, n],
                )
                .ok()
                == Some(1);
        }
    }
    false
}
pub const VIEWER: &str = "virtmirror:readonly";
pub fn viewer_enabled() -> bool {
    std::env::var("VM_VIEWER_HASH").is_ok_and(|s| s.starts_with("$argon2"))
}
pub fn viewer_password(pass: &str) -> bool {
    use argon2::{
        password_hash::{PasswordHash, PasswordVerifier},
        Argon2,
    };
    let Ok(hash) = std::env::var("VM_VIEWER_HASH") else {
        return false;
    };
    let Ok(parsed) = PasswordHash::new(&hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(pass.as_bytes(), &parsed)
        .is_ok()
}
