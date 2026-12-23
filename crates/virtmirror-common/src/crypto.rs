use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid key")]
    InvalidKey,
    #[error("signature mismatch")]
    BadSignature,
    #[error("timestamp skew too large")]
    TimestampSkew,
    #[error("nonce reused")]
    NonceReuse,
}

/// Build the canonical signing string (method, path, ts, nonce, body_sha256).
pub fn signing_string(
    method: &str,
    path: &str,
    timestamp: i64,
    nonce: &str,
    body: &[u8],
) -> String {
    let body_hash = hex::encode(Sha256::digest(body));
    format!(
        "{}
{}
{}
{}
{}",
        method.to_uppercase(),
        path,
        timestamp,
        nonce,
        body_hash
    )
}

pub fn hmac_sign(secret: &[u8], message: &str) -> Result<String, CryptoError> {
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| CryptoError::InvalidKey)?;
    mac.update(message.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

pub fn hmac_verify(secret: &[u8], message: &str, signature_hex: &str) -> Result<(), CryptoError> {
    let expected = hmac_sign(secret, message)?;
    // Constant-time-ish compare via hmac verify
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| CryptoError::InvalidKey)?;
    mac.update(message.as_bytes());
    let sig_bytes = hex::decode(signature_hex).map_err(|_| CryptoError::BadSignature)?;
    mac.verify_slice(&sig_bytes)
        .map_err(|_| CryptoError::BadSignature)?;
    let _ = expected;
    Ok(())
}

pub fn random_nonce() -> String {
    let mut buf = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn check_timestamp_skew(now: i64, ts: i64, max_skew_secs: i64) -> Result<(), CryptoError> {
    if (now - ts).abs() > max_skew_secs {
        return Err(CryptoError::TimestampSkew);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_roundtrip() {
        let secret = b"test-secret-key-32bytes-padding!!";
        let msg = signing_string("POST", "/api/agent/ingest", 1700000000, "abc", b"{\"a\":1}");
        let sig = hmac_sign(secret, &msg).unwrap();
        hmac_verify(secret, &msg, &sig).unwrap();
        assert!(hmac_verify(secret, &msg, "00").is_err());
    }
}
