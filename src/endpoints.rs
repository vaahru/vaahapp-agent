//! Signed endpoint list: lets the server address change without touching installed agents.
//!
//! The list is a JSON file `{"payload": base64(json), "sig": base64(ed25519)}` published in this
//! repository. The agent accepts it only if the signature verifies with the public key compiled in
//! below, the list has not expired, and every endpoint is https. A tampered or stale file is ignored,
//! and the configured `url` is always tried first, so the list can add routes but never remove the
//! one the admin configured.
//!
//! Since 0.6.0 the list may also carry `actions_key`, the public key that remote actions must be
//! signed with (actions.rs). It is trusted only because the list itself verifies.

use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::Deserialize;
use std::time::Duration;

/// Public half of the vaahapp endpoint-signing key (private half never leaves the vaahapp owner).
pub const PUBLIC_KEY: &str = "hFa43Ki+zg8yJcLA1DJaN6X607CKQ2+uM/we4Lwgljs=";
/// Where the signed list is published (override with `endpoints_url` in agent.toml; "" = off).
pub const DEFAULT_URL: &str =
    "https://raw.githubusercontent.com/vaahru/vaahapp-agent/main/endpoints.json";
pub const CACHE: &str = "/var/lib/vaahapp/endpoints.json";
pub const REFRESH_SECS: i64 = 6 * 3600;

#[derive(Deserialize)]
struct Signed {
    payload: String,
    sig: String,
}

#[derive(Deserialize)]
struct Payload {
    v: u32,
    expires: i64,
    endpoints: Vec<String>,
    /// Public half of the remote-actions key (0.6.0+): base64 of 32 bytes. Optional.
    #[serde(default)]
    actions_key: Option<String>,
}

/// A verified endpoint list.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct List {
    pub endpoints: Vec<String>,
    /// Verified ed25519 public key for remote actions (base64), if the list carries a valid one.
    pub actions_key: Option<String>,
}

/// True only for base64 of exactly 32 bytes that is a valid ed25519 public key.
pub fn valid_key(b64: &str) -> bool {
    base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()
        .and_then(|k| <[u8; 32]>::try_from(k).ok())
        .map(|k| VerifyingKey::from_bytes(&k).is_ok())
        .unwrap_or(false)
}

/// Checks a `{"payload": b64, "sig": b64}` document against the public key and returns the payload
/// bytes. Shared by the endpoint list and the release manifest (update.rs); each then parses its
/// own payload shape, so one signed file can never be read as the other.
pub fn verify_signed(raw: &str, public_key_b64: &str) -> Result<Vec<u8>, String> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let s: Signed = serde_json::from_str(raw).map_err(|e| format!("bad json: {e}"))?;
    let key_bytes: [u8; 32] = b64
        .decode(public_key_b64)
        .ok()
        .and_then(|k| k.try_into().ok())
        .ok_or("bad public key")?;
    let key = VerifyingKey::from_bytes(&key_bytes).map_err(|_| "bad public key")?;
    let payload = b64.decode(&s.payload).map_err(|_| "bad payload encoding")?;
    let sig_bytes: [u8; 64] = b64.decode(&s.sig).ok().and_then(|x| x.try_into().ok()).ok_or("bad signature encoding")?;
    key.verify(&payload, &Signature::from_bytes(&sig_bytes)).map_err(|_| "signature does not verify")?;
    Ok(payload)
}

/// Verifies a signed list and returns its endpoints (trailing slashes trimmed) and the actions key.
/// A malformed `actions_key` is dropped (logged) but does not invalidate the endpoints.
pub fn verify(raw: &str, public_key_b64: &str, now: i64) -> Result<List, String> {
    let payload = verify_signed(raw, public_key_b64)?;
    let p: Payload = serde_json::from_slice(&payload).map_err(|e| format!("bad payload: {e}"))?;
    if p.v != 1 {
        return Err(format!("unsupported version {}", p.v));
    }
    if p.expires < now {
        return Err("list expired".into());
    }
    let list: Vec<String> = p
        .endpoints
        .into_iter()
        .filter(|u| u.starts_with("https://") && !u.contains(char::is_whitespace))
        .map(|u| u.trim_end_matches('/').to_string())
        .collect();
    if list.is_empty() {
        return Err("no usable endpoints".into());
    }
    let actions_key = match p.actions_key.map(|k| k.trim().to_string()) {
        Some(k) if valid_key(&k) => Some(k),
        Some(_) => {
            crate::util::log("endpoint list: actions_key is not a valid ed25519 key, ignored");
            None
        }
        None => None,
    };
    Ok(List { endpoints: list, actions_key })
}

/// Fetches the list (falls back to the cached copy) and returns it verified, or an empty list
/// (no endpoints, no actions key).
pub fn load(agent: &ureq::Agent, url: &str, now: i64) -> List {
    if !url.is_empty() {
        let fetched = agent
            .get(url)
            .timeout(Duration::from_secs(20))
            .call()
            .ok()
            .and_then(|r| r.into_string().ok());
        if let Some(raw) = fetched {
            match verify(&raw, PUBLIC_KEY, now) {
                Ok(list) => {
                    let _ = std::fs::write(CACHE, &raw);
                    return list;
                }
                Err(e) => crate::util::log(&format!("endpoint list rejected: {e}")),
            }
        }
    }
    std::fs::read_to_string(CACHE)
        .ok()
        .and_then(|raw| verify(&raw, PUBLIC_KEY, now).ok())
        .unwrap_or_default()
}
