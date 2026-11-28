use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;

use crate::config::{ScopedTokenConfig, UserAuthConfig};

pub const DEFAULT_NAMESPACE: &str = "_default";
const SESSION_TOKEN_PREFIX: &str = "cds_";

#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    pub username: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoginResult {
    pub token: String,
    pub username: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SessionClaims {
    u: String,
    exp: i64,
    jti: String,
}

#[derive(Clone)]
pub struct TokenVerifier {
    /// `(namespace, phc_hash)` for static bearer tokens.
    static_tokens: Arc<Vec<(String, String)>>,
    /// `username -> password_hash` for `POST /api/v1/login`.
    users: Arc<HashMap<String, String>>,
    session_key: [u8; 32],
    session_ttl_secs: u64,
    cache_key: [u8; 32],
    cache: Arc<RwLock<HashMap<[u8; 32], (String, Instant)>>>,
    cache_ttl: Duration,
}

impl TokenVerifier {
    pub fn new(
        token_hashes: Vec<String>,
        scoped_tokens: Vec<ScopedTokenConfig>,
        users: Vec<UserAuthConfig>,
        session_key: [u8; 32],
        session_ttl_secs: u64,
        cache_ttl_secs: u64,
    ) -> Self {
        let mut cache_key = [0u8; 32];
        OsRng.fill_bytes(&mut cache_key);

        let mut all_tokens: Vec<(String, String)> = token_hashes
            .into_iter()
            .map(|h| (DEFAULT_NAMESPACE.to_string(), h))
            .collect();
        for st in scoped_tokens {
            all_tokens.push((st.user, st.hash));
        }

        let user_map: HashMap<String, String> = users
            .into_iter()
            .map(|u| (u.username, u.password_hash))
            .collect();

        Self {
            static_tokens: Arc::new(all_tokens),
            users: Arc::new(user_map),
            session_key,
            session_ttl_secs,
            cache_key,
            cache: Arc::new(RwLock::new(HashMap::new())),
            cache_ttl: Duration::from_secs(cache_ttl_secs),
        }
    }

    fn cache_digest(&self, token: &str) -> [u8; 32] {
        *blake3::keyed_hash(&self.cache_key, token.as_bytes()).as_bytes()
    }

    /// Authenticate a username + sync password against `[[auth.users]]` and issue a signed session token.
    pub async fn login(&self, username: &str, password: &str) -> Option<LoginResult> {
        if username.is_empty() || password.is_empty() || password.len() > 512 {
            return None;
        }
        let phc = self.users.get(username)?.clone();
        let password_owned = password.to_owned();

        let ok = tokio::task::spawn_blocking(move || {
            let Ok(parsed) = PasswordHash::new(&phc) else {
                return false;
            };
            Argon2::default()
                .verify_password(password_owned.as_bytes(), &parsed)
                .is_ok()
        })
        .await
        .unwrap_or(false);

        if !ok {
            return None;
        }

        let now = Utc::now();
        let ttl = i64::try_from(self.session_ttl_secs).unwrap_or(30 * 24 * 60 * 60);
        let expires_at = now + chrono::Duration::seconds(ttl);

        let mut jti_bytes = [0u8; 8];
        OsRng.fill_bytes(&mut jti_bytes);
        let claims = SessionClaims {
            u: username.to_string(),
            exp: expires_at.timestamp(),
            jti: hex::encode(jti_bytes),
        };
        let payload_json = serde_json::to_vec(&claims).ok()?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);
        let mac = blake3::keyed_hash(&self.session_key, payload_b64.as_bytes());
        let mac_b64 = URL_SAFE_NO_PAD.encode(mac.as_bytes());

        Some(LoginResult {
            token: format!("{SESSION_TOKEN_PREFIX}{payload_b64}.{mac_b64}"),
            username: username.to_string(),
            expires_at,
        })
    }

    fn verify_session_token(&self, token: &str) -> Option<AuthenticatedUser> {
        let rest = token.strip_prefix(SESSION_TOKEN_PREFIX)?;
        let (payload_b64, mac_b64) = rest.split_once('.')?;
        if payload_b64.is_empty() || mac_b64.is_empty() {
            return None;
        }

        let provided_mac = URL_SAFE_NO_PAD.decode(mac_b64.as_bytes()).ok()?;
        if provided_mac.len() != 32 {
            return None;
        }

        let expected_mac = blake3::keyed_hash(&self.session_key, payload_b64.as_bytes());
        if !bool::from(expected_mac.as_bytes().ct_eq(provided_mac.as_slice())) {
            return None;
        }

        let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64.as_bytes()).ok()?;
        let claims: SessionClaims = serde_json::from_slice(&payload_bytes).ok()?;
        if claims.exp <= Utc::now().timestamp() {
            return None;
        }
        if !self.users.contains_key(&claims.u) {
            return None;
        }

        Some(AuthenticatedUser {
            username: claims.u,
        })
    }

    /// Verify a bearer token (either a signed `cds_` session token or a static Argon2id token).
    pub async fn verify(&self, token: &str) -> Option<AuthenticatedUser> {
        if token.is_empty() || token.len() > 1024 {
            return None;
        }

        if token.starts_with(SESSION_TOKEN_PREFIX) {
            return self.verify_session_token(token);
        }

        let digest = self.cache_digest(token);

        if !self.cache_ttl.is_zero() {
            let now = Instant::now();
            let guard = self.cache.read().await;
            for (cached_digest, (username, expires_at)) in guard.iter() {
                if bool::from(cached_digest.ct_eq(&digest)) && *expires_at > now {
                    return Some(AuthenticatedUser {
                        username: username.clone(),
                    });
                }
            }
        }

        let static_tokens = Arc::clone(&self.static_tokens);
        let token_owned = token.to_owned();
        let matched_user = tokio::task::spawn_blocking(move || {
            let argon2 = Argon2::default();
            for (username, phc) in static_tokens.iter() {
                if let Ok(parsed) = PasswordHash::new(phc) {
                    if argon2
                        .verify_password(token_owned.as_bytes(), &parsed)
                        .is_ok()
                    {
                        return Some(username.clone());
                    }
                }
            }
            None
        })
        .await
        .ok()
        .flatten();

        if let Some(ref username) = matched_user {
            if !self.cache_ttl.is_zero() {
                let mut guard = self.cache.write().await;
                let now = Instant::now();
                guard.retain(|_, (_, exp)| *exp > now);
                if guard.len() < 1024 {
                    guard.insert(digest, (username.clone(), now + self.cache_ttl));
                }
            }
        }

        matched_user.map(|username| AuthenticatedUser { username })
    }
}

/// Derive a 32-byte session signing key from config/env, or load/create `<data_dir>/.session_secret`.
pub async fn load_or_create_session_key(
    data_dir: &Path,
    configured_secret: Option<&str>,
) -> Result<[u8; 32], std::io::Error> {
    if let Some(secret) = configured_secret {
        return Ok(blake3::derive_key(
            "cipherdeck-server session signing key v1",
            secret.as_bytes(),
        ));
    }

    let secret_path = data_dir.join(".session_secret");
    if tokio::fs::try_exists(&secret_path).await? {
        let raw = tokio::fs::read_to_string(&secret_path).await?;
        let trimmed = raw.trim();
        if let Ok(bytes) = hex::decode(trimmed) {
            if bytes.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                return Ok(key);
            }
        }
    }

    tokio::fs::create_dir_all(data_dir).await?;
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    let hex_key = hex::encode(key);

    #[cfg(unix)]
    {
        use tokio::io::AsyncWriteExt;
        let mut f = tokio::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&secret_path)
            .await?;
        f.write_all(hex_key.as_bytes()).await?;
        f.sync_all().await?;
    }
    #[cfg(not(unix))]
    {
        tokio::fs::write(&secret_path, hex_key.as_bytes()).await?;
    }

    Ok(key)
}

/// Generate a cryptographically random bearer token (`cd_<64 hex chars>`).
pub fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!("cd_{}", hex::encode(bytes))
}

/// Hash a plaintext bearer token or password using Argon2id (64 MiB, t=3, p=4) in PHC format.
pub fn hash_token(token: &str) -> Result<String, argon2::password_hash::Error> {
    let salt = SaltString::generate(&mut OsRng);
    let params = Params::new(65_536, 3, 4, Some(32))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let hash = argon2.hash_password(token.as_bytes(), &salt)?;
    Ok(hash.to_string())
}

/// Extract bearer token from an Authorization header value using constant-time scheme check.
pub fn extract_bearer_token(header_val: &str) -> Option<&str> {
    let (scheme, rest) = header_val.split_once(' ')?;
    if scheme.len() != 6 {
        return None;
    }
    let lower: [u8; 6] = scheme
        .as_bytes()
        .iter()
        .map(|b| b.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .try_into()
        .ok()?;
    if bool::from(lower.ct_eq(b"bearer")) {
        let token = rest.trim();
        if !token.is_empty() {
            return Some(token);
        }
    }
    None
}
