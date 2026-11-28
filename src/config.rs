use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct Config {
    pub server: ServerConfig,
    pub storage: StorageConfig,
    pub auth: AuthConfig,
    pub rate_limit: RateLimitConfig,
    pub logging: LoggingConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ServerConfig {
    /// Address and port to bind to, e.g. "127.0.0.1:8443" or "0.0.0.0:8443".
    pub listen: String,
    /// Trust X-Forwarded-For / X-Real-IP headers from a reverse proxy (e.g. Caddy).
    pub trust_proxy: bool,
    /// Graceful shutdown timeout in seconds.
    pub shutdown_timeout_secs: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct StorageConfig {
    /// Directory where vaults and backups are stored.
    pub data_dir: PathBuf,
    /// Maximum allowed vault upload size in bytes (default: 64 MiB).
    pub max_vault_size_bytes: usize,
    /// Number of rotating backups to retain per vault (0 disables backups).
    pub backups_keep: usize,
    /// Validate the 96-byte .cdeck / .wsafe header magic on upload.
    pub validate_cdeck_magic: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UserAuthConfig {
    pub username: String,
    pub password_hash: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ScopedTokenConfig {
    pub user: String,
    pub hash: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct AuthConfig {
    /// List of Argon2id PHC-encoded bearer token hashes (scoped to `_default` namespace).
    pub token_hashes: Vec<String>,
    /// Optional user-scoped static bearer token hashes (`[[auth.tokens]]`).
    pub tokens: Vec<ScopedTokenConfig>,
    /// Configured users for `POST /api/v1/login` (`[[auth.users]]`).
    pub users: Vec<UserAuthConfig>,
    /// Session token TTL in seconds (default: 30 days).
    pub session_ttl_secs: u64,
    /// Optional hex/utf8 secret for signing session tokens (if omitted, persisted in `<data_dir>/.session_secret`).
    pub session_secret: Option<String>,
    /// Cache verified static tokens in memory for this many seconds (0 disables cache).
    pub token_cache_ttl_secs: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct RateLimitConfig {
    /// Enable per-IP rate limiting.
    pub enabled: bool,
    /// Maximum requests per minute per client IP.
    pub requests_per_minute: u32,
    /// Maximum failed auth attempts per minute per client IP before temporary block.
    pub auth_failures_per_minute: u32,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct LoggingConfig {
    /// Tracing filter level (e.g. "info", "cipherdeck_server=debug,tower_http=info").
    pub level: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            storage: StorageConfig::default(),
            auth: AuthConfig::default(),
            rate_limit: RateLimitConfig::default(),
            logging: LoggingConfig::default(),
        }
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8443".to_string(),
            trust_proxy: false,
            shutdown_timeout_secs: 10,
        }
    }
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("/var/lib/cipherdeck"),
            max_vault_size_bytes: 64 * 1024 * 1024, // 64 MiB
            backups_keep: 5,
            validate_cdeck_magic: true,
        }
    }
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            token_hashes: Vec::new(),
            tokens: Vec::new(),
            users: Vec::new(),
            session_ttl_secs: 30 * 24 * 60 * 60,
            session_secret: None,
            token_cache_ttl_secs: 300,
        }
    }
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            requests_per_minute: 120,
            auth_failures_per_minute: 15,
        }
    }
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to parse TOML config: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid configuration: {0}")]
    Validation(String),
}

impl Config {
    /// Load configuration from an optional TOML file, then apply environment variable overrides.
    pub fn load(path: Option<&Path>) -> Result<Self, ConfigError> {
        let mut cfg = match path {
            Some(p) => {
                let raw = std::fs::read_to_string(p).map_err(|source| ConfigError::Io {
                    path: p.to_path_buf(),
                    source,
                })?;
                toml::from_str::<Config>(&raw)?
            }
            None => Config::default(),
        };

        cfg.apply_env_overrides()?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Apply container-friendly `CIPHERDECK_*` environment variable overrides.
    pub fn apply_env_overrides(&mut self) -> Result<(), ConfigError> {
        if let Ok(val) = std::env::var("CIPHERDECK_LISTEN") {
            if !val.trim().is_empty() {
                self.server.listen = val;
            }
        }
        if let Ok(val) = std::env::var("CIPHERDECK_TRUST_PROXY") {
            self.server.trust_proxy = parse_bool(&val, "CIPHERDECK_TRUST_PROXY")?;
        }
        if let Ok(val) = std::env::var("CIPHERDECK_DATA_DIR") {
            if !val.trim().is_empty() {
                self.storage.data_dir = PathBuf::from(val);
            }
        }
        if let Ok(val) = std::env::var("CIPHERDECK_MAX_VAULT_SIZE_BYTES") {
            self.storage.max_vault_size_bytes = val.parse().map_err(|_| {
                ConfigError::Validation("invalid CIPHERDECK_MAX_VAULT_SIZE_BYTES".into())
            })?;
        } else if let Ok(val) = std::env::var("CIPHERDECK_MAX_VAULT_SIZE_MB") {
            let mb: usize = val.parse().map_err(|_| {
                ConfigError::Validation("invalid CIPHERDECK_MAX_VAULT_SIZE_MB".into())
            })?;
            self.storage.max_vault_size_bytes = mb
                .checked_mul(1024 * 1024)
                .ok_or_else(|| ConfigError::Validation("CIPHERDECK_MAX_VAULT_SIZE_MB overflow".into()))?;
        }
        if let Ok(val) = std::env::var("CIPHERDECK_BACKUPS_KEEP") {
            self.storage.backups_keep = val
                .parse()
                .map_err(|_| ConfigError::Validation("invalid CIPHERDECK_BACKUPS_KEEP".into()))?;
        }
        if let Ok(val) = std::env::var("CIPHERDECK_VALIDATE_MAGIC") {
            self.storage.validate_cdeck_magic = parse_bool(&val, "CIPHERDECK_VALIDATE_MAGIC")?;
        }
        if let Ok(val) = std::env::var("CIPHERDECK_TOKEN_HASHES") {
            let hashes: Vec<String> = val
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !hashes.is_empty() {
                self.auth.token_hashes = hashes;
            }
        }
        if let Ok(val) = std::env::var("CIPHERDECK_USERS") {
            let mut users = Vec::new();
            for entry in val.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                let (username, password_hash) = entry.split_once(':').ok_or_else(|| {
                    ConfigError::Validation("CIPHERDECK_USERS entries must be username:argon2id_hash".into())
                })?;
                users.push(UserAuthConfig {
                    username: username.trim().to_string(),
                    password_hash: password_hash.trim().to_string(),
                });
            }
            if !users.is_empty() {
                self.auth.users = users;
            }
        }
        if let Ok(val) = std::env::var("CIPHERDECK_SESSION_TTL_SECS") {
            self.auth.session_ttl_secs = val.parse().map_err(|_| {
                ConfigError::Validation("invalid CIPHERDECK_SESSION_TTL_SECS".into())
            })?;
        }
        if let Ok(val) = std::env::var("CIPHERDECK_SESSION_SECRET") {
            if !val.trim().is_empty() {
                self.auth.session_secret = Some(val.trim().to_string());
            }
        }
        if let Ok(val) = std::env::var("CIPHERDECK_RATE_LIMIT_PER_MIN") {
            self.rate_limit.requests_per_minute = val.parse().map_err(|_| {
                ConfigError::Validation("invalid CIPHERDECK_RATE_LIMIT_PER_MIN".into())
            })?;
        }
        if let Ok(val) = std::env::var("CIPHERDECK_LOG_LEVEL") {
            if !val.trim().is_empty() {
                self.logging.level = val;
            }
        }

        Ok(())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        self.server
            .listen
            .parse::<SocketAddr>()
            .map_err(|e| ConfigError::Validation(format!("invalid server.listen '{}': {e}", self.server.listen)))?;

        if self.storage.max_vault_size_bytes < 1024 {
            return Err(ConfigError::Validation(
                "storage.max_vault_size_bytes must be at least 1024 bytes".into(),
            ));
        }

        if self.auth.token_hashes.is_empty()
            && self.auth.tokens.is_empty()
            && self.auth.users.is_empty()
        {
            return Err(ConfigError::Validation(
                "at least one of auth.token_hashes, auth.tokens, or auth.users must be configured".into(),
            ));
        }

        for (i, hash) in self.auth.token_hashes.iter().enumerate() {
            validate_argon2id_phc(hash, &format!("auth.token_hashes[{i}]"))?;
        }

        for (i, tok) in self.auth.tokens.iter().enumerate() {
            validate_username(&tok.user, &format!("auth.tokens[{i}].user"))?;
            validate_argon2id_phc(&tok.hash, &format!("auth.tokens[{i}].hash"))?;
        }

        for (i, user) in self.auth.users.iter().enumerate() {
            validate_username(&user.username, &format!("auth.users[{i}].username"))?;
            validate_argon2id_phc(&user.password_hash, &format!("auth.users[{i}].password_hash"))?;
        }

        Ok(())
    }
}

fn validate_argon2id_phc(hash: &str, field: &str) -> Result<(), ConfigError> {
    if !hash.starts_with("$argon2id$") {
        return Err(ConfigError::Validation(format!(
            "{field} must be an Argon2id PHC string starting with $argon2id$"
        )));
    }
    argon2::PasswordHash::new(hash)
        .map_err(|e| ConfigError::Validation(format!("{field} is invalid PHC hash: {e}")))?;
    Ok(())
}

pub fn validate_username(name: &str, field: &str) -> Result<(), ConfigError> {
    if name.is_empty() || name.len() > 64 {
        return Err(ConfigError::Validation(format!(
            "{field} must be between 1 and 64 characters"
        )));
    }
    if name == "_default" {
        return Err(ConfigError::Validation(format!(
            "{field} cannot be '_default' (reserved for legacy token_hashes)"
        )));
    }
    if name.contains("..") || name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err(ConfigError::Validation(format!(
            "{field} contains invalid characters"
        )));
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap();
    if !first.is_ascii_alphanumeric() {
        return Err(ConfigError::Validation(format!(
            "{field} must start with an ASCII letter or digit"
        )));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-') {
        return Err(ConfigError::Validation(format!(
            "{field} may only contain ASCII letters, digits, '.', '_', and '-'"
        )));
    }
    Ok(())
}

/// Resolve the config file path for mutating commands (`add-user`, `hash-password --username`).
pub fn resolve_writable_config_path(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(p) = explicit {
        return p;
    }
    let etc_path = PathBuf::from("/etc/cipherdeck/cipherdeck-server.toml");
    if etc_path.exists() {
        etc_path
    } else {
        PathBuf::from("cipherdeck-server.toml")
    }
}

/// Insert or update a `[[auth.users]]` entry in a TOML config file, preserving comments/formatting.
/// Returns `Ok(true)` if an existing user was updated, `Ok(false)` if a new user was added.
pub fn upsert_user_in_toml(
    config_path: &Path,
    username: &str,
    password_hash: &str,
) -> Result<bool, ConfigError> {
    validate_username(username, "username")?;
    validate_argon2id_phc(password_hash, "password_hash")?;

    let (existing_raw, existing_mode) = if config_path.exists() {
        let raw = std::fs::read_to_string(config_path).map_err(|source| ConfigError::Io {
            path: config_path.to_path_buf(),
            source,
        })?;
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(config_path)
                .ok()
                .map(|m| m.permissions().mode() & 0o777)
        };
        #[cfg(not(unix))]
        let mode: Option<u32> = None;
        (raw, mode)
    } else {
        (String::new(), None)
    };

    let mut doc = existing_raw
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| ConfigError::Validation(format!("failed to parse TOML: {e}")))?;

    if !doc.contains_key("auth") || !doc["auth"].is_table() {
        doc["auth"] = toml_edit::Item::Table(toml_edit::Table::new());
    }
    let auth_table = doc["auth"]
        .as_table_mut()
        .ok_or_else(|| ConfigError::Validation("[auth] must be a TOML table".into()))?;

    if !auth_table.contains_key("users") || !auth_table["users"].is_array_of_tables() {
        auth_table["users"] = toml_edit::Item::ArrayOfTables(toml_edit::ArrayOfTables::new());
    }
    let users = auth_table["users"]
        .as_array_of_tables_mut()
        .ok_or_else(|| ConfigError::Validation("auth.users must be an array of tables".into()))?;

    let mut updated = false;
    for tbl in users.iter_mut() {
        if tbl.get("username").and_then(|v| v.as_str()) == Some(username) {
            tbl["password_hash"] = toml_edit::value(password_hash);
            updated = true;
            break;
        }
    }

    if !updated {
        let mut tbl = toml_edit::Table::new();
        tbl["username"] = toml_edit::value(username);
        tbl["password_hash"] = toml_edit::value(password_hash);
        users.push(tbl);
    }

    let rendered = doc.to_string();
    let parent = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|source| ConfigError::Io {
        path: parent.to_path_buf(),
        source,
    })?;

    let tmp_path = parent.join(format!(".tmp.config.{}", uuid::Uuid::new_v4()));
    let write_res = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(existing_mode.unwrap_or(0o640));
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(rendered.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp_path, config_path)?;
        Ok(())
    })();

    if let Err(source) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ConfigError::Io {
            path: config_path.to_path_buf(),
            source,
        });
    }

    Ok(updated)
}

/// Validate a domain / host[:port] string (non-empty, no whitespace, control chars, or config delimiters).
pub fn validate_caddy_domain(domain: &str) -> Result<&str, ConfigError> {
    if domain.is_empty() || domain.len() > 253 {
        return Err(ConfigError::Validation(
            "domain must be between 1 and 253 characters".into(),
        ));
    }
    if domain.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, ';' | '{' | '}' | '"' | '\'' | '\\' | '<' | '>' | '#' | '$')
    }) {
        return Err(ConfigError::Validation(
            "domain contains invalid characters".into(),
        ));
    }
    Ok(domain)
}

/// Extract host (without optional `:port`) from a validated domain string.
pub fn split_domain_host_port(domain: &str) -> (&str, Option<u16>) {
    if let Some((host, port_str)) = domain.rsplit_once(':') {
        if !host.is_empty() && !host.contains(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                if port > 0 {
                    return (host, Some(port));
                }
            }
        }
    }
    (domain, None)
}

fn atomic_write_text(path: &Path, content: &str, default_mode: u32) -> Result<(), ConfigError> {
    #[cfg(unix)]
    let existing_meta = if path.exists() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        std::fs::metadata(path)
            .ok()
            .map(|m| (m.permissions().mode() & 0o777, m.uid(), m.gid()))
    } else {
        None
    };
    #[cfg(not(unix))]
    let existing_mode: Option<u32> = None;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|source| ConfigError::Io {
        path: parent.to_path_buf(),
        source,
    })?;

    let tmp_path = parent.join(format!(".tmp.{}", uuid::Uuid::new_v4()));
    let write_res = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mode = existing_meta.map(|(m, _, _)| m).unwrap_or(default_mode);
            opts.mode(mode);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        drop(f);
        #[cfg(unix)]
        if let Some((_, uid, gid)) = existing_meta {
            let _ = std::os::unix::fs::chown(&tmp_path, Some(uid), Some(gid));
        }
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(source) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ConfigError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

/// Resolve the `caddy.env` path for `set-domain` / `--domain`.
pub fn resolve_writable_caddy_env_path(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(p) = explicit {
        return p;
    }
    let etc_path = PathBuf::from("/etc/cipherdeck/caddy.env");
    if etc_path.exists() {
        etc_path
    } else {
        PathBuf::from("caddy.env")
    }
}

/// Update or insert `CIPHERDECK_DOMAIN=<domain>` in a `caddy.env` file, preserving comments/other vars.
pub fn upsert_caddy_domain(env_path: &Path, domain: &str) -> Result<(), ConfigError> {
    validate_caddy_domain(domain)?;

    let existing_raw = if env_path.exists() {
        std::fs::read_to_string(env_path).map_err(|source| ConfigError::Io {
            path: env_path.to_path_buf(),
            source,
        })?
    } else {
        String::new()
    };

    let mut out_lines: Vec<String> = Vec::new();
    let mut replaced = false;
    for line in existing_raw.lines() {
        if line.trim_start().starts_with("CIPHERDECK_DOMAIN=") {
            if !replaced {
                out_lines.push(format!("CIPHERDECK_DOMAIN={domain}"));
                replaced = true;
            }
        } else {
            out_lines.push(line.to_string());
        }
    }
    if !replaced {
        out_lines.push(format!("CIPHERDECK_DOMAIN={domain}"));
    }

    let mut rendered = out_lines.join("\n");
    rendered.push('\n');

    atomic_write_text(env_path, &rendered, 0o640)
}

/// Update `server_name` in an existing nginx `cipherdeck.conf` (preserving Certbot SSL blocks),
/// or write a fresh isolated `cipherdeck.conf` if it does not exist yet.
/// Returns `Ok(Some(previous_content))` if the file existed, or `Ok(None)` if newly created.
pub fn upsert_nginx_vhost(
    conf_path: &Path,
    domain: &str,
    upstream: &str,
) -> Result<Option<String>, ConfigError> {
    validate_caddy_domain(domain)?;
    let (host, port) = split_domain_host_port(domain);

    if conf_path.exists() {
        let prev = std::fs::read_to_string(conf_path).map_err(|source| ConfigError::Io {
            path: conf_path.to_path_buf(),
            source,
        })?;
        let mut out = Vec::new();
        let mut updated_any = false;
        for line in prev.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("server_name ") && trimmed.ends_with(';') {
                let indent_len = line.len() - trimmed.len();
                let indent = &line[..indent_len];
                out.push(format!("{indent}server_name {host};"));
                updated_any = true;
            } else {
                out.push(line.to_string());
            }
        }
        let rendered = if updated_any {
            let mut s = out.join("\n");
            s.push('\n');
            s
        } else {
            render_nginx_vhost(host, port.unwrap_or(80), upstream)
        };
        atomic_write_text(conf_path, &rendered, 0o644)?;
        Ok(Some(prev))
    } else {
        let rendered = render_nginx_vhost(host, port.unwrap_or(80), upstream);
        atomic_write_text(conf_path, &rendered, 0o644)?;
        Ok(None)
    }
}

fn render_nginx_vhost(host: &str, listen_port: u16, upstream: &str) -> String {
    format!(
        "# Managed by cipherdeck-server\n\
server {{\n\
    listen {listen_port};\n\
    listen [::]:{listen_port};\n\
    server_name {host};\n\
\n\
    client_max_body_size 65M;\n\
\n\
    location / {{\n\
        proxy_pass http://{upstream};\n\
        proxy_http_version 1.1;\n\
        proxy_set_header Host $host;\n\
        proxy_set_header X-Real-IP $remote_addr;\n\
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
        proxy_set_header X-Forwarded-Proto $scheme;\n\
    }}\n\
}}\n"
    )
}

/// Update `ServerName` in an existing Apache `cipherdeck.conf` (preserving Certbot SSL blocks),
/// or write a fresh isolated `cipherdeck.conf` if it does not exist yet.
/// Returns `Ok(Some(previous_content))` if the file existed, or `Ok(None)` if newly created.
pub fn upsert_apache_vhost(
    conf_path: &Path,
    domain: &str,
    upstream: &str,
) -> Result<Option<String>, ConfigError> {
    validate_caddy_domain(domain)?;
    let (host, port) = split_domain_host_port(domain);

    if conf_path.exists() {
        let prev = std::fs::read_to_string(conf_path).map_err(|source| ConfigError::Io {
            path: conf_path.to_path_buf(),
            source,
        })?;
        let mut out = Vec::new();
        let mut updated_any = false;
        for line in prev.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("ServerName ") {
                let indent_len = line.len() - trimmed.len();
                let indent = &line[..indent_len];
                out.push(format!("{indent}ServerName {host}"));
                updated_any = true;
            } else {
                out.push(line.to_string());
            }
        }
        let rendered = if updated_any {
            let mut s = out.join("\n");
            s.push('\n');
            s
        } else {
            render_apache_vhost(host, port.unwrap_or(80), upstream)
        };
        atomic_write_text(conf_path, &rendered, 0o644)?;
        Ok(Some(prev))
    } else {
        let rendered = render_apache_vhost(host, port.unwrap_or(80), upstream);
        atomic_write_text(conf_path, &rendered, 0o644)?;
        Ok(None)
    }
}

fn render_apache_vhost(host: &str, listen_port: u16, upstream: &str) -> String {
    format!(
        "# Managed by cipherdeck-server\n\
<VirtualHost *:{listen_port}>\n\
    ServerName {host}\n\
\n\
    ProxyPreserveHost On\n\
    RequestHeader set X-Forwarded-Proto expr=%{{REQUEST_SCHEME}}\n\
    LimitRequestBody 68157440\n\
\n\
    ProxyPass / http://{upstream}/\n\
    ProxyPassReverse / http://{upstream}/\n\
</VirtualHost>\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upsert_user_preserves_comments_and_updates_existing() {
        let dir = tempfile::TempDir::new().unwrap();
        let cfg_path = dir.path().join("cipherdeck-server.toml");
        std::fs::write(
            &cfg_path,
            "# Keep this comment\n[server]\nlisten = \"127.0.0.1:8443\"\n\n[auth]\ntoken_hashes = []\n",
        )
        .unwrap();

        let hash1 = crate::auth::hash_token("pass-one").unwrap();
        let hash2 = crate::auth::hash_token("pass-two").unwrap();

        let updated1 = upsert_user_in_toml(&cfg_path, "alice", &hash1).unwrap();
        assert!(!updated1);

        let content1 = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(content1.contains("# Keep this comment"));

        let loaded1 = Config::load(Some(&cfg_path)).unwrap();
        assert_eq!(loaded1.auth.users.len(), 1);
        assert_eq!(loaded1.auth.users[0].username, "alice");
        assert_eq!(loaded1.auth.users[0].password_hash, hash1);

        let updated2 = upsert_user_in_toml(&cfg_path, "alice", &hash2).unwrap();
        assert!(updated2);

        let loaded2 = Config::load(Some(&cfg_path)).unwrap();
        assert_eq!(loaded2.auth.users.len(), 1);
        assert_eq!(loaded2.auth.users[0].password_hash, hash2);
    }

    #[test]
    fn upsert_caddy_domain_preserves_comments_and_updates() {
        let dir = tempfile::TempDir::new().unwrap();
        let env_path = dir.path().join("caddy.env");
        std::fs::write(
            &env_path,
            "# Caddy settings\nCIPHERDECK_DOMAIN=localhost\nCIPHERDECK_UPSTREAM=127.0.0.1:8443\n",
        )
        .unwrap();

        upsert_caddy_domain(&env_path, "vault.example.com").unwrap();
        let after1 = std::fs::read_to_string(&env_path).unwrap();
        assert!(after1.contains("# Caddy settings"));
        assert!(after1.contains("CIPHERDECK_DOMAIN=vault.example.com"));
        assert!(after1.contains("CIPHERDECK_UPSTREAM=127.0.0.1:8443"));
        assert!(!after1.contains("CIPHERDECK_DOMAIN=localhost"));

        upsert_caddy_domain(&env_path, "example.com:8449").unwrap();
        let after2 = std::fs::read_to_string(&env_path).unwrap();
        assert!(after2.contains("CIPHERDECK_DOMAIN=example.com:8449"));

        assert!(upsert_caddy_domain(&env_path, "bad domain").is_err());
        assert!(upsert_caddy_domain(&env_path, "bad;domain").is_err());
        assert!(upsert_caddy_domain(&env_path, "").is_err());
    }

    #[test]
    fn upsert_nginx_and_apache_preserve_ssl_and_avoid_duplication() {
        let dir = tempfile::TempDir::new().unwrap();
        let nginx_conf = dir.path().join("cipherdeck.conf");
        std::fs::write(
            &nginx_conf,
            "server {\n    listen 443 ssl;\n    server_name old.example.com;\n    ssl_certificate /etc/letsencrypt/live/old/fullchain.pem;\n}\n",
        )
        .unwrap();

        let prev = upsert_nginx_vhost(&nginx_conf, "vault.sonder.guru", "127.0.0.1:8443")
            .unwrap()
            .unwrap();
        assert!(prev.contains("old.example.com"));
        let updated = std::fs::read_to_string(&nginx_conf).unwrap();
        assert!(updated.contains("server_name vault.sonder.guru;"));
        assert!(updated.contains("ssl_certificate /etc/letsencrypt/live/old/fullchain.pem;"));
        assert_eq!(updated.matches("server {").count(), 1);

        let apache_conf = dir.path().join("apache-cipherdeck.conf");
        assert!(upsert_apache_vhost(&apache_conf, "vault.sonder.guru", "127.0.0.1:8443")
            .unwrap()
            .is_none());
        let a1 = std::fs::read_to_string(&apache_conf).unwrap();
        assert!(a1.contains("ServerName vault.sonder.guru"));
        assert!(a1.contains("<VirtualHost *:80>"));

        upsert_apache_vhost(&apache_conf, "new.sonder.guru", "127.0.0.1:8443").unwrap();
        let a2 = std::fs::read_to_string(&apache_conf).unwrap();
        assert!(a2.contains("ServerName new.sonder.guru"));
        assert!(!a2.contains("vault.sonder.guru"));
        assert_eq!(a2.matches("<VirtualHost").count(), 1);
    }
}

fn parse_bool(val: &str, name: &str) -> Result<bool, ConfigError> {
    match val.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(ConfigError::Validation(format!("invalid boolean for {name}: {val}"))),
    }
}
