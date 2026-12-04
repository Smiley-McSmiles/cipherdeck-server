use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::fs;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::error::ApiError;

pub const CDECK_MAGIC: &[u8; 8] = b"CDECK\x00\x01\x00";
pub const CDECK_V2_MAGIC: &[u8; 8] = b"CDECK\x00\x02\x00";
pub const LEGACY_WSAFE_MAGIC: &[u8; 8] = b"WSAFE\x00\x01\x00";
pub const CDECK_HEADER_LEN: usize = 96;
pub const CDECK_V2_HEADER_LEN: usize = 128;

fn default_format_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultMeta {
    pub vault_id: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub revision: u64,
    pub updated_at: DateTime<Utc>,
    #[serde(default = "default_format_version")]
    pub format_version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PutCondition {
    None,
    IfMatch(String),
    IfNoneMatchStar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutOutcome {
    Created,
    Updated,
    Unchanged,
}

#[derive(Clone)]
pub struct VaultStorage {
    vaults_dir: PathBuf,
    backups_dir: PathBuf,
    max_vault_size_bytes: usize,
    backups_keep: usize,
    validate_cdeck_magic: bool,
    locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
}

impl VaultStorage {
    pub async fn new(
        data_dir: &Path,
        max_vault_size_bytes: usize,
        backups_keep: usize,
        validate_cdeck_magic: bool,
    ) -> Result<Self, std::io::Error> {
        let vaults_dir = data_dir.join("vaults");
        let backups_dir = data_dir.join("backups");
        fs::create_dir_all(&vaults_dir).await?;
        fs::create_dir_all(&backups_dir).await?;

        Ok(Self {
            vaults_dir,
            backups_dir,
            max_vault_size_bytes,
            backups_keep,
            validate_cdeck_magic,
            locks: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn max_vault_size_bytes(&self) -> usize {
        self.max_vault_size_bytes
    }

    async fn vault_lock(&self, ns: &str, vault_id: &str) -> Arc<Mutex<()>> {
        let key = format!("{ns}/{vault_id}");
        let mut guard = self.locks.lock().await;
        Arc::clone(
            guard
                .entry(key)
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }

    fn user_vaults_dir(&self, ns: &str) -> PathBuf {
        self.vaults_dir.join(ns)
    }

    fn vault_path(&self, ns: &str, vault_id: &str) -> PathBuf {
        self.user_vaults_dir(ns).join(format!("{vault_id}.cdeck"))
    }

    fn meta_path(&self, ns: &str, vault_id: &str) -> PathBuf {
        self.user_vaults_dir(ns).join(format!("{vault_id}.meta.json"))
    }

    fn backup_dir_for(&self, ns: &str, vault_id: &str) -> PathBuf {
        self.backups_dir.join(ns).join(vault_id)
    }

    pub fn validate_namespace(raw: &str) -> Result<&str, ApiError> {
        if raw == "_default" {
            return Ok(raw);
        }
        if raw.is_empty() || raw.len() > 64 {
            return Err(ApiError::BadRequest("invalid user namespace".into()));
        }
        if raw.contains("..") || raw.contains('/') || raw.contains('\\') || raw.contains('\0') {
            return Err(ApiError::BadRequest("invalid user namespace".into()));
        }
        let mut chars = raw.chars();
        let first = chars.next().unwrap();
        if !first.is_ascii_alphanumeric()
            || !chars.all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
        {
            return Err(ApiError::BadRequest("invalid user namespace".into()));
        }
        Ok(raw)
    }

    pub fn validate_vault_id(raw: &str) -> Result<String, ApiError> {
        if raw.is_empty() || raw.len() > 64 {
            return Err(ApiError::BadRequest(
                "vault_id must be between 1 and 64 characters".into(),
            ));
        }
        if raw.contains("..") || raw.contains('/') || raw.contains('\\') || raw.contains('\0') {
            return Err(ApiError::BadRequest("invalid characters in vault_id".into()));
        }
        let mut chars = raw.chars();
        let first = chars.next().unwrap();
        if !first.is_ascii_alphanumeric() {
            return Err(ApiError::BadRequest(
                "vault_id must start with an ASCII letter or digit".into(),
            ));
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-') {
            return Err(ApiError::BadRequest(
                "vault_id may only contain ASCII letters, digits, '.', '_', and '-'".into(),
            ));
        }

        let normalized = raw.strip_suffix(".cdeck").unwrap_or(raw);
        if normalized.is_empty() {
            return Err(ApiError::BadRequest("vault_id cannot be empty".into()));
        }
        Ok(normalized.to_string())
    }

    fn validate_payload(&self, bytes: &[u8]) -> Result<u32, ApiError> {
        if bytes.len() > self.max_vault_size_bytes {
            return Err(ApiError::PayloadTooLarge(format!(
                "vault size {} bytes exceeds maximum {} bytes",
                bytes.len(),
                self.max_vault_size_bytes
            )));
        }
        if self.validate_cdeck_magic {
            if bytes.len() < 8 {
                return Err(ApiError::BadRequest(format!(
                    "invalid .cdeck vault: payload shorter than {CDECK_HEADER_LEN}-byte header"
                )));
            }
            let magic = &bytes[0..8];
            if magic == CDECK_V2_MAGIC {
                if bytes.len() < CDECK_V2_HEADER_LEN {
                    return Err(ApiError::BadRequest(format!(
                        "invalid .cdeck v2 vault: payload shorter than {CDECK_V2_HEADER_LEN}-byte header"
                    )));
                }
                return Ok(2);
            }
            if magic == CDECK_MAGIC || magic == LEGACY_WSAFE_MAGIC {
                if bytes.len() < CDECK_HEADER_LEN {
                    return Err(ApiError::BadRequest(format!(
                        "invalid .cdeck vault: payload shorter than {CDECK_HEADER_LEN}-byte header"
                    )));
                }
                return Ok(1);
            }
            return Err(ApiError::BadRequest(
                "invalid .cdeck vault: unrecognized magic header".into(),
            ));
        } else if bytes.is_empty() {
            return Err(ApiError::BadRequest("vault payload cannot be empty".into()));
        }
        if bytes.starts_with(CDECK_V2_MAGIC) {
            Ok(2)
        } else {
            Ok(1)
        }
    }

    async fn read_or_recover_meta(
        &self,
        ns: &str,
        vault_id: &str,
    ) -> Result<Option<VaultMeta>, ApiError> {
        let vpath = self.vault_path(ns, vault_id);
        if !fs::try_exists(&vpath)
            .await
            .map_err(|e| ApiError::Internal(format!("stat vault failed: {e}")))?
        {
            return Ok(None);
        }

        let mpath = self.meta_path(ns, vault_id);
        if let Ok(raw) = fs::read(&mpath).await {
            if let Ok(meta) = serde_json::from_slice::<VaultMeta>(&raw) {
                return Ok(Some(meta));
            }
        }

        // Recover metadata from the .cdeck file if sidecar is missing or corrupt.
        let data = fs::read(&vpath)
            .await
            .map_err(|e| ApiError::Internal(format!("read vault failed: {e}")))?;
        let fs_meta = fs::metadata(&vpath)
            .await
            .map_err(|e| ApiError::Internal(format!("metadata vault failed: {e}")))?;
        let updated_at: DateTime<Utc> = fs_meta
            .modified()
            .map(DateTime::<Utc>::from)
            .unwrap_or_else(|_| Utc::now());

        let format_version = if data.starts_with(CDECK_V2_MAGIC) { 2 } else { 1 };
        let meta = VaultMeta {
            vault_id: vault_id.to_string(),
            size_bytes: data.len() as u64,
            sha256: sha256_hex(&data),
            revision: 1,
            updated_at,
            format_version,
        };
        let _ = write_json_atomic(&mpath, &meta).await;
        Ok(Some(meta))
    }

    pub async fn list_vaults(&self, raw_ns: &str) -> Result<Vec<VaultMeta>, ApiError> {
        let ns = Self::validate_namespace(raw_ns)?;
        let dir = self.user_vaults_dir(ns);
        if !fs::try_exists(&dir).await.unwrap_or(false) {
            return Ok(Vec::new());
        }

        let mut entries = fs::read_dir(&dir)
            .await
            .map_err(|e| ApiError::Internal(format!("read vaults dir failed: {e}")))?;
        let mut vaults = Vec::new();
        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|e| ApiError::Internal(format!("iterate vaults dir failed: {e}")))?
        {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if let Some(stem) = name_str.strip_suffix(".cdeck") {
                if let Ok(id) = Self::validate_vault_id(stem) {
                    if let Some(meta) = self.read_or_recover_meta(ns, &id).await? {
                        vaults.push(meta);
                    }
                }
            }
        }
        vaults.sort_by(|a, b| a.vault_id.cmp(&b.vault_id));
        Ok(vaults)
    }

    pub async fn get_meta(&self, raw_ns: &str, raw_id: &str) -> Result<VaultMeta, ApiError> {
        let ns = Self::validate_namespace(raw_ns)?;
        let vault_id = Self::validate_vault_id(raw_id)?;
        let lock = self.vault_lock(ns, &vault_id).await;
        let _guard = lock.lock().await;

        self.read_or_recover_meta(ns, &vault_id)
            .await?
            .ok_or_else(|| ApiError::NotFound(format!("vault '{vault_id}' not found")))
    }

    pub async fn get_vault(
        &self,
        raw_ns: &str,
        raw_id: &str,
    ) -> Result<(VaultMeta, Vec<u8>), ApiError> {
        let ns = Self::validate_namespace(raw_ns)?;
        let vault_id = Self::validate_vault_id(raw_id)?;
        let lock = self.vault_lock(ns, &vault_id).await;
        let _guard = lock.lock().await;

        let meta = self
            .read_or_recover_meta(ns, &vault_id)
            .await?
            .ok_or_else(|| ApiError::NotFound(format!("vault '{vault_id}' not found")))?;
        let bytes = fs::read(self.vault_path(ns, &vault_id))
            .await
            .map_err(|e| ApiError::Internal(format!("failed to read vault: {e}")))?;

        Ok((meta, bytes))
    }

    pub async fn put_vault(
        &self,
        raw_ns: &str,
        raw_id: &str,
        bytes: Vec<u8>,
        condition: PutCondition,
    ) -> Result<(VaultMeta, PutOutcome), ApiError> {
        self.put_vault_with_options(raw_ns, raw_id, bytes, condition, false)
            .await
    }

    pub async fn put_vault_with_options(
        &self,
        raw_ns: &str,
        raw_id: &str,
        bytes: Vec<u8>,
        condition: PutCondition,
        allow_downgrade: bool,
    ) -> Result<(VaultMeta, PutOutcome), ApiError> {
        let ns = Self::validate_namespace(raw_ns)?;
        let vault_id = Self::validate_vault_id(raw_id)?;
        let new_format_version = self.validate_payload(&bytes)?;

        let lock = self.vault_lock(ns, &vault_id).await;
        let _guard = lock.lock().await;

        fs::create_dir_all(self.user_vaults_dir(ns))
            .await
            .map_err(|e| ApiError::Internal(format!("failed to create user vault dir: {e}")))?;

        let existing = self.read_or_recover_meta(ns, &vault_id).await?;
        let new_sha256 = sha256_hex(&bytes);

        match &condition {
            PutCondition::None => {}
            PutCondition::IfNoneMatchStar => {
                if existing.is_some() {
                    return Err(ApiError::Conflict {
                        message: format!("vault '{vault_id}' already exists"),
                        server_meta: existing,
                    });
                }
            }
            PutCondition::IfMatch(expected) => match &existing {
                Some(meta) if meta.sha256.eq_ignore_ascii_case(expected) => {}
                Some(meta) => {
                    return Err(ApiError::Conflict {
                        message: format!(
                            "If-Match mismatch: expected '{expected}', server has '{}'",
                            meta.sha256
                        ),
                        server_meta: Some(meta.clone()),
                    });
                }
                None => {
                    return Err(ApiError::Conflict {
                        message: format!("If-Match failed: vault '{vault_id}' does not exist"),
                        server_meta: None,
                    });
                }
            },
        }

        if let Some(ref meta) = existing {
            if meta.sha256 == new_sha256 {
                return Ok((meta.clone(), PutOutcome::Unchanged));
            }
            if meta.format_version > new_format_version && !allow_downgrade {
                return Err(ApiError::Conflict {
                    message: format!(
                        "version_downgrade_blocked: cannot overwrite format_version {} with {}",
                        meta.format_version, new_format_version
                    ),
                    server_meta: Some(meta.clone()),
                });
            }
            if self.backups_keep > 0 {
                self.create_backup(ns, &vault_id, meta.revision).await?;
            }
        }

        let new_revision = existing.as_ref().map_or(1, |m| m.revision + 1);
        let new_meta = VaultMeta {
            vault_id: vault_id.clone(),
            size_bytes: bytes.len() as u64,
            sha256: new_sha256,
            revision: new_revision,
            updated_at: Utc::now(),
            format_version: new_format_version,
        };

        let vpath = self.vault_path(ns, &vault_id);
        let mpath = self.meta_path(ns, &vault_id);
        write_bytes_atomic(&vpath, &bytes)
            .await
            .map_err(|e| ApiError::Internal(format!("failed to write vault: {e}")))?;
        write_json_atomic(&mpath, &new_meta)
            .await
            .map_err(|e| ApiError::Internal(format!("failed to write vault metadata: {e}")))?;

        let outcome = if existing.is_some() {
            PutOutcome::Updated
        } else {
            PutOutcome::Created
        };
        Ok((new_meta, outcome))
    }

    pub async fn delete_vault(&self, raw_ns: &str, raw_id: &str) -> Result<(), ApiError> {
        let ns = Self::validate_namespace(raw_ns)?;
        let vault_id = Self::validate_vault_id(raw_id)?;
        let lock = self.vault_lock(ns, &vault_id).await;
        let _guard = lock.lock().await;

        let existing = self.read_or_recover_meta(ns, &vault_id).await?;
        let Some(meta) = existing else {
            return Err(ApiError::NotFound(format!("vault '{vault_id}' not found")));
        };

        if self.backups_keep > 0 {
            let _ = self.create_backup(ns, &vault_id, meta.revision).await;
        }

        let vpath = self.vault_path(ns, &vault_id);
        let mpath = self.meta_path(ns, &vault_id);
        if fs::try_exists(&vpath).await.unwrap_or(false) {
            fs::remove_file(&vpath)
                .await
                .map_err(|e| ApiError::Internal(format!("failed to delete vault: {e}")))?;
        }
        if fs::try_exists(&mpath).await.unwrap_or(false) {
            let _ = fs::remove_file(&mpath).await;
        }
        Ok(())
    }

    async fn create_backup(
        &self,
        ns: &str,
        vault_id: &str,
        revision: u64,
    ) -> Result<(), ApiError> {
        let vpath = self.vault_path(ns, vault_id);
        if !fs::try_exists(&vpath).await.unwrap_or(false) {
            return Ok(());
        }

        let bdir = self.backup_dir_for(ns, vault_id);
        fs::create_dir_all(&bdir)
            .await
            .map_err(|e| ApiError::Internal(format!("failed to create backup dir: {e}")))?;

        let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
        let backup_name = format!("{ts}_rev{revision}.cdeck");
        let backup_path = bdir.join(backup_name);

        let bytes = fs::read(&vpath)
            .await
            .map_err(|e| ApiError::Internal(format!("failed to read vault for backup: {e}")))?;
        write_bytes_atomic(&backup_path, &bytes)
            .await
            .map_err(|e| ApiError::Internal(format!("failed to write backup: {e}")))?;

        // Prune oldest backups beyond `backups_keep`.
        let mut entries = fs::read_dir(&bdir)
            .await
            .map_err(|e| ApiError::Internal(format!("failed to list backups: {e}")))?;
        let mut files: Vec<PathBuf> = Vec::new();
        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|e| ApiError::Internal(format!("failed to iterate backups: {e}")))?
        {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("cdeck") {
                files.push(p);
            }
        }
        files.sort();
        if files.len() > self.backups_keep {
            let remove_count = files.len() - self.backups_keep;
            for old in files.into_iter().take(remove_count) {
                let _ = fs::remove_file(old).await;
            }
        }

        Ok(())
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

async fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), std::io::Error> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    write_bytes_atomic(path, &bytes).await
}

async fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing parent"))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path = parent.join(format!(".tmp.{file_name}.{}", Uuid::new_v4()));

    let write_res = async {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .await?;
        f.write_all(bytes).await?;
        f.sync_all().await?;
        drop(f);
        fs::rename(&tmp_path, path).await?;
        let parent_owned = parent.to_path_buf();
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(dir) = std::fs::File::open(parent_owned) {
                let _ = dir.sync_all();
            }
        })
        .await;
        Ok::<(), std::io::Error>(())
    }
    .await;

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path).await;
    }
    write_res
}
