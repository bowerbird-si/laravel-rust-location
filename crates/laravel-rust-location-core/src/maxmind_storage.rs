//! Local MaxMind `.mmdb` database cache, atomic installer, and shared-storage refresh.
//!
//! Corresponds to PHP's `Stevebauman\Location\Drivers\LocalMaxMindDatabase`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::future::BoxFuture;
use sha2::{Digest, Sha256};

use crate::drivers::maxmind::{MaxMindConfig, MaxMindLocalType, compatible_mmdb_type, database_limit};
use crate::error::LocationError;

/// Default shared storage path for the MaxMind database.
pub const DEFAULT_STORAGE_PATH: &str = "maxmind/GeoLite2-City.mmdb";

/// Default shared storage refresh TTL (1 hour).
pub const DEFAULT_STORAGE_TTL: Duration = Duration::from_secs(3600);

/// Streaming/object storage subset used by [`LocalMaxMindDatabase`] to synchronize `.mmdb` files
/// across multiple application instances (PHP: Laravel Filesystem disk).
pub trait StorageDisk: Send + Sync {
    /// Returns the last-modified timestamp of `path` on the shared disk, if present.
    fn last_modified<'a>(&'a self, path: &'a str)
    -> BoxFuture<'a, Result<Option<SystemTime>, LocationError>>;

    /// Reads the object at `path`, aborting if it exceeds `max_bytes`.
    fn read<'a>(&'a self, path: &'a str, max_bytes: u64) -> BoxFuture<'a, Result<Bytes, LocationError>>;

    /// Atomically publishes `contents` to `path` on the shared disk.
    fn write<'a>(&'a self, path: &'a str, contents: Bytes) -> BoxFuture<'a, Result<(), LocationError>>;

    /// Returns a version identifier for `path` (for example a content digest or ETag).
    ///
    /// Defaults to formatting [`Self::last_modified`] as nanoseconds since the Unix epoch.
    /// Backends that expose a content digest or object version may override this for stronger
    /// multi-publisher consistency.
    fn version<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Option<String>, LocationError>> {
        Box::pin(async move {
            let modified = self.last_modified(path).await?;
            Ok(modified.map(format_timestamp_version))
        })
    }
}

/// Manages local caching, TTL-gated shared-storage refreshes, `.mmdb` verification, and atomic
/// replacement of a MaxMind database (PHP: `LocalMaxMindDatabase`).
///
/// Note that [`maxminddb::Reader::verify`] runs synchronously under the `.lock` advisory file
/// lock during installation and refresh.
#[derive(Clone)]
pub struct LocalMaxMindDatabase {
    path: PathBuf,
    local_type: MaxMindLocalType,
    disk: Option<Arc<dyn StorageDisk>>,
    storage_path: String,
    ttl: Duration,
    max_bytes: u64,
}

impl std::fmt::Debug for LocalMaxMindDatabase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalMaxMindDatabase")
            .field("path", &self.path)
            .field("local_type", &self.local_type)
            .field("has_storage_disk", &self.disk.is_some())
            .field("storage_path", &self.storage_path)
            .field("ttl", &self.ttl)
            .field("max_bytes", &self.max_bytes)
            .finish()
    }
}

impl LocalMaxMindDatabase {
    /// Constructs a [`LocalMaxMindDatabase`] from a [`MaxMindConfig`].
    #[must_use]
    pub fn from_config(cfg: &MaxMindConfig) -> Self {
        let storage_path = if cfg.storage_path.is_empty() {
            DEFAULT_STORAGE_PATH.to_owned()
        } else {
            cfg.storage_path.clone()
        };
        let ttl = if cfg.storage_ttl.is_zero() {
            DEFAULT_STORAGE_TTL
        } else {
            cfg.storage_ttl
        };
        Self {
            path: cfg.local_path.clone(),
            local_type: cfg.local_type,
            disk: cfg.storage_disk.clone(),
            storage_path,
            ttl,
            max_bytes: database_limit(cfg.max_database_bytes),
        }
    }

    /// Returns the directory holding the local `.mmdb` file (PHP: `LocalMaxMindDatabase::directory`).
    #[must_use]
    pub fn directory(&self) -> PathBuf {
        self.path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    }

    /// Returns the local `.mmdb` path, refreshing from shared storage when the TTL has expired
    /// (PHP: `LocalMaxMindDatabase::path`).
    ///
    /// If the shared disk is unavailable, the previously installed local database remains in use.
    pub async fn path(&self) -> PathBuf {
        if !self.path.as_os_str().is_empty() && self.disk.is_some() && self.is_expired() {
            let must_wait = fs::metadata(&self.path).is_err();
            let _ = self.try_refresh(must_wait).await;
        }
        self.path.clone()
    }

    /// Validates `mmdb_bytes` (format, integrity via `verify()`, and `local_type` compatibility),
    /// atomically installs the database at `local_path`, and publishes it to shared storage when
    /// configured (PHP: `LocalMaxMindDatabase::install`).
    ///
    /// # Errors
    ///
    /// Returns [`LocationError::InvalidConfig`] if `local_path` is empty, or
    /// [`LocationError::DatabaseInvalid`] if validation, locking, replacement, or publishing fails.
    pub async fn install_bytes(&self, mmdb_bytes: Bytes) -> Result<(), LocationError> {
        if self.path.as_os_str().is_empty() {
            return Err(LocationError::InvalidConfig {
                message: "MaxMind local path is required".to_owned(),
            });
        }
        let dir = self.directory();
        create_private_dir(&dir)?;
        let lock_path = sidecar_path(&self.path, ".lock");
        let _lock = acquire_file_lock(&lock_path, true)?;

        let digest = sha256_hex(&mmdb_bytes);
        self.store_verified_sync(&mmdb_bytes)?;

        if let Some(disk) = &self.disk {
            if let Err(err) = disk.write(&self.storage_path, mmdb_bytes).await {
                let _ = self.mark_checked();
                return Err(err);
            }
            let version = match disk.version(&self.storage_path).await {
                Ok(Some(v)) => format!("{v}:{digest}"),
                Ok(None) => digest,
                Err(_) => {
                    return Err(LocationError::DatabaseInvalid {
                        message: "failed to read published database version".to_owned(),
                    });
                }
            };
            self.write_version(&version)?;
            self.mark_checked()?;
        } else {
            let modified = fs::metadata(&self.path).and_then(|m| m.modified()).map_err(|_| {
                LocationError::DatabaseInvalid {
                    message: "failed to stat installed database".to_owned(),
                }
            })?;
            let version = format!("{}:{digest}", format_timestamp_version(modified));
            self.write_version(&version)?;
            self.mark_checked()?;
        }

        Ok(())
    }

    /// Reads `source_path` (bounded by `max_database_bytes`), validates it, and installs it atomically.
    ///
    /// # Errors
    ///
    /// Returns [`LocationError::DatabaseInvalid`] if the file cannot be read, exceeds the size cap,
    /// or fails MaxMind verification.
    pub async fn install_from_path(&self, source_path: &Path) -> Result<(), LocationError> {
        let mut file = open_regular_nofollow(source_path).map_err(|_| LocationError::DatabaseInvalid {
            message: "failed to open source database".to_owned(),
        })?;
        let mut buf = Vec::new();
        let limit = self.max_bytes.saturating_add(1);
        Read::by_ref(&mut file)
            .take(limit)
            .read_to_end(&mut buf)
            .map_err(|_| LocationError::DatabaseInvalid {
                message: "failed to read source database".to_owned(),
            })?;
        if (buf.len() as u64) > self.max_bytes {
            return Err(LocationError::DatabaseInvalid {
                message: "source database exceeds maximum size".to_owned(),
            });
        }
        self.install_bytes(Bytes::from(buf)).await
    }

    async fn try_refresh(&self, wait_for_lock: bool) -> Result<(), LocationError> {
        let Some(disk) = &self.disk else {
            return Ok(());
        };
        let dir = self.directory();
        create_private_dir(&dir)?;
        let lock_path = sidecar_path(&self.path, ".lock");
        let _lock = acquire_file_lock(&lock_path, wait_for_lock)?;

        if !self.is_expired() {
            return Ok(());
        }

        let result = async {
            let remote_version =
                disk.version(&self.storage_path)
                    .await
                    .map_err(|_| LocationError::DatabaseInvalid {
                        message: "failed to check shared database version".to_owned(),
                    })?;

            if fs::metadata(&self.path).is_ok()
                && let Some(ref remote_ver) = remote_version
                && self.matches_remote_version(remote_ver)
            {
                return Ok(());
            }

            let data = disk.read(&self.storage_path, self.max_bytes).await.map_err(|_| {
                LocationError::DatabaseInvalid {
                    message: "failed to read shared database".to_owned(),
                }
            })?;
            let digest = sha256_hex(&data);
            self.store_verified_sync(&data)?;
            let stored_version = match remote_version {
                Some(v) => format!("{v}:{digest}"),
                None => digest,
            };
            self.write_version(&stored_version)?;
            Ok(())
        }
        .await;

        if fs::metadata(&self.path).is_ok() {
            let _ = self.mark_checked();
        }
        result
    }

    fn store_verified_sync(&self, data: &[u8]) -> Result<(), LocationError> {
        if (data.len() as u64) > self.max_bytes {
            return Err(LocationError::DatabaseInvalid {
                message: "candidate database exceeds maximum size".to_owned(),
            });
        }

        let reader = maxminddb::Reader::from_source(data).map_err(|_| LocationError::DatabaseInvalid {
            message: "failed to open candidate database".to_owned(),
        })?;
        reader.verify().map_err(|_| LocationError::DatabaseInvalid {
            message: "candidate database failed integrity verification".to_owned(),
        })?;
        if !compatible_mmdb_type(&reader.metadata().database_type, self.local_type) {
            return Err(LocationError::DatabaseInvalid {
                message: "candidate database type does not match configured local type".to_owned(),
            });
        }

        let dir = self.directory();
        let mut temp = tempfile::Builder::new()
            .prefix(".maxmind-install-")
            .tempfile_in(&dir)
            .map_err(|_| LocationError::DatabaseInvalid {
                message: "failed to create temporary database file".to_owned(),
            })?;
        temp.write_all(data)
            .and_then(|()| temp.flush())
            .map_err(|_| LocationError::DatabaseInvalid {
                message: "failed to write temporary database file".to_owned(),
            })?;

        if self.disk.is_some() {
            let ver_path = sidecar_path(&self.path, ".version");
            if let Err(err) = fs::remove_file(&ver_path)
                && err.kind() != io::ErrorKind::NotFound
            {
                return Err(LocationError::DatabaseInvalid {
                    message: "failed to invalidate previous database version".to_owned(),
                });
            }
        }

        temp.persist(&self.path)
            .map_err(|_| LocationError::DatabaseInvalid {
                message: "failed to atomically replace database".to_owned(),
            })?;
        Ok(())
    }

    fn is_expired(&self) -> bool {
        let Ok(db_meta) = fs::metadata(&self.path) else {
            return true;
        };
        if !db_meta.is_file() {
            return true;
        }
        let checked_path = sidecar_path(&self.path, ".checked");
        let Ok(meta) = fs::symlink_metadata(&checked_path) else {
            return true;
        };
        if !meta.is_file() {
            return true;
        }
        let Ok(modified) = meta.modified() else {
            return true;
        };
        match SystemTime::now().duration_since(modified) {
            Ok(elapsed) => elapsed >= self.ttl,
            Err(_) => false,
        }
    }

    fn matches_remote_version(&self, remote_version: &str) -> bool {
        let ver_path = sidecar_path(&self.path, ".version");
        let Ok(mut f) = open_regular_nofollow(&ver_path) else {
            return false;
        };
        let mut buf = Vec::new();
        if Read::by_ref(&mut f).take(160).read_to_end(&mut buf).is_err() {
            return false;
        }
        let Ok(stored) = std::str::from_utf8(&buf) else {
            return false;
        };
        stored == remote_version
            || stored
                .strip_prefix(remote_version)
                .is_some_and(|rest| rest.starts_with(':'))
    }

    fn write_version(&self, version: &str) -> Result<(), LocationError> {
        self.write_sidecar(".version", version.as_bytes())
            .map_err(|_| LocationError::DatabaseInvalid {
                message: "failed to write database version metadata".to_owned(),
            })
    }

    fn mark_checked(&self) -> Result<(), LocationError> {
        self.write_sidecar(".checked", b"")
            .map_err(|_| LocationError::DatabaseInvalid {
                message: "failed to write database check marker".to_owned(),
            })
    }

    fn write_sidecar(&self, suffix: &str, bytes: &[u8]) -> io::Result<()> {
        let dir = self.directory();
        let mut temp = tempfile::Builder::new()
            .prefix(".maxmind-meta-")
            .tempfile_in(&dir)?;
        temp.write_all(bytes)?;
        temp.flush()?;
        let target = sidecar_path(&self.path, suffix);
        temp.persist(&target).map_err(|err| err.error)?;
        Ok(())
    }
}

pub(crate) fn sidecar_path(base: &Path, suffix: &str) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn create_private_dir(dir: &Path) -> Result<(), LocationError> {
    fs::create_dir_all(dir).map_err(|_| LocationError::DatabaseInvalid {
        message: "failed to create database directory".to_owned(),
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Opens an existing regular file without following symbolic links on Unix.
pub(crate) fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }
    Ok(file)
}

struct FileLockGuard {
    file: File,
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn acquire_file_lock(lock_path: &Path, wait: bool) -> Result<FileLockGuard, LocationError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(lock_path).map_err(|_| LocationError::DatabaseInvalid {
        message: "failed to open database lock file".to_owned(),
    })?;
    let meta = file.metadata().map_err(|_| LocationError::DatabaseInvalid {
        message: "failed to inspect database lock file".to_owned(),
    })?;
    if !meta.is_file() {
        return Err(LocationError::DatabaseInvalid {
            message: "database lock path is not a regular file".to_owned(),
        });
    }
    if wait {
        file.lock().map_err(|_| LocationError::DatabaseInvalid {
            message: "failed to acquire database lock".to_owned(),
        })?;
    } else {
        file.try_lock().map_err(|_| LocationError::DatabaseInvalid {
            message: "database lock is busy".to_owned(),
        })?;
    }
    Ok(FileLockGuard { file })
}

fn format_timestamp_version(ts: SystemTime) -> String {
    match ts.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos().to_string(),
        Err(err) => format!("-{}", err.duration().as_nanos()),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}
