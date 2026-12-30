//! Local MaxMind `.mmdb` database cache, atomic installer, and shared-storage refresh.
//!
//! Corresponds to PHP's `Stevebauman\Location\Drivers\LocalMaxMindDatabase`.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::future::Future;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::future::BoxFuture;
use sha2::{Digest, Sha256};

use crate::drivers::maxmind::{
    CachedReader, MaxMindConfig, MaxMindLocalType, ReaderCache, database_limit, verified_reader,
};
use crate::error::LocationError;
type PreparedDatabase = (String, Option<(tempfile::NamedTempFile, CachedReader)>);
use crate::http_client::{DEFAULT_HTTP_TIMEOUT, LookupContext};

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
    /// Timestamp precision depends on the backend. Refresh uses the SHA-256 of the bytes read.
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
/// Lock acquisition is async and deadline-aware (`try_lock` with yielding retries), and blocking
/// file I/O plus `Reader::verify` run on Tokio's blocking thread pool.
#[derive(Clone)]
pub struct LocalMaxMindDatabase {
    path: PathBuf,
    local_type: MaxMindLocalType,
    disk: Option<Arc<dyn StorageDisk>>,
    storage_path: String,
    ttl: Duration,
    max_bytes: u64,
    storage_timeout: Duration,
    publish_timeout: Duration,
    cache: Option<ReaderCache>,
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
    pub(crate) fn with_cache(mut self, cache: ReaderCache) -> Self {
        self.cache = Some(cache);
        self
    }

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
        let storage_timeout = if cfg.http.timeout.is_zero() {
            DEFAULT_HTTP_TIMEOUT
        } else {
            cfg.http.timeout
        };
        Self {
            path: cfg.local_path.clone(),
            local_type: cfg.local_type,
            disk: cfg.storage_disk.clone(),
            storage_path,
            ttl,
            max_bytes: database_limit(cfg.max_database_bytes),
            storage_timeout,
            publish_timeout: cfg.publish_timeout,
            cache: None,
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
        self.path_with_context(&LookupContext::new()).await
    }

    /// Returns the local `.mmdb` path, bounding any shared-storage lock waits and I/O by `ctx`.
    ///
    /// When a previous local database already exists and shared storage stalls, refresh gives up
    /// before exhausting `ctx` so the caller can continue serving the stale local database.
    pub async fn path_with_context(&self, ctx: &LookupContext) -> PathBuf {
        if !self.path.as_os_str().is_empty() && self.disk.is_some() && !ctx.is_expired() && self.is_expired()
        {
            let must_wait = fs::metadata(&self.path).is_err();
            let refresh_ctx = self.refresh_context(ctx, must_wait);
            let _ = self.try_refresh(&refresh_ctx, must_wait).await;
        }
        self.path.clone()
    }

    fn refresh_context(&self, ctx: &LookupContext, must_wait: bool) -> LookupContext {
        match ctx.remaining() {
            Some(rem) if !must_wait => {
                // Reserve half of the remaining lookup budget so an existing local database can
                // still be opened and queried if shared storage stalls.
                let budget = (rem / 2).max(Duration::from_millis(1)).min(rem);
                LookupContext::with_timeout(budget)
            }
            Some(_) => ctx.clone(),
            None => LookupContext::with_timeout(self.storage_timeout),
        }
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
        self.install_bytes_with_context(&LookupContext::new(), mmdb_bytes)
            .await
    }

    /// Validates and installs `mmdb_bytes`, bounding lock acquisition, verification, and shared
    /// storage publishing by `ctx` (or `http.timeout` / 3s default when `ctx` has no deadline).
    ///
    /// # Errors
    ///
    /// Returns [`LocationError::InvalidConfig`] if `local_path` is empty,
    /// [`LocationError::Timeout`] if the deadline expires before completion, or
    /// [`LocationError::DatabaseInvalid`] if validation, locking, replacement, or publishing fails.
    pub async fn install_bytes_with_context(
        &self,
        ctx: &LookupContext,
        mmdb_bytes: Bytes,
    ) -> Result<(), LocationError> {
        if self.path.as_os_str().is_empty() {
            return Err(LocationError::InvalidConfig {
                message: "MaxMind local path is required".to_owned(),
            });
        }
        let effective_ctx = if ctx.remaining().is_some() {
            ctx.clone()
        } else {
            LookupContext::with_timeout(self.storage_timeout)
        };
        let dir = self.directory();
        create_private_dir(&dir)?;
        let lock_path = sidecar_path(&self.path, ".lock");
        let lock = acquire_file_lock(lock_path, true, &effective_ctx).await?;

        let (digest, candidate) = self
            .prepare_verified_temp_async(&effective_ctx, mmdb_bytes.clone())
            .await?;
        if effective_ctx.is_expired() {
            return Err(LocationError::Timeout {
                operation: "install database",
            });
        }
        // Commit the live rename and version invalidation synchronously while `_lock` is held.
        if let Some((temp, reader)) = candidate {
            self.commit_prepared_temp(temp, reader)?;
        }

        if let Some(disk) = &self.disk {
            let publish_ctx = if self.publish_timeout.is_zero() {
                effective_ctx.clone()
            } else {
                LookupContext::with_timeout(
                    ctx.remaining()
                        .map_or(self.publish_timeout, |rem| rem.min(self.publish_timeout)),
                )
            };
            if let Err(err) = await_with_context(
                &publish_ctx,
                "publish shared database",
                disk.write(&self.storage_path, mmdb_bytes),
            )
            .await
            {
                let _ = self.finish_metadata(lock, None).await;
                return Err(err);
            }
        }
        self.finish_metadata(lock, Some(digest)).await
    }

    // Move the lock with the task so cancellation cannot leave an older writer running unlocked.
    async fn finish_metadata(
        &self,
        lock: FileLockGuard,
        digest: Option<String>,
    ) -> Result<(), LocationError> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            let _lock = lock;
            if let Some(version) = digest {
                this.write_version(&version)?;
            }
            this.mark_checked()
        })
        .await
        .map_err(|_| LocationError::DatabaseInvalid {
            message: "database metadata task failed".to_owned(),
        })?
    }

    /// Reads `source_path` (bounded by `max_database_bytes`), validates it, and installs it atomically.
    ///
    /// # Errors
    ///
    /// Returns [`LocationError::DatabaseInvalid`] if the file cannot be read, exceeds the size cap,
    /// or fails MaxMind verification.
    pub async fn install_from_path(&self, source_path: &Path) -> Result<(), LocationError> {
        let path = source_path.to_owned();
        let limit = self.max_bytes;
        let data = tokio::task::spawn_blocking(move || {
            let mut file = open_regular_nofollow(&path).map_err(|_| LocationError::DatabaseInvalid {
                message: "failed to open source database".to_owned(),
            })?;
            let mut buf = Vec::new();

            Read::by_ref(&mut file)
                .take(limit.saturating_add(1))
                .read_to_end(&mut buf)
                .map_err(|_| LocationError::DatabaseInvalid {
                    message: "failed to read source database".to_owned(),
                })?;
            if (buf.len() as u64) > limit {
                return Err(LocationError::DatabaseInvalid {
                    message: "source database exceeds maximum size".to_owned(),
                });
            }
            Ok(Bytes::from(buf))
        })
        .await
        .map_err(|_| LocationError::DatabaseInvalid {
            message: "database read task failed".to_owned(),
        })??;
        self.install_bytes(data).await
    }

    async fn try_refresh(&self, ctx: &LookupContext, wait_for_lock: bool) -> Result<(), LocationError> {
        let Some(disk) = &self.disk else {
            return Ok(());
        };
        let dir = self.directory();
        create_private_dir(&dir)?;
        let lock_path = sidecar_path(&self.path, ".lock");
        let lock = acquire_file_lock(lock_path, wait_for_lock, ctx).await?;

        if !self.is_expired() {
            return Ok(());
        }

        let result = async {
            let data = await_with_context(
                ctx,
                "read shared database",
                disk.read(&self.storage_path, self.max_bytes),
            )
            .await
            .map_err(|err| match err {
                LocationError::Timeout { operation } => LocationError::Timeout { operation },
                _ => LocationError::DatabaseInvalid {
                    message: "failed to read shared database".to_owned(),
                },
            })?;
            let (digest, candidate) = self.prepare_verified_temp_async(ctx, data).await?;
            if ctx.is_expired() {
                return Err(LocationError::Timeout {
                    operation: "refresh database",
                });
            }
            if let Some((temp, reader)) = candidate {
                self.commit_prepared_temp(temp, reader)?;
            }
            Ok(digest)
        }
        .await;
        match result {
            Ok(digest) => self.finish_metadata(lock, Some(digest)).await,
            Err(err) => {
                if fs::metadata(&self.path).is_ok() {
                    let _ = self.finish_metadata(lock, None).await;
                }
                Err(err)
            }
        }
    }

    async fn prepare_verified_temp_async(
        &self,
        ctx: &LookupContext,
        data: Bytes,
    ) -> Result<PreparedDatabase, LocationError> {
        let this = self.clone();
        let fut = async move {
            tokio::task::spawn_blocking(move || this.prepare_verified_temp_sync(&data))
                .await
                .map_err(|_| LocationError::DatabaseInvalid {
                    message: "database verification task failed".to_owned(),
                })?
        };
        await_with_context(ctx, "verify database", fut).await
    }

    fn prepare_verified_temp_sync(&self, data: &[u8]) -> Result<PreparedDatabase, LocationError> {
        if (data.len() as u64) > self.max_bytes {
            return Err(LocationError::DatabaseInvalid {
                message: "candidate database exceeds maximum size".to_owned(),
            });
        }

        let digest = sha256_hex(data);
        if let Some(cache) = &self.cache
            && let Ok(slot) = cache.try_lock()
            && let Some(reader) = slot.as_ref()
            && reader.digest.as_ref() == Some(&digest)
            && let Ok(meta) = fs::symlink_metadata(&self.path)
            && meta.is_file()
            && reader.matches(&meta)
        {
            return Ok((digest, None));
        }
        let reader = Arc::new(verified_reader(data, self.local_type)?);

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

        let meta = temp
            .as_file()
            .metadata()
            .map_err(|_| LocationError::DatabaseInvalid {
                message: "failed to stat candidate database".to_owned(),
            })?;
        Ok((
            digest.clone(),
            Some((
                temp,
                CachedReader {
                    meta,
                    reader,
                    digest: Some(digest),
                },
            )),
        ))
    }

    fn commit_prepared_temp(
        &self,
        temp: tempfile::NamedTempFile,
        candidate: CachedReader,
    ) -> Result<(), LocationError> {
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

        // A concurrent cold read may hold the slot. Its next lookup will detect
        // the rename by file identity. Never block the async executor on that read.
        let slot = self.cache.as_ref().and_then(|cache| cache.try_lock().ok());
        temp.persist(&self.path)
            .map_err(|_| LocationError::DatabaseInvalid {
                message: "failed to atomically replace database".to_owned(),
            })?;
        if let Some(mut slot) = slot {
            *slot = Some(candidate);
        }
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
    match fs::metadata(dir) {
        Ok(meta) if meta.is_dir() => return Ok(()),
        Ok(_) => {
            return Err(LocationError::DatabaseInvalid {
                message: "database directory path is not a directory".to_owned(),
            });
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(_) => {
            return Err(LocationError::DatabaseInvalid {
                message: "failed to inspect database directory".to_owned(),
            });
        }
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            if fs::metadata(dir).is_ok_and(|m| m.is_dir()) {
                Ok(())
            } else {
                Err(LocationError::DatabaseInvalid {
                    message: "database directory path is not a directory".to_owned(),
                })
            }
        }
        Err(_) => Err(LocationError::DatabaseInvalid {
            message: "failed to create database directory".to_owned(),
        }),
    }
}

/// Opens an existing regular file without following symbolic links or blocking on FIFOs on Unix.
pub(crate) fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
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

fn open_lock_file(lock_path: &Path) -> Result<File, LocationError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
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
    Ok(file)
}

async fn acquire_file_lock(
    lock_path: PathBuf,
    wait: bool,
    ctx: &LookupContext,
) -> Result<FileLockGuard, LocationError> {
    if ctx.is_expired() {
        return Err(LocationError::Timeout {
            operation: "lock database",
        });
    }
    let file = open_lock_file(&lock_path)?;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(FileLockGuard { file }),
            Err(TryLockError::WouldBlock) => {
                if !wait {
                    return Err(LocationError::DatabaseInvalid {
                        message: "database lock is busy".to_owned(),
                    });
                }
                if ctx.is_expired() {
                    return Err(LocationError::Timeout {
                        operation: "lock database",
                    });
                }
                let delay = ctx
                    .remaining()
                    .map_or(Duration::from_millis(5), |rem| rem.min(Duration::from_millis(5)));
                if delay.is_zero() {
                    return Err(LocationError::Timeout {
                        operation: "lock database",
                    });
                }
                tokio::time::sleep(delay).await;
            }
            Err(_) => {
                return Err(LocationError::DatabaseInvalid {
                    message: "failed to acquire database lock".to_owned(),
                });
            }
        }
    }
}

async fn await_with_context<T, F>(
    ctx: &LookupContext,
    operation: &'static str,
    fut: F,
) -> Result<T, LocationError>
where
    F: Future<Output = Result<T, LocationError>>,
{
    match ctx.remaining() {
        Some(rem) if rem.is_zero() => Err(LocationError::Timeout { operation }),
        Some(rem) => tokio::time::timeout(rem, fut)
            .await
            .map_err(|_| LocationError::Timeout { operation })?,
        None => fut.await,
    }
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
