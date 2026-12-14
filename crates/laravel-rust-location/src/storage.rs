//! Bridges Laravel for Rust's `laravel::storage::Disk` to [`StorageDisk`].

use std::time::SystemTime;

use bytes::Bytes;
use futures_util::future::BoxFuture;
use laravel_rust_location_core::{LocationError, StorageDisk};

/// Lazily resolves a named Laravel storage disk inside the active application context on each
/// operation (PHP: `Storage::disk($disk)` inside `LocalMaxMindDatabase`).
#[derive(Debug, Clone)]
pub struct LaravelStorageDisk {
    disk_name: String,
}

impl LaravelStorageDisk {
    /// Creates an adapter referencing the Laravel filesystem disk named `disk_name`.
    #[must_use]
    pub fn new(disk_name: impl Into<String>) -> Self {
        Self {
            disk_name: disk_name.into(),
        }
    }

    /// Returns the configured Laravel storage disk name.
    #[must_use]
    pub fn disk_name(&self) -> &str {
        &self.disk_name
    }
}

impl StorageDisk for LaravelStorageDisk {
    fn last_modified<'a>(
        &'a self,
        path: &'a str,
    ) -> BoxFuture<'a, Result<Option<SystemTime>, LocationError>> {
        Box::pin(async move {
            let disk =
                laravel::storage::disk(&self.disk_name).map_err(|_| LocationError::DatabaseInvalid {
                    message: "failed to resolve Laravel storage disk".to_owned(),
                })?;
            disk.last_modified(path)
                .await
                .map_err(|_| LocationError::DatabaseInvalid {
                    message: "failed to read shared database metadata".to_owned(),
                })
        })
    }

    fn read<'a>(&'a self, path: &'a str, max_bytes: u64) -> BoxFuture<'a, Result<Bytes, LocationError>> {
        Box::pin(async move {
            let disk =
                laravel::storage::disk(&self.disk_name).map_err(|_| LocationError::DatabaseInvalid {
                    message: "failed to resolve Laravel storage disk".to_owned(),
                })?;
            disk.get_with_limit(path, max_bytes)
                .await
                .map_err(|_| LocationError::DatabaseInvalid {
                    message: "failed to read shared database from storage disk".to_owned(),
                })
        })
    }

    fn write<'a>(&'a self, path: &'a str, contents: Bytes) -> BoxFuture<'a, Result<(), LocationError>> {
        Box::pin(async move {
            let disk =
                laravel::storage::disk(&self.disk_name).map_err(|_| LocationError::DatabaseInvalid {
                    message: "failed to resolve Laravel storage disk".to_owned(),
                })?;
            disk.put(path, contents)
                .await
                .map_err(|_| LocationError::DatabaseInvalid {
                    message: "failed to publish database to storage disk".to_owned(),
                })
        })
    }
}
