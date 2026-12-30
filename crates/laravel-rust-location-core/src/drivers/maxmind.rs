//! MaxMind GeoIP2 local `.mmdb` and Web Service geolocation driver.
//!
//! Corresponds to PHP's `Stevebauman\Location\Drivers\MaxMind`.

use laravel_rust_mmdb_core::{Reader, ReaderOptions, Value};
use std::collections::HashMap;
use std::fmt;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use flate2::bufread::GzDecoder;
use futures_util::future::BoxFuture;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use url::Url;

use crate::drivers::http::{append_endpoint_url, query_escape};
use crate::drivers::{Driver, Updatable};
use crate::error::LocationError;
use crate::http_client::{HttpConfig, LookupContext, validate_endpoint, validate_ip};
use crate::maxmind_storage::{
    DEFAULT_STORAGE_PATH, DEFAULT_STORAGE_TTL, LocalMaxMindDatabase, StorageDisk, open_regular_nofollow,
};
use crate::position::{Position, format_f64, non_empty};
use crate::request::LocationRequest;
use crate::secret::SecretString;

/// Default MaxMind GeoIP2 web service host.
pub const DEFAULT_MAXMIND_WEB_HOST: &str = "geoip.maxmind.com";

/// Default MaxMind GeoLite2-City download URL template.
pub const DEFAULT_MAXMIND_DOWNLOAD_URL: &str = "https://download.maxmind.com/app/geoip_download_by_token?edition_id=GeoLite2-City&license_key={key}&suffix=tar.gz";

/// Default maximum `.tar.gz` archive download size (256 MiB).
pub const DEFAULT_MAX_ARCHIVE_BYTES: u64 = 256 << 20;

/// Default maximum extracted `.mmdb` database size (512 MiB).
pub const DEFAULT_MAX_DATABASE_BYTES: u64 = 512 << 20;

/// MaxMind local database lookup mode (PHP: `config('location.maxmind.local.type')`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum MaxMindLocalType {
    /// City database lookup (`GeoLite2-City`, `GeoIP2-City`).
    #[default]
    City,
    /// Country database lookup (`GeoLite2-Country`, `GeoIP2-Country`).
    Country,
}

impl MaxMindLocalType {
    /// Parses `"city"` or `"country"` (case-insensitive).
    ///
    /// # Errors
    ///
    /// Returns [`LocationError::InvalidConfig`] for any other value.
    pub fn parse(raw: &str) -> Result<Self, LocationError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "city" => Ok(Self::City),
            "country" => Ok(Self::Country),
            _ => Err(LocationError::InvalidConfig {
                message: "MaxMind local type must be `city` or `country`".to_owned(),
            }),
        }
    }

    /// Returns the canonical lowercase string (`"city"` or `"country"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::City => "city",
            Self::Country => "country",
        }
    }
}

/// Configuration for [`MaxMindDriver`] (PHP: `config('location.maxmind')`).
///
/// Credentials (`license_key`, `web_user_id`) are held in [`SecretString`] and omitted from
/// [`fmt::Debug`].
#[derive(Clone)]
#[non_exhaustive]
pub struct MaxMindConfig {
    /// MaxMind license key used for Web Service auth and `.mmdb` downloads.
    pub license_key: Option<SecretString>,
    /// Enables the MaxMind GeoIP2 Web Service instead of a local `.mmdb` file.
    pub web_enabled: bool,
    /// MaxMind account / user ID for Web Service HTTP Basic Auth.
    pub web_user_id: Option<SecretString>,
    /// Preferred localization order (defaults to `["en"]`; `"en"` is appended automatically if absent).
    pub locales: Vec<String>,
    /// GeoIP2 Web Service hostname (defaults to `"geoip.maxmind.com"`).
    pub web_host: String,
    /// Optional explicit base URL overriding `https://{web_host}` (must be HTTPS).
    pub web_base_url: Option<String>,
    /// Local `.mmdb` database type (`City` or `Country`).
    pub local_type: MaxMindLocalType,
    /// Filesystem path to the local `.mmdb` database.
    pub local_path: PathBuf,
    /// Download URL template for `update()`. Uses `{key}` for the URL-escaped license key.
    pub download_url: Option<String>,
    /// Optional shared storage disk for syncing `.mmdb` databases across instances.
    pub storage_disk: Option<Arc<dyn StorageDisk>>,
    /// Path within `storage_disk` (defaults to `"maxmind/GeoLite2-City.mmdb"`).
    pub storage_path: String,
    /// Refresh check interval for `storage_disk` (defaults to 1 hour).
    pub storage_ttl: Duration,
    /// Publication timeout (MAXMIND_PUBLISH_TIMEOUT). Zero inherits the HTTP budget.
    pub publish_timeout: Duration,
    /// HTTP client settings for Web Service lookups and archive downloads.
    pub http: HttpConfig,
    /// Maximum `.tar.gz` download size in bytes (defaults to 256 MiB).
    pub max_archive_bytes: u64,
    /// Maximum `.mmdb` database size in bytes (defaults to 512 MiB).
    pub max_database_bytes: u64,
}

impl Default for MaxMindConfig {
    fn default() -> Self {
        Self {
            license_key: None,
            web_enabled: false,
            web_user_id: None,
            locales: vec!["en".to_owned()],
            web_host: DEFAULT_MAXMIND_WEB_HOST.to_owned(),
            web_base_url: None,
            local_type: MaxMindLocalType::City,
            local_path: PathBuf::new(),
            download_url: None,
            storage_disk: None,
            storage_path: DEFAULT_STORAGE_PATH.to_owned(),
            storage_ttl: DEFAULT_STORAGE_TTL,
            publish_timeout: Duration::ZERO,
            http: HttpConfig::default(),
            max_archive_bytes: DEFAULT_MAX_ARCHIVE_BYTES,
            max_database_bytes: DEFAULT_MAX_DATABASE_BYTES,
        }
    }
}

impl fmt::Debug for MaxMindConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MaxMindConfig")
            .field(
                "has_license_key",
                &self.license_key.as_ref().is_some_and(|s| !s.is_empty()),
            )
            .field("web_enabled", &self.web_enabled)
            .field(
                "has_web_user_id",
                &self.web_user_id.as_ref().is_some_and(|s| !s.is_empty()),
            )
            .field("locales", &self.locales)
            .field("has_web_host", &!self.web_host.is_empty())
            .field("has_web_base_url", &self.web_base_url.is_some())
            .field("local_type", &self.local_type)
            .field("local_path", &self.local_path)
            .field("has_download_url", &self.download_url.is_some())
            .field("has_storage_disk", &self.storage_disk.is_some())
            .field("storage_path", &self.storage_path)
            .field("storage_ttl", &self.storage_ttl)
            .finish()
    }
}

impl MaxMindConfig {
    /// Creates a default [`MaxMindConfig`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the local `.mmdb` file path.
    #[must_use]
    pub fn with_local_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.local_path = path.into();
        self
    }

    /// Sets the local `.mmdb` database type.
    #[must_use]
    pub const fn with_local_type(mut self, local_type: MaxMindLocalType) -> Self {
        self.local_type = local_type;
        self
    }

    /// Sets the localization priority list.
    #[must_use]
    pub fn with_locales(mut self, locales: Vec<String>) -> Self {
        self.locales = locales;
        self
    }

    /// Sets the MaxMind license key.
    #[must_use]
    pub fn with_license_key(mut self, key: impl Into<SecretString>) -> Self {
        let secret = key.into();
        self.license_key = (!secret.is_empty()).then_some(secret);
        self
    }

    /// Enables or disables the GeoIP2 Web Service.
    #[must_use]
    pub const fn with_web_enabled(mut self, enabled: bool) -> Self {
        self.web_enabled = enabled;
        self
    }

    /// Sets the MaxMind GeoIP2 Web Service user/account ID.
    #[must_use]
    pub fn with_web_user_id(mut self, user_id: impl Into<SecretString>) -> Self {
        let secret = user_id.into();
        self.web_user_id = (!secret.is_empty()).then_some(secret);
        self
    }

    /// Sets the GeoIP2 Web Service hostname.
    #[must_use]
    pub fn with_web_host(mut self, host: impl Into<String>) -> Self {
        self.web_host = host.into();
        self
    }

    /// Overrides the GeoIP2 Web Service base URL (must use HTTPS).
    #[must_use]
    pub fn with_web_base_url(mut self, url: impl Into<String>) -> Self {
        let s = url.into();
        self.web_base_url = (!s.is_empty()).then_some(s);
        self
    }

    /// Sets a custom download URL template (must use HTTPS).
    #[must_use]
    pub fn with_download_url(mut self, url: impl Into<String>) -> Self {
        let s = url.into();
        self.download_url = (!s.is_empty()).then_some(s);
        self
    }

    /// Configures a shared [`StorageDisk`] for `.mmdb` synchronization.
    #[must_use]
    pub fn with_storage_disk(mut self, disk: Arc<dyn StorageDisk>) -> Self {
        self.storage_disk = Some(disk);
        self
    }

    /// Sets the path on the shared storage disk.
    #[must_use]
    pub fn with_storage_path(mut self, path: impl Into<String>) -> Self {
        self.storage_path = path.into();
        self
    }

    /// Sets the refresh check TTL for the shared storage disk.
    #[must_use]
    pub const fn with_storage_ttl(mut self, ttl: Duration) -> Self {
        self.storage_ttl = ttl;
        self
    }

    /// Sets the shared database publication timeout for `location:update`.
    #[must_use]
    pub const fn with_publish_timeout(mut self, timeout: Duration) -> Self {
        self.publish_timeout = timeout;
        self
    }

    /// Sets the HTTP transport configuration.
    #[must_use]
    pub fn with_http(mut self, http: HttpConfig) -> Self {
        self.http = http;
        self
    }

    /// Sets the maximum archive download size in bytes.
    #[must_use]
    pub const fn with_max_archive_bytes(mut self, max_bytes: u64) -> Self {
        self.max_archive_bytes = max_bytes;
        self
    }

    /// Sets the maximum extracted `.mmdb` database size in bytes.
    #[must_use]
    pub const fn with_max_database_bytes(mut self, max_bytes: u64) -> Self {
        self.max_database_bytes = max_bytes;
        self
    }

    fn license_key_str(&self) -> &str {
        self.license_key.as_ref().map_or("", SecretString::expose)
    }
}

/// Normalizes MaxMind locale preferences by appending `"en"` when absent (PHP: `MaxMind::getLocales`).
#[must_use]
pub fn normalize_locales(locales: &[String]) -> Vec<String> {
    let mut out = locales.to_vec();
    if !out.iter().any(|l| l == "en") {
        out.push("en".to_owned());
    }
    out
}

/// MaxMind GeoIP2 driver supporting local `.mmdb` databases, shared-storage sync, archive updates,
/// and the GeoIP2 Web Service (PHP: `Drivers\MaxMind`).
#[derive(Default)]
pub struct MaxMindDriver {
    config: MaxMindConfig,
    cache: OnceLock<ReaderCache>,
}

pub(crate) type ReaderCache = Arc<Mutex<Option<CachedReader>>>;

pub(crate) struct CachedReader {
    pub(crate) meta: std::fs::Metadata,
    pub(crate) reader: Arc<Reader>,
    pub(crate) digest: Option<String>,
}

impl CachedReader {
    pub(crate) fn matches(&self, other: &std::fs::Metadata) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if self.meta.dev() != other.dev() || self.meta.ino() != other.ino() {
                return false;
            }
        }
        self.meta.len() == other.len()
            && self
                .meta
                .modified()
                .is_ok_and(|t| Some(t) == other.modified().ok())
    }
}

impl Clone for MaxMindDriver {
    fn clone(&self) -> Self {
        // Cloning before the first lookup must also share the reader slot.
        Self {
            config: self.config.clone(),
            cache: OnceLock::from(self.cache.get_or_init(Default::default).clone()),
        }
    }
}

impl fmt::Debug for MaxMindDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("maxmind")
    }
}

impl MaxMindDriver {
    /// Creates a [`MaxMindDriver`] from the given [`MaxMindConfig`].
    #[must_use]
    pub const fn new(config: MaxMindConfig) -> Self {
        Self {
            config,
            cache: OnceLock::new(),
        }
    }

    /// Returns a reference to the driver configuration.
    #[must_use]
    pub const fn config(&self) -> &MaxMindConfig {
        &self.config
    }

    async fn lookup_web(
        &self,
        ctx: &LookupContext,
        ip: IpAddr,
        locales: &[String],
    ) -> Result<Option<Position>, LocationError> {
        let base = if let Some(base_url) = &self.config.web_base_url {
            base_url.clone()
        } else {
            let host = if self.config.web_host.is_empty() {
                DEFAULT_MAXMIND_WEB_HOST
            } else {
                self.config.web_host.as_str()
            };
            if host.contains(['/', '?', '#', '@']) {
                return Err(LocationError::UnsafeUrl {
                    operation: "configure web host",
                });
            }
            format!("https://{host}")
        };
        let suffix = format!("/geoip/v2.1/city/{ip}");
        let url = append_endpoint_url(&base, &suffix, "", true)?;
        let Some(user) = self.config.web_user_id.clone().filter(|s| !s.is_empty()) else {
            return Err(LocationError::InvalidConfig {
                message: "MaxMind web service requires both web_user_id and license_key".to_owned(),
            });
        };
        let Some(pass) = self.config.license_key.clone().filter(|s| !s.is_empty()) else {
            return Err(LocationError::InvalidConfig {
                message: "MaxMind web service requires both web_user_id and license_key".to_owned(),
            });
        };
        let body = self
            .config
            .http
            .get_json(ctx, url, "maxmind", Some((user, pass)))
            .await?;
        parse_maxmind_web_json(&body, locales)
    }

    async fn lookup_local(
        &self,
        ctx: &LookupContext,
        ip: IpAddr,
        locales: &[String],
    ) -> Result<Option<Position>, LocationError> {
        if self.config.local_path.as_os_str().is_empty() {
            return Err(LocationError::InvalidConfig {
                message: "MaxMind local path is required".to_owned(),
            });
        }
        let db_cache = LocalMaxMindDatabase::from_config(&self.config)
            .with_cache(self.cache.get_or_init(Default::default).clone());
        let path = db_cache.path_with_context(ctx).await;
        if ctx.is_expired() {
            return Err(LocationError::Timeout { operation: "lookup" });
        }

        let max_bytes = database_limit(self.config.max_database_bytes);
        let local_type = self.config.local_type;
        let owned_locales = locales.to_vec();
        let cache = self.cache.get_or_init(Default::default).clone();
        let read_fut = async move {
            tokio::task::spawn_blocking(move || {
                let mut slot = cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let meta = match std::fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        return Err(LocationError::NotFound);
                    }
                    Err(_) => {
                        return Err(LocationError::DatabaseInvalid {
                            message: "failed to stat local database".to_owned(),
                        });
                    }
                };
                if !meta.is_file() || meta.len() > max_bytes {
                    return Err(LocationError::DatabaseInvalid {
                        message: "local database is not a regular file within size limit".to_owned(),
                    });
                }

                if let Some(current) = slot.as_ref().filter(|c| c.matches(&meta)) {
                    let reader = current.reader.clone();
                    drop(slot);
                    return lookup_reader(&reader, ip, &owned_locales, local_type);
                }
                let mut file = open_regular_nofollow(&path).map_err(|_| LocationError::DatabaseInvalid {
                    message: "failed to open local database".to_owned(),
                })?;
                let mut bytes = Vec::new();
                file.by_ref()
                    .take(max_bytes.saturating_add(1))
                    .read_to_end(&mut bytes)
                    .map_err(|_| LocationError::DatabaseInvalid {
                        message: "failed to read local database".to_owned(),
                    })?;
                if (bytes.len() as u64) > max_bytes {
                    return Err(LocationError::DatabaseInvalid {
                        message: "local database exceeds maximum size".to_owned(),
                    });
                }

                let reader = Arc::new(open_reader(bytes)?);
                check_type(&reader, local_type)?;
                *slot = Some(CachedReader {
                    meta,
                    reader: reader.clone(),
                    digest: None,
                });
                drop(slot);
                lookup_reader(&reader, ip, &owned_locales, local_type)
            })
            .await
            .map_err(|_| LocationError::DatabaseInvalid {
                message: "local database lookup task failed".to_owned(),
            })?
        };

        match ctx.remaining() {
            Some(rem) if rem.is_zero() => Err(LocationError::Timeout { operation: "lookup" }),
            Some(rem) => tokio::time::timeout(rem, read_fut)
                .await
                .map_err(|_| LocationError::Timeout { operation: "lookup" })?,
            None => read_fut.await,
        }
    }

    async fn download_archive(&self, endpoint: &Url, template: &str) -> Result<Bytes, LocationError> {
        let archive_limit = archive_limit(self.config.max_archive_bytes);
        let ctx = LookupContext::new();
        let resp = self
            .config
            .http
            .send_request(&ctx, endpoint.clone(), "maxmind", None, None, archive_limit)
            .await?;

        if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
            let location = resp.location.ok_or(LocationError::UnsafeUrl {
                operation: "resolve download redirect",
            })?;
            let safe_target =
                download_redirect(endpoint, template, &location, self.config.license_key_str())?;
            let follow_resp = self
                .config
                .http
                .send_request(&ctx, safe_target.clone(), "maxmind", None, None, archive_limit)
                .await?;
            if !(200..300).contains(&follow_resp.status) {
                return Err(LocationError::Http {
                    driver: "maxmind",
                    origin: Some(crate::error::url_origin(safe_target.as_str())),
                    status: Some(follow_resp.status),
                    message: format!("status {}", follow_resp.status),
                });
            }
            return Ok(follow_resp.body);
        }

        if !(200..300).contains(&resp.status) {
            return Err(LocationError::Http {
                driver: "maxmind",
                origin: Some(crate::error::url_origin(endpoint.as_str())),
                status: Some(resp.status),
                message: format!("status {}", resp.status),
            });
        }
        Ok(resp.body)
    }
}

impl Driver for MaxMindDriver {
    fn name(&self) -> &str {
        "maxmind"
    }

    fn lookup<'a>(
        &'a self,
        ctx: &'a LookupContext,
        req: &'a LocationRequest,
    ) -> BoxFuture<'a, Result<Option<Position>, LocationError>> {
        Box::pin(async move {
            if ctx.is_expired() {
                return Err(LocationError::Timeout { operation: "lookup" });
            }
            let ip = validate_ip(req.ip.as_deref().unwrap_or(""))?;
            let locales = normalize_locales(&self.config.locales);
            if self.config.web_enabled {
                self.lookup_web(ctx, ip, &locales).await
            } else {
                self.lookup_local(ctx, ip, &locales).await
            }
        })
    }

    fn as_updatable(&self) -> Option<&dyn Updatable> {
        Some(self)
    }
}

impl Updatable for MaxMindDriver {
    fn update(&self) -> BoxFuture<'_, Result<(), LocationError>> {
        Box::pin(async move {
            if self.config.local_path.as_os_str().is_empty() {
                return Err(LocationError::InvalidConfig {
                    message: "MaxMind local path is required".to_owned(),
                });
            }
            let template = match self.config.download_url.as_deref().filter(|s| !s.is_empty()) {
                Some(custom) => custom,
                None => match self.config.local_type {
                    MaxMindLocalType::City => DEFAULT_MAXMIND_DOWNLOAD_URL,
                    MaxMindLocalType::Country => {
                        return Err(LocationError::InvalidConfig {
                            message: "MaxMind country mode requires an explicit download_url (MAXMIND_LOCAL_URL) for updates".to_owned(),
                        });
                    }
                },
            };
            let endpoint = expand_download_template(template, self.config.license_key_str())?;

            let archive_bytes = self.download_archive(&endpoint, template).await?;
            let max_db_bytes = database_limit(self.config.max_database_bytes);
            let mmdb_bytes =
                tokio::task::spawn_blocking(move || extract_mmdb_archive(&archive_bytes, max_db_bytes))
                    .await
                    .map_err(|_| LocationError::ArchiveInvalid {
                        message: "archive extraction task failed".to_owned(),
                    })??;

            let db_cache = LocalMaxMindDatabase::from_config(&self.config)
                .with_cache(self.cache.get_or_init(Default::default).clone());
            db_cache.install_bytes(mmdb_bytes).await
        })
    }
}

#[derive(Debug, Default, Deserialize)]
struct MaxMindPlace {
    #[serde(default)]
    names: HashMap<String, String>,
    #[serde(default)]
    iso_code: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct MaxMindPostal {
    #[serde(default)]
    code: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct MaxMindLocation {
    #[serde(default)]
    latitude: Option<f64>,
    #[serde(default)]
    longitude: Option<f64>,
    #[serde(default)]
    metro_code: Option<u16>,
    #[serde(default)]
    time_zone: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct MaxMindRecord {
    #[serde(default)]
    country: MaxMindPlace,
    #[serde(default)]
    city: MaxMindPlace,
    #[serde(default)]
    subdivisions: Vec<MaxMindPlace>,
    #[serde(default)]
    postal: MaxMindPostal,
    #[serde(default)]
    location: MaxMindLocation,
}

#[derive(Debug, Default, Deserialize)]
struct MaxMindCountryOnlyRecord {
    #[serde(default)]
    country: MaxMindPlace,
}

impl MaxMindRecord {
    fn into_position(self, locales: &[String]) -> Position {
        let pick_name = |place: &MaxMindPlace| -> Option<String> {
            for locale in locales {
                if let Some(val) = place.names.get(locale)
                    && !val.is_empty()
                {
                    return Some(val.clone());
                }
            }
            None
        };

        let mut pos = Position::new();
        pos.country_name = pick_name(&self.country);
        let iso = self.country.iso_code.and_then(non_empty);
        pos.country_code = iso.clone();
        pos.iso_code = iso;
        pos.city_name = pick_name(&self.city);
        let postal = self.postal.code.and_then(non_empty);
        pos.postal_code = postal.clone();
        pos.zip_code = postal;
        pos.timezone = self.location.time_zone.and_then(non_empty);

        if let Some(region) = self.subdivisions.last() {
            pos.region_code = region.iso_code.clone().and_then(non_empty);
            pos.region_name = pick_name(region);
        }
        if let Some(lat) = self.location.latitude {
            pos.latitude = format_f64(lat);
        }
        if let Some(lon) = self.location.longitude {
            pos.longitude = format_f64(lon);
        }
        if let Some(metro) = self.location.metro_code
            && metro > 0
        {
            pos.metro_code = Some(metro.to_string());
        }
        pos
    }
}

/// Checks whether a MaxMind database's `database_type` metadata matches the configured lookup mode.
#[must_use]
pub(crate) fn compatible_mmdb_type(db_type: &str, local_type: MaxMindLocalType) -> bool {
    match local_type {
        MaxMindLocalType::Country => matches!(db_type, "GeoIP2-Country" | "GeoLite2-Country"),
        MaxMindLocalType::City => matches!(db_type, "GeoIP2-City" | "GeoLite2-City"),
    }
}

/// Verifies an in-memory `.mmdb` buffer for structural integrity and `local_type` compatibility.
///
/// Exposed publicly so callers and fuzz targets can exercise install-time `.mmdb` verification.
///
/// # Errors
///
/// Returns [`LocationError::DatabaseInvalid`] when the buffer cannot be parsed, fails
/// [`Reader::verify`], or has an incompatible `database_type`.
pub fn verify_mmdb_bytes(mmdb_bytes: &[u8], local_type: MaxMindLocalType) -> Result<(), LocationError> {
    verified_reader(mmdb_bytes, local_type).map(drop)
}

pub(crate) fn verified_reader(
    mmdb_bytes: &[u8],
    local_type: MaxMindLocalType,
) -> Result<Reader, LocationError> {
    let reader = open_reader(mmdb_bytes)?;
    reader.verify().map_err(|_| invalid_record())?;
    check_type(&reader, local_type)?;
    Ok(reader)
}

fn invalid_record() -> LocationError {
    LocationError::DatabaseInvalid {
        message: "invalid MaxMind database or record".to_owned(),
    }
}

fn open_reader(data: impl Into<Arc<[u8]>>) -> Result<Reader, LocationError> {
    let data = data.into();
    let opts = ReaderOptions::new().with_max_file_size(data.len());
    Reader::from_bytes_with_options(data, opts).map_err(|_| invalid_record())
}

fn check_type(reader: &Reader, local_type: MaxMindLocalType) -> Result<(), LocationError> {
    let meta = reader.metadata().map_err(|_| invalid_record())?;
    if !compatible_mmdb_type(&meta.database_type, local_type) {
        return Err(LocationError::DatabaseInvalid {
            message: "database type does not support configured lookup".to_owned(),
        });
    }
    Ok(())
}

// Reuse the web record schema, including its type checks and optional fields.
fn record_json(value: Value) -> serde_json::Value {
    match value {
        Value::Map(map) => {
            serde_json::Value::Object(map.into_iter().map(|(k, v)| (k, record_json(v))).collect())
        }
        Value::Array(a) => serde_json::Value::Array(a.into_iter().map(record_json).collect()),
        Value::Utf8String(s) => s.into(),
        Value::Double(n) => n.into(),
        Value::Float(n) => n.into(),
        Value::Uint16(n) => n.into(),
        Value::Uint32(n) => n.into(),
        Value::Uint64(n) => n.into(),
        Value::Int32(n) => n.into(),
        Value::Bool(b) => b.into(),
        _ => serde_json::Value::Null,
    }
}

/// Looks up `ip` in an in-memory `.mmdb` buffer with strict `database_type` matching.
///
/// Exposed publicly so callers and fuzz targets can exercise `.mmdb` decoding directly.
///
/// # Errors
///
/// Returns [`LocationError::DatabaseInvalid`] when the buffer is corrupted or has an incompatible
/// database type, or [`LocationError::NotFound`] when the IP is not present.
pub fn lookup_mmdb_bytes(
    mmdb_bytes: &[u8],
    ip: IpAddr,
    locales: &[String],
    local_type: MaxMindLocalType,
) -> Result<Option<Position>, LocationError> {
    lookup_reader(&open_reader(mmdb_bytes)?, ip, locales, local_type)
}

fn lookup_reader(
    reader: &Reader,
    ip: IpAddr,
    locales: &[String],
    local_type: MaxMindLocalType,
) -> Result<Option<Position>, LocationError> {
    check_type(reader, local_type)?;
    let value = reader
        .get_ip(ip)
        .map_err(|_| invalid_record())?
        .ok_or(LocationError::NotFound)?;
    let normalized = normalize_locales(locales);
    let json = record_json(value);
    let record: MaxMindRecord = match local_type {
        MaxMindLocalType::Country => {
            let country: MaxMindCountryOnlyRecord =
                serde_json::from_value(json).map_err(|_| invalid_record())?;
            MaxMindRecord {
                country: country.country,
                ..Default::default()
            }
        }
        MaxMindLocalType::City => serde_json::from_value(json).map_err(|_| invalid_record())?,
    };
    let pos = record.into_position(&normalized);
    if pos.is_empty() { Ok(None) } else { Ok(Some(pos)) }
}

/// Decodes a MaxMind GeoIP2 Web Service JSON payload into a [`Position`].
///
/// Exposed publicly for testing and fuzzing.
///
/// # Errors
///
/// Returns [`LocationError::Http`] if `body` is not valid MaxMind GeoIP2 JSON.
pub fn parse_maxmind_web_json(body: &[u8], locales: &[String]) -> Result<Option<Position>, LocationError> {
    let record: MaxMindRecord = serde_json::from_slice(body).map_err(|_| LocationError::Http {
        driver: "maxmind",
        origin: None,
        status: None,
        message: "invalid MaxMind web JSON response".to_owned(),
    })?;
    let normalized = normalize_locales(locales);
    let pos = record.into_position(&normalized);
    if pos.is_empty() { Ok(None) } else { Ok(Some(pos)) }
}

/// Extracts the single `.mmdb` file from a `.tar.gz` archive with strict path, entry-type,
/// trailing-byte, and decompression-bomb limits.
///
/// Exposed publicly for testing and fuzzing.
///
/// # Errors
///
/// Returns [`LocationError::ArchiveInvalid`] if the archive is malformed, contains unsafe paths or
/// non-regular entries (symlinks, hardlinks, devices), contains zero or multiple `.mmdb` files,
/// contains non-zero trailing tar padding, or exceeds `max_db_bytes`.
pub fn extract_mmdb_archive(archive_bytes: &[u8], max_db_bytes: u64) -> Result<Bytes, LocationError> {
    const TAR_OVERHEAD: u64 = 1 << 20;
    let max_db_bytes = database_limit(max_db_bytes);
    let expanded_limit = max_db_bytes.saturating_add(TAR_OVERHEAD);

    let gz = GzDecoder::new(io::Cursor::new(archive_bytes));
    let mut bounded = gz.take(expanded_limit.saturating_add(1));

    let mut extracted: Option<Vec<u8>> = None;
    {
        let mut tar_archive = tar::Archive::new(&mut bounded);
        let entries = tar_archive.entries().map_err(|_| LocationError::ArchiveInvalid {
            message: "failed to read tar archive".to_owned(),
        })?;

        for entry_res in entries {
            let mut entry = entry_res.map_err(|_| LocationError::ArchiveInvalid {
                message: "corrupted tar entry".to_owned(),
            })?;
            let entry_type = entry.header().entry_type();
            let raw_path = entry.path().map_err(|_| LocationError::ArchiveInvalid {
                message: "invalid tar entry path".to_owned(),
            })?;
            let path_str = raw_path.to_str().ok_or_else(|| LocationError::ArchiveInvalid {
                message: "non-UTF-8 tar entry path".to_owned(),
            })?;

            if entry_type.is_dir() {
                if path_str.starts_with('/') {
                    return Err(LocationError::ArchiveInvalid {
                        message: "unsafe directory entry path".to_owned(),
                    });
                }
                let clean = path_str.trim_end_matches('/');
                if clean.is_empty() || clean == "." {
                    continue;
                }
                if !is_safe_tar_path(clean) {
                    return Err(LocationError::ArchiveInvalid {
                        message: "unsafe directory entry path".to_owned(),
                    });
                }
                continue;
            }

            if !entry_type.is_file() {
                return Err(LocationError::ArchiveInvalid {
                    message: "non-regular tar entry rejected".to_owned(),
                });
            }

            if !is_safe_tar_path(path_str) {
                return Err(LocationError::ArchiveInvalid {
                    message: "unsafe file entry path".to_owned(),
                });
            }

            let entry_size = entry.size();
            if entry_size > max_db_bytes {
                return Err(LocationError::ArchiveInvalid {
                    message: "tar entry exceeds maximum database size".to_owned(),
                });
            }

            if !path_str.ends_with(".mmdb") {
                continue;
            }

            if extracted.is_some() {
                return Err(LocationError::ArchiveInvalid {
                    message: "archive contains multiple .mmdb files".to_owned(),
                });
            }

            let mut buf = Vec::with_capacity(usize::try_from(entry_size.min(64 << 20)).unwrap_or(0));
            entry
                .by_ref()
                .take(max_db_bytes.saturating_add(1))
                .read_to_end(&mut buf)
                .map_err(|_| LocationError::ArchiveInvalid {
                    message: "failed to read .mmdb entry".to_owned(),
                })?;
            if (buf.len() as u64) > max_db_bytes {
                return Err(LocationError::ArchiveInvalid {
                    message: "extracted .mmdb exceeds maximum database size".to_owned(),
                });
            }
            extracted = Some(buf);
        }
    }

    // Drain any remaining decompressed bytes through the gzip trailer to verify CRC32,
    // reject decompression bombs, and reject non-zero trailing bytes after the tar EOF marker.
    let mut drain_buf = [0u8; 4096];
    loop {
        let n = bounded
            .read(&mut drain_buf)
            .map_err(|_| LocationError::ArchiveInvalid {
                message: "invalid gzip trailer".to_owned(),
            })?;
        if n == 0 {
            break;
        }
        if drain_buf[..n].iter().any(|&b| b != 0) {
            return Err(LocationError::ArchiveInvalid {
                message: "non-zero trailing bytes after tar archive".to_owned(),
            });
        }
    }
    if bounded.limit() == 0 {
        return Err(LocationError::ArchiveInvalid {
            message: "decompressed archive exceeds size limit".to_owned(),
        });
    }
    let cursor = bounded.into_inner().into_inner();
    if (cursor.position() as usize) != archive_bytes.len() {
        return Err(LocationError::ArchiveInvalid {
            message: "unexpected trailing bytes or extra gzip member after archive".to_owned(),
        });
    }

    let mmdb = extracted.ok_or_else(|| LocationError::ArchiveInvalid {
        message: "archive contains no .mmdb database".to_owned(),
    })?;
    Ok(Bytes::from(mmdb))
}

fn expand_download_template(template: &str, license_key: &str) -> Result<Url, LocationError> {
    if template.contains("{key}") {
        if let Some((_, fragment)) = template.split_once('#')
            && fragment.contains("{key}")
        {
            return Err(LocationError::UnsafeUrl {
                operation: "reject license key in URL fragment",
            });
        }
        let Some((scheme, rest)) = template.split_once("://") else {
            return Err(LocationError::UnsafeUrl {
                operation: "validate download URL template",
            });
        };
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if scheme.contains("{key}") || authority.contains("{key}") {
            return Err(LocationError::UnsafeUrl {
                operation: "reject license key in URL authority",
            });
        }
        let probe_a = validate_endpoint(&template.replace("{key}", "placeholder-a"), true)?;
        let probe_b = validate_endpoint(&template.replace("{key}", "placeholder-b"), true)?;
        if probe_a.scheme() != probe_b.scheme()
            || probe_a.host_str() != probe_b.host_str()
            || probe_a.port() != probe_b.port()
            || !probe_a.username().is_empty()
            || probe_a.password().is_some()
        {
            return Err(LocationError::UnsafeUrl {
                operation: "reject license key in URL authority",
            });
        }
    }
    let expanded = template.replace("{key}", &query_escape(license_key));
    let mut url = validate_endpoint(&expanded, true)?;
    url.set_fragment(None);
    Ok(url)
}

fn is_safe_tar_path(path: &str) -> bool {
    if path.is_empty()
        || path == "."
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains(['\\', ':', '\0'])
    {
        return false;
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
    }
    true
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

pub(crate) fn url_contains_secret(url: &Url, secret: &str) -> bool {
    if secret.is_empty() {
        return false;
    }
    let query_escaped = query_escape(secret);
    let path_escaped = utf8_percent_encode(secret, NON_ALPHANUMERIC).to_string();
    let needles = [secret, query_escaped.as_str(), path_escaped.as_str()];

    let mut byte_haystacks: Vec<Vec<u8>> = vec![
        url.as_str().as_bytes().to_vec(),
        url.path().as_bytes().to_vec(),
        percent_encoding::percent_decode_str(url.path()).collect(),
    ];
    if let Some(q) = url.query() {
        byte_haystacks.push(q.as_bytes().to_vec());
        byte_haystacks.push(percent_encoding::percent_decode_str(q).collect());
        for (k, v) in url.query_pairs() {
            byte_haystacks.push(k.as_bytes().to_vec());
            byte_haystacks.push(v.as_bytes().to_vec());
        }
    }

    byte_haystacks.iter().any(|hay| {
        needles
            .iter()
            .any(|needle| contains_subslice(hay, needle.as_bytes()))
    })
}

pub(crate) const fn database_limit(max_bytes: u64) -> u64 {
    if max_bytes == 0 {
        DEFAULT_MAX_DATABASE_BYTES
    } else {
        max_bytes
    }
}

const fn archive_limit(max_bytes: u64) -> u64 {
    if max_bytes == 0 {
        DEFAULT_MAX_ARCHIVE_BYTES
    } else {
        max_bytes
    }
}

/// Resolves a MaxMind download redirect using the same rules as `location:update`.
///
/// # Errors
/// Returns an error if the redirect is unsuitable for a download.
pub fn download_redirect(
    endpoint: &Url,
    template: &str,
    location: &str,
    license_key: &str,
) -> Result<Url, LocationError> {
    if location.is_empty() || endpoint.scheme() != "https" {
        return Err(LocationError::UnsafeUrl {
            operation: "resolve download redirect",
        });
    }
    let mut base = endpoint.clone();
    base.set_query(None);
    base.set_fragment(None);
    let target = base.join(location).map_err(|_| LocationError::UnsafeUrl {
        operation: "resolve download redirect",
    })?;

    if template.contains("{key}") {
        // Prevent a relative redirect from inheriting a path segment containing `{key}`.
        let unexpanded = Url::parse(template).map_err(|_| LocationError::UnsafeUrl {
            operation: "resolve download redirect",
        })?;
        let mut unexpanded_base = unexpanded;
        unexpanded_base.set_query(None);
        unexpanded_base.set_fragment(None);
        let expected = unexpanded_base
            .join(location)
            .map_err(|_| LocationError::UnsafeUrl {
                operation: "resolve download redirect",
            })?;
        if expected.path() != target.path() {
            return Err(LocationError::UnsafeUrl {
                operation: "resolve download redirect",
            });
        }
    }

    if percent_encoding::percent_decode_str(target.path())
        .decode_utf8()
        .is_err()
        || target
            .query()
            .is_some_and(|q| percent_encoding::percent_decode_str(q).decode_utf8().is_err())
    {
        return Err(LocationError::UnsafeUrl {
            operation: "reject undecodable redirect",
        });
    }

    if !license_key.is_empty() && url_contains_secret(&target, license_key) {
        return Err(LocationError::UnsafeUrl {
            operation: "reject reflected license key in redirect",
        });
    }

    validate_endpoint(target.as_str(), true)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
#[path = "../../tests/common/mod.rs"]
mod fixtures;

#[cfg(test)]
#[allow(clippy::expect_used)]
mod cache_tests {
    use super::*;
    use std::collections::BTreeMap;

    #[tokio::test]
    async fn alternating_databases_reuse_readers_across_clones() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let drivers = ["East", "West"].map(|city| {
            let path = dir.path().join(city);
            let records = BTreeMap::from([(
                "192.0.2.0/24".to_owned(),
                serde_json::json!({"city":{"names":{"en":city}}}),
            )]);
            let bytes = fixtures::build_synthetic_mmdb("GeoLite2-City", &["en".to_owned()], &records);
            std::fs::write(&path, bytes).expect("write fixture");
            MaxMindDriver::new(MaxMindConfig::default().with_local_path(path))
        });
        let copies = drivers.clone();
        let mut readers = [None, None];
        for pair in [&drivers, &copies, &drivers] {
            for (i, driver) in pair.iter().enumerate() {
                let position = driver
                    .lookup_local(
                        &LookupContext::new(),
                        "192.0.2.1".parse().expect("IP"),
                        &["en".to_owned()],
                    )
                    .await
                    .expect("lookup")
                    .expect("position");
                assert_eq!(position.city_name.as_deref(), Some(["East", "West"][i]));
                let slot = driver.cache.get().expect("cache").lock().expect("lock");
                let reader = &slot.as_ref().expect("reader").reader;
                assert!(Arc::ptr_eq(
                    readers[i].get_or_insert_with(|| reader.clone()),
                    reader
                ));
            }
        }
    }
}
