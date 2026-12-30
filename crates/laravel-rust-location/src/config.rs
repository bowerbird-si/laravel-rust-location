//! Typed configuration for `laravel-rust-location`.
//!
//! Mirrors PHP's `config/location.php` and environment variables (`LOCATION_*`, `MAXMIND_*`,
//! provider tokens) with safe defaults.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use laravel::config::Env;
use laravel_rust_location_core::{
    CloudflareConfig, CloudflareDriver, DEFAULT_HTTP_CONNECT_TIMEOUT, DEFAULT_HTTP_TIMEOUT,
    DEFAULT_MAX_ARCHIVE_BYTES, DEFAULT_MAX_DATABASE_BYTES, DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_MAXMIND_WEB_HOST, DEFAULT_STORAGE_PATH, DEFAULT_STORAGE_TTL, Driver, GeoPluginDriver, HttpConfig,
    HttpDriverConfig, HttpTransport, Ip2LocationIoDriver, IpApiDriver, IpApiProDriver, IpDataDriver,
    IpInfoDriver, IpInfoLiteDriver, KloudendDriver, LocationError, LocationManager, MaxMindConfig,
    MaxMindDriver, MaxMindLocalType, SecretString, StorageDisk, parse_trusted_proxies, validate_base_url,
    validate_ip,
};
use serde::Serialize;

use crate::storage::LaravelStorageDisk;

/// Default local MaxMind database path relative to `config.app.base_path`.
pub const DEFAULT_LOCAL_MAXMIND_PATH: &str = "database/maxmind/GeoLite2-City.mmdb";

/// Upper bound accepted for configured timeouts and TTLs (365 days) so large values cannot
/// overflow monotonic clock arithmetic.
const MAX_CONFIG_DURATION: Duration = Duration::from_secs(365 * 24 * 3600);

/// MaxMind configuration section within [`LocationConfig`] (PHP: `config('location.maxmind')`).
///
/// Credentials (`license_key`, `web_user_id`) and custom endpoint URLs/hosts (`web_host`,
/// `web_base_url`, `download_url`) are redacted in [`fmt::Debug`] and omitted from [`Serialize`].
#[derive(Clone, Serialize)]
#[non_exhaustive]
pub struct MaxMindSettings {
    /// MaxMind license key (`MAXMIND_LICENSE_KEY`).
    #[serde(skip_serializing)]
    pub license_key: Option<SecretString>,
    /// Enables the MaxMind GeoIP2 Web Service (`MAXMIND_WEB_ENABLED`, default `false`).
    pub web_enabled: bool,
    /// MaxMind Web Service account/user ID (`MAXMIND_WEB_USER_ID`, with PHP alias `MAXMIND_USER_ID`).
    #[serde(skip_serializing)]
    pub web_user_id: Option<SecretString>,
    /// Localization priority list (`MAXMIND_WEB_LOCALES`, default `["en"]`).
    pub locales: Vec<String>,
    /// GeoIP2 Web Service hostname (`MAXMIND_WEB_HOST`, default `"geoip.maxmind.com"`).
    /// Omitted from serialization so unvalidated values cannot leak embedded credentials.
    #[serde(skip_serializing)]
    pub web_host: String,
    /// Optional explicit HTTPS base URL overriding `https://{web_host}`.
    /// Omitted from formatting and serialization because custom endpoints may embed secrets.
    #[serde(skip_serializing)]
    pub web_base_url: Option<String>,
    /// Local `.mmdb` lookup type (`MAXMIND_LOCAL_TYPE`: `"city"` or `"country"`, default `"city"`).
    pub local_type: String,
    /// Local `.mmdb` path (`MAXMIND_LOCAL_PATH`, default `database/maxmind/GeoLite2-City.mmdb`).
    pub local_path: PathBuf,
    /// Download URL template (`MAXMIND_LOCAL_URL`). Must use HTTPS when set.
    /// Omitted from formatting and serialization because custom URLs may embed secrets.
    #[serde(skip_serializing)]
    pub download_url: Option<String>,
    /// Optional Laravel storage disk name (`MAXMIND_STORAGE_DISK`).
    pub storage_disk: Option<String>,
    /// Path on `storage_disk` (`MAXMIND_STORAGE_PATH`, default `"maxmind/GeoLite2-City.mmdb"`).
    pub storage_path: String,
    /// Shared-storage refresh TTL (`MAXMIND_STORAGE_TTL`, default 1 hour).
    pub storage_ttl: Duration,
    /// Publication timeout (MAXMIND_PUBLISH_TIMEOUT). Zero inherits the HTTP budget.
    pub publish_timeout: Duration,
    /// Maximum `.tar.gz` archive download size in bytes (default 256 MiB).
    pub max_archive_bytes: u64,
    /// Maximum `.mmdb` database size in bytes (default 512 MiB).
    pub max_database_bytes: u64,
    /// Optional explicit [`StorageDisk`] override (takes precedence over `storage_disk` name).
    #[serde(skip_serializing)]
    pub custom_storage_disk: Option<Arc<dyn StorageDisk>>,
}

impl Default for MaxMindSettings {
    fn default() -> Self {
        Self {
            license_key: None,
            web_enabled: false,
            web_user_id: None,
            locales: vec!["en".to_owned()],
            web_host: DEFAULT_MAXMIND_WEB_HOST.to_owned(),
            web_base_url: None,
            local_type: "city".to_owned(),
            local_path: PathBuf::from(DEFAULT_LOCAL_MAXMIND_PATH),
            download_url: None,
            storage_disk: None,
            storage_path: DEFAULT_STORAGE_PATH.to_owned(),
            storage_ttl: DEFAULT_STORAGE_TTL,
            publish_timeout: Duration::ZERO,
            max_archive_bytes: DEFAULT_MAX_ARCHIVE_BYTES,
            max_database_bytes: DEFAULT_MAX_DATABASE_BYTES,
            custom_storage_disk: None,
        }
    }
}

impl fmt::Debug for MaxMindSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MaxMindSettings")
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
            .field("storage_disk", &self.storage_disk)
            .field("storage_path", &self.storage_path)
            .field("storage_ttl", &self.storage_ttl)
            .finish()
    }
}

/// Application settings for `laravel-rust-location` (PHP: `config/location.php`).
///
/// Read from environment variables by [`LocationServiceProvider`](crate::LocationServiceProvider)
/// and customizable in [`laravel::foundation::ApplicationBuilder::with_config`]. All credentials
/// are stored in [`SecretString`] and omitted from [`fmt::Debug`] and [`Serialize`].
#[derive(Clone, Serialize)]
#[non_exhaustive]
pub struct LocationConfig {
    /// Primary geolocation driver name (`LOCATION_DRIVER`, default `"ip_api"`).
    pub driver: String,
    /// Ordered fallback driver names (`LOCATION_FALLBACKS`, comma-separated or `"none"`).
    /// Defaults to `["ip2locationio", "ip_info", "geo_plugin", "maxmind"]`.
    pub fallbacks: Vec<String>,
    /// Per-request HTTP timeout (`LOCATION_HTTP_TIMEOUT`, default 3 seconds).
    pub http_timeout: Duration,
    /// HTTP connect timeout (`LOCATION_HTTP_CONNECT_TIMEOUT`, default 3 seconds).
    pub http_connect_timeout: Duration,
    /// Maximum JSON response body size in bytes (`LOCATION_HTTP_MAX_RESPONSE_BYTES`, default 1 MiB).
    pub http_max_response_bytes: u64,
    /// Optional total deadline budget across the entire fallback chain (`LOCATION_TOTAL_TIMEOUT`).
    /// `None` leaves per-driver timeouts in effect; `Some(Duration::ZERO)` skips all drivers.
    pub total_timeout: Option<Duration>,
    /// Enables fixed testing IP override (`LOCATION_TESTING`, default `false`).
    pub testing_enabled: bool,
    /// Fixed IP used when `testing_enabled` is `true` (`LOCATION_TESTING_IP`, default `None`).
    pub testing_ip: Option<String>,
    /// Direct proxy IPs, CIDRs, or `"*"` trusted by the Cloudflare driver
    /// (`LOCATION_CLOUDFLARE_TRUSTED_PROXIES`, default empty — trusts no peers).
    pub cloudflare_trusted_proxies: Vec<String>,

    /// Token for `ip_api_pro` (`IP_API_TOKEN`).
    #[serde(skip_serializing)]
    pub ip_api_token: Option<SecretString>,
    /// Token for `ip_info` and `ip_info_lite` (`IPINFO_TOKEN`).
    #[serde(skip_serializing)]
    pub ip_info_token: Option<SecretString>,
    /// Token for `ip_data` (`IPDATA_TOKEN`).
    #[serde(skip_serializing)]
    pub ip_data_token: Option<SecretString>,
    /// Token for `ip2locationio` (`IP2LOCATIONIO_TOKEN`).
    #[serde(skip_serializing)]
    pub ip2locationio_token: Option<SecretString>,
    /// Token for `kloudend` (`KLOUDEND_TOKEN`).
    #[serde(skip_serializing)]
    pub kloudend_token: Option<SecretString>,

    /// MaxMind driver settings (`MAXMIND_*`).
    pub maxmind: MaxMindSettings,

    /// Optional custom HTTP transport for all built-in HTTP drivers and MaxMind downloads.
    #[serde(skip_serializing)]
    pub transport: Option<Arc<dyn HttpTransport>>,
    /// Permits dialing private/special-purpose IPs on the default transport. Defaults to `false`.
    pub allow_private_targets: bool,
    /// Custom named drivers added to or overriding the built-in registry.
    #[serde(skip_serializing)]
    pub custom_drivers: HashMap<String, Arc<dyn Driver>>,
    /// Deferred environment parsing errors recorded by [`Self::from_env`], surfaced at boot.
    #[serde(skip_serializing)]
    env_errors: Vec<String>,
}

impl Default for LocationConfig {
    fn default() -> Self {
        Self {
            driver: "ip_api".to_owned(),
            fallbacks: vec![
                "ip2locationio".to_owned(),
                "ip_info".to_owned(),
                "geo_plugin".to_owned(),
                "maxmind".to_owned(),
            ],
            http_timeout: DEFAULT_HTTP_TIMEOUT,
            http_connect_timeout: DEFAULT_HTTP_CONNECT_TIMEOUT,
            http_max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            total_timeout: None,
            testing_enabled: false,
            testing_ip: None,
            cloudflare_trusted_proxies: Vec::new(),
            ip_api_token: None,
            ip_info_token: None,
            ip_data_token: None,
            ip2locationio_token: None,
            kloudend_token: None,
            maxmind: MaxMindSettings::default(),
            transport: None,
            allow_private_targets: false,
            custom_drivers: HashMap::new(),
            env_errors: Vec::new(),
        }
    }
}

impl fmt::Debug for LocationConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocationConfig")
            .field("driver", &self.driver)
            .field("fallbacks", &self.fallbacks)
            .field("http_timeout", &self.http_timeout)
            .field("http_connect_timeout", &self.http_connect_timeout)
            .field("http_max_response_bytes", &self.http_max_response_bytes)
            .field("total_timeout", &self.total_timeout)
            .field("testing_enabled", &self.testing_enabled)
            .field(
                "cloudflare_trusted_proxies_count",
                &self.cloudflare_trusted_proxies.len(),
            )
            .field("maxmind", &self.maxmind)
            .field("allow_private_targets", &self.allow_private_targets)
            .finish()
    }
}

impl LocationConfig {
    /// Parses [`LocationConfig`] from Laravel's [`Env`], resolving relative MaxMind paths against
    /// `base_path` when supplied.
    #[must_use]
    pub fn from_env(env: &Env, base_path: Option<&Path>) -> Self {
        let mut cfg = Self::default();
        if let Some(base) = base_path {
            cfg.maxmind.local_path = base.join(&cfg.maxmind.local_path);
        }

        if let Some(driver) = read_non_empty(env, "LOCATION_DRIVER") {
            cfg.driver = driver;
        }
        if let Some(raw_fb) = read_non_empty(env, "LOCATION_FALLBACKS") {
            if raw_fb.eq_ignore_ascii_case("none") {
                cfg.fallbacks.clear();
            } else {
                cfg.fallbacks = split_csv(&raw_fb);
            }
        }
        if let Some(raw) = read_non_empty(env, "LOCATION_HTTP_TIMEOUT") {
            match parse_positive_duration(&raw) {
                Ok(d) => cfg.http_timeout = d,
                Err(msg) => cfg.env_errors.push(format!("LOCATION_HTTP_TIMEOUT: {msg}")),
            }
        }
        if let Some(raw) = read_non_empty(env, "LOCATION_HTTP_CONNECT_TIMEOUT") {
            match parse_positive_duration(&raw) {
                Ok(d) => cfg.http_connect_timeout = d,
                Err(msg) => cfg
                    .env_errors
                    .push(format!("LOCATION_HTTP_CONNECT_TIMEOUT: {msg}")),
            }
        }
        if let Some(raw) = read_non_empty(env, "LOCATION_HTTP_MAX_RESPONSE_BYTES") {
            match raw.trim().parse::<u64>() {
                Ok(n) if n > 0 => cfg.http_max_response_bytes = n,
                _ => cfg
                    .env_errors
                    .push("LOCATION_HTTP_MAX_RESPONSE_BYTES must be a positive integer".to_owned()),
            }
        }
        if let Some(raw) = read_non_empty(env, "LOCATION_TOTAL_TIMEOUT") {
            match parse_non_negative_duration(&raw) {
                Ok(d) => cfg.total_timeout = Some(d),
                Err(msg) => cfg.env_errors.push(format!("LOCATION_TOTAL_TIMEOUT: {msg}")),
            }
        }
        if let Some(raw) = read_non_empty(env, "LOCATION_TESTING") {
            match parse_bool_flag(&raw) {
                Some(b) => cfg.testing_enabled = b,
                None => cfg
                    .env_errors
                    .push("LOCATION_TESTING must be a boolean".to_owned()),
            }
        }
        if let Some(ip) = read_non_empty(env, "LOCATION_TESTING_IP") {
            cfg.testing_ip = Some(ip);
        }
        if let Some(raw) = read_non_empty(env, "LOCATION_CLOUDFLARE_TRUSTED_PROXIES") {
            cfg.cloudflare_trusted_proxies = split_csv(&raw);
        }

        cfg.ip_api_token = read_secret(env, "IP_API_TOKEN");
        cfg.ip_info_token = read_secret(env, "IPINFO_TOKEN");
        cfg.ip_data_token = read_secret(env, "IPDATA_TOKEN");
        cfg.ip2locationio_token = read_secret(env, "IP2LOCATIONIO_TOKEN");
        cfg.kloudend_token = read_secret(env, "KLOUDEND_TOKEN");

        cfg.maxmind.license_key = read_secret(env, "MAXMIND_LICENSE_KEY");
        if let Some(raw) = read_non_empty(env, "MAXMIND_WEB_ENABLED") {
            match parse_bool_flag(&raw) {
                Some(b) => cfg.maxmind.web_enabled = b,
                None => cfg
                    .env_errors
                    .push("MAXMIND_WEB_ENABLED must be a boolean".to_owned()),
            }
        }
        cfg.maxmind.web_user_id =
            read_secret(env, "MAXMIND_WEB_USER_ID").or_else(|| read_secret(env, "MAXMIND_USER_ID"));
        if let Some(raw) = read_non_empty(env, "MAXMIND_WEB_LOCALES") {
            cfg.maxmind.locales = split_csv(&raw);
        }
        if let Some(host) = read_non_empty(env, "MAXMIND_WEB_HOST") {
            cfg.maxmind.web_host = host;
        }
        if let Some(local_type) = read_non_empty(env, "MAXMIND_LOCAL_TYPE") {
            cfg.maxmind.local_type = local_type;
        }
        if let Some(local_path) = read_non_empty(env, "MAXMIND_LOCAL_PATH") {
            let p = PathBuf::from(local_path);
            cfg.maxmind.local_path = match base_path {
                Some(base) if p.is_relative() => base.join(p),
                _ => p,
            };
        }
        if let Some(url) = read_non_empty(env, "MAXMIND_LOCAL_URL") {
            cfg.maxmind.download_url = Some(url);
        }
        if let Some(disk) = read_non_empty(env, "MAXMIND_STORAGE_DISK") {
            cfg.maxmind.storage_disk = Some(disk);
        }
        if let Some(path) = read_non_empty(env, "MAXMIND_STORAGE_PATH") {
            cfg.maxmind.storage_path = path;
        }
        if let Some(raw) = read_non_empty(env, "MAXMIND_STORAGE_TTL") {
            match parse_positive_duration(&raw) {
                Ok(d) => cfg.maxmind.storage_ttl = d,
                Err(msg) => cfg.env_errors.push(format!("MAXMIND_STORAGE_TTL: {msg}")),
            }
        }
        if let Some(raw) = read_non_empty(env, "MAXMIND_PUBLISH_TIMEOUT") {
            match parse_positive_duration(&raw) {
                Ok(d) => cfg.maxmind.publish_timeout = d,
                Err(msg) => cfg.env_errors.push(format!("MAXMIND_PUBLISH_TIMEOUT: {msg}")),
            }
        }

        cfg
    }

    /// Registers or replaces a named driver for use by `driver` or `fallbacks`.
    pub fn register_driver(&mut self, name: impl Into<String>, driver: Arc<dyn Driver>) {
        self.custom_drivers.insert(name.into(), driver);
    }

    /// Validates all settings and verifies that every configured driver name resolves.
    ///
    /// # Errors
    ///
    /// Returns [`LocationError::InvalidConfig`], [`LocationError::InvalidIp`],
    /// [`LocationError::UnsafeUrl`], or [`LocationError::DriverNotFound`] on invalid settings.
    pub fn validate(&self) -> Result<(), LocationError> {
        let _ = self.build_manager()?;
        Ok(())
    }

    /// Validates this configuration and builds a [`LocationManager`].
    ///
    /// # Errors
    ///
    /// Returns a [`LocationError`] if any setting is invalid or any configured driver does not exist.
    pub fn build_manager(&self) -> Result<LocationManager, LocationError> {
        if let Some(first_err) = self.env_errors.first() {
            return Err(LocationError::InvalidConfig {
                message: first_err.clone(),
            });
        }
        if self.http_timeout.is_zero()
            || self.http_connect_timeout.is_zero()
            || self.http_max_response_bytes == 0
        {
            return Err(LocationError::InvalidConfig {
                message: "HTTP timeouts and response size limit must be positive".to_owned(),
            });
        }
        if self.http_timeout > MAX_CONFIG_DURATION
            || self.http_connect_timeout > MAX_CONFIG_DURATION
            || self.maxmind.publish_timeout > MAX_CONFIG_DURATION
            || self.maxmind.storage_ttl > MAX_CONFIG_DURATION
            || self.total_timeout.is_some_and(|d| d > MAX_CONFIG_DURATION)
        {
            return Err(LocationError::InvalidConfig {
                message: "configured timeout or TTL exceeds maximum allowed duration".to_owned(),
            });
        }
        if self.testing_enabled {
            let ip = self.testing_ip.as_deref().unwrap_or("");
            validate_ip(ip)?;
        }

        let cf_refs: Vec<&str> = self
            .cloudflare_trusted_proxies
            .iter()
            .map(String::as_str)
            .collect();
        let (cf_prefixes, cf_all) = parse_trusted_proxies(cf_refs)?;

        let mm_local_type = MaxMindLocalType::parse(&self.maxmind.local_type)?;
        if self.maxmind.local_path.as_os_str().is_empty() {
            return Err(LocationError::InvalidConfig {
                message: "MaxMind local path is required".to_owned(),
            });
        }
        if self.maxmind.storage_ttl.is_zero()
            || self.maxmind.max_archive_bytes == 0
            || self.maxmind.max_database_bytes == 0
        {
            return Err(LocationError::InvalidConfig {
                message: "MaxMind storage TTL and size limits must be positive".to_owned(),
            });
        }
        if let Some(base_url) = &self.maxmind.web_base_url {
            let parsed = validate_base_url(base_url)?;
            if parsed.scheme() != "https" {
                return Err(LocationError::UnsafeUrl {
                    operation: "require HTTPS for MaxMind web base URL",
                });
            }
        } else {
            if self.maxmind.web_host.is_empty() || self.maxmind.web_host.contains(['/', '?', '#', '@']) {
                return Err(LocationError::InvalidConfig {
                    message: "MaxMind web host must be a hostname with optional port".to_owned(),
                });
            }
            validate_base_url(&format!("https://{}", self.maxmind.web_host))?;
        }
        if let Some(dl_url) = &self.maxmind.download_url {
            let parsed = validate_base_url(dl_url)?;
            if parsed.scheme() != "https" {
                return Err(LocationError::UnsafeUrl {
                    operation: "require HTTPS for MaxMind download URL",
                });
            }
        }

        let mut http_cfg = HttpConfig::default()
            .with_timeout(self.http_timeout)
            .with_connect_timeout(self.http_connect_timeout)
            .with_max_response_bytes(self.http_max_response_bytes)
            .with_allow_private_targets(self.allow_private_targets);
        if let Some(transport) = &self.transport {
            http_cfg = http_cfg.with_transport(Arc::clone(transport));
        }

        let make_driver = |name: &str| -> Result<Arc<dyn Driver>, LocationError> {
            if let Some(custom) = self.custom_drivers.get(name) {
                return Ok(Arc::clone(custom));
            }
            match name {
                "ip_api" => Ok(Arc::new(IpApiDriver::new(
                    HttpDriverConfig::new().with_http(http_cfg.clone()),
                ))),
                "ip_api_pro" => {
                    let mut cfg = HttpDriverConfig::new().with_http(http_cfg.clone());
                    if let Some(t) = &self.ip_api_token {
                        cfg = cfg.with_token(t.clone());
                    }
                    Ok(Arc::new(IpApiProDriver::new(cfg)))
                }
                "ip_info" => {
                    let mut cfg = HttpDriverConfig::new().with_http(http_cfg.clone());
                    if let Some(t) = &self.ip_info_token {
                        cfg = cfg.with_token(t.clone());
                    }
                    Ok(Arc::new(IpInfoDriver::new(cfg)))
                }
                "ip_info_lite" => {
                    let mut cfg = HttpDriverConfig::new().with_http(http_cfg.clone());
                    if let Some(t) = &self.ip_info_token {
                        cfg = cfg.with_token(t.clone());
                    }
                    Ok(Arc::new(IpInfoLiteDriver::new(cfg)))
                }
                "ip_data" => {
                    let mut cfg = HttpDriverConfig::new().with_http(http_cfg.clone());
                    if let Some(t) = &self.ip_data_token {
                        cfg = cfg.with_token(t.clone());
                    }
                    Ok(Arc::new(IpDataDriver::new(cfg)))
                }
                "ip2locationio" => {
                    let mut cfg = HttpDriverConfig::new().with_http(http_cfg.clone());
                    if let Some(t) = &self.ip2locationio_token {
                        cfg = cfg.with_token(t.clone());
                    }
                    Ok(Arc::new(Ip2LocationIoDriver::new(cfg)))
                }
                "geo_plugin" => Ok(Arc::new(GeoPluginDriver::new(
                    HttpDriverConfig::new().with_http(http_cfg.clone()),
                ))),
                "kloudend" => {
                    let mut cfg = HttpDriverConfig::new().with_http(http_cfg.clone());
                    if let Some(t) = &self.kloudend_token {
                        cfg = cfg.with_token(t.clone());
                    }
                    Ok(Arc::new(KloudendDriver::new(cfg)))
                }
                "cloudflare" => Ok(Arc::new(CloudflareDriver::new(
                    CloudflareConfig::new()
                        .with_trusted_proxies(cf_prefixes.clone())
                        .with_trust_all_proxies(cf_all),
                ))),
                "maxmind" => {
                    if self.maxmind.web_enabled
                        && (self
                            .maxmind
                            .web_user_id
                            .as_ref()
                            .is_none_or(SecretString::is_empty)
                            || self
                                .maxmind
                                .license_key
                                .as_ref()
                                .is_none_or(SecretString::is_empty))
                    {
                        return Err(LocationError::InvalidConfig {
                            message: "MaxMind web service requires both web_user_id and license_key"
                                .to_owned(),
                        });
                    }
                    let mut mm = MaxMindConfig::new()
                        .with_web_enabled(self.maxmind.web_enabled)
                        .with_locales(self.maxmind.locales.clone())
                        .with_web_host(self.maxmind.web_host.clone())
                        .with_local_type(mm_local_type)
                        .with_local_path(self.maxmind.local_path.clone())
                        .with_storage_path(self.maxmind.storage_path.clone())
                        .with_storage_ttl(self.maxmind.storage_ttl)
                        .with_publish_timeout(self.maxmind.publish_timeout)
                        .with_http(http_cfg.clone())
                        .with_max_archive_bytes(self.maxmind.max_archive_bytes)
                        .with_max_database_bytes(self.maxmind.max_database_bytes);
                    if let Some(key) = &self.maxmind.license_key {
                        mm = mm.with_license_key(key.clone());
                    }
                    if let Some(uid) = &self.maxmind.web_user_id {
                        mm = mm.with_web_user_id(uid.clone());
                    }
                    if let Some(base) = &self.maxmind.web_base_url {
                        mm = mm.with_web_base_url(base.clone());
                    }
                    if let Some(dl) = &self.maxmind.download_url {
                        mm = mm.with_download_url(dl.clone());
                    }
                    if let Some(disk) = &self.maxmind.custom_storage_disk {
                        mm = mm.with_storage_disk(Arc::clone(disk));
                    } else if let Some(disk_name) = &self.maxmind.storage_disk
                        && !disk_name.is_empty()
                    {
                        mm = mm.with_storage_disk(Arc::new(LaravelStorageDisk::new(disk_name.clone())));
                    }
                    Ok(Arc::new(MaxMindDriver::new(mm)))
                }
                other => Err(LocationError::DriverNotFound {
                    driver: other.to_owned(),
                }),
            }
        };

        let primary = make_driver(&self.driver)?;
        let mut fallbacks = Vec::with_capacity(self.fallbacks.len());
        for name in &self.fallbacks {
            fallbacks.push(make_driver(name)?);
        }

        let mut builder = LocationManager::builder()
            .driver_arc(primary)
            .fallbacks(fallbacks)
            .total_timeout_opt(self.total_timeout);
        if self.testing_enabled {
            builder = builder.testing(true, self.testing_ip.clone().unwrap_or_default());
        }
        builder.build()
    }
}

fn read_non_empty(env: &Env, key: &str) -> Option<String> {
    let value: String = env.get(key)?;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn read_secret(env: &Env, key: &str) -> Option<SecretString> {
    let value: String = env.get(key)?;
    if value.is_empty() {
        None
    } else {
        Some(SecretString::new(value))
    }
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Parses a boolean flag (`"1"`, `"true"`, `"on"`, `"yes"` / `"0"`, `"false"`, `"off"`, `"no"`).
#[must_use]
pub fn parse_bool_flag(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" => Some(false),
        _ => None,
    }
}

fn parse_non_negative_duration(raw: &str) -> Result<Duration, &'static str> {
    let trimmed = raw.trim();
    let duration = if let Ok(secs) = trimmed.parse::<u64>() {
        Duration::from_secs(secs)
    } else if let Some(ms) = trimmed.strip_suffix("ms")
        && let Ok(v) = ms.parse::<u64>()
    {
        Duration::from_millis(v)
    } else if let Some(s) = trimmed.strip_suffix('s')
        && let Ok(v) = s.parse::<u64>()
    {
        Duration::from_secs(v)
    } else if let Some(m) = trimmed.strip_suffix('m')
        && let Ok(v) = m.parse::<u64>()
    {
        let secs = v
            .checked_mul(60)
            .ok_or("duration exceeds maximum allowed value")?;
        Duration::from_secs(secs)
    } else if let Some(h) = trimmed.strip_suffix('h')
        && let Ok(v) = h.parse::<u64>()
    {
        let secs = v
            .checked_mul(3600)
            .ok_or("duration exceeds maximum allowed value")?;
        Duration::from_secs(secs)
    } else {
        return Err("expected non-negative seconds or duration suffix (`ms`, `s`, `m`, `h`)");
    };
    if duration > MAX_CONFIG_DURATION {
        return Err("duration exceeds maximum allowed value");
    }
    Ok(duration)
}

fn parse_positive_duration(raw: &str) -> Result<Duration, &'static str> {
    let d = parse_non_negative_duration(raw)?;
    if d.is_zero() {
        return Err("must be greater than zero");
    }
    Ok(d)
}
