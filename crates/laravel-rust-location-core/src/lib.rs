//! Rust port of [`stevebauman/location`](https://github.com/stevebauman/location): framework-free
//! IP address geolocation with ten built-in drivers, fallback chains, shared lookup deadlines,
//! MaxMind `.mmdb` reading and updates, and an in-memory testing fake. Community package, not
//! affiliated with Laravel.
//!
//! For Laravel for Rust integration (`LocationServiceProvider`, typed config section, request
//! helpers, and `location:update`), use the `laravel-rust-location` crate.
//!
//! # Safe defaults
//!
//! - Testing mode is disabled by default (`testing_enabled = false`).
//! - Every credential-bearing request (tokens, license keys, Basic Auth) and custom URL with a
//!   query string requires `https://`. [`IpInfoDriver`] defaults to `https://ipinfo.io`.
//! - [`CloudflareDriver`] fails closed unless the direct peer matches configured
//!   `trusted_proxies` (or explicit trust opt-in is enabled).
//! - Outbound HTTP requests block all non-global IANA special-purpose IP ranges by default and
//!   never follow redirects on lookups.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod drivers;
pub mod error;
pub mod fake;
pub mod http_client;
pub mod manager;
pub mod maxmind_storage;
pub mod position;
pub mod request;
pub mod secret;

pub use drivers::cloudflare::{CloudflareConfig, CloudflareDriver, parse_trusted_proxies};
pub use drivers::http::{
    GeoPluginDriver, HttpDriverConfig, Ip2LocationIoDriver, IpApiDriver, IpApiProDriver, IpDataDriver,
    IpInfoDriver, IpInfoLiteDriver, KloudendDriver, parse_driver_response,
};
pub use drivers::maxmind::{
    DEFAULT_MAX_ARCHIVE_BYTES, DEFAULT_MAX_DATABASE_BYTES, DEFAULT_MAXMIND_DOWNLOAD_URL,
    DEFAULT_MAXMIND_WEB_HOST, MaxMindConfig, MaxMindDriver, MaxMindLocalType, extract_mmdb_archive,
    lookup_mmdb_bytes, normalize_locales, parse_maxmind_web_json, verify_mmdb_bytes,
};
pub use drivers::{Driver, Updatable};
pub use error::{LocationError, redact_url, sanitize_error, url_origin};
pub use fake::{FakeRule, LocationFake};
pub use http_client::{
    DEFAULT_HTTP_CONNECT_TIMEOUT, DEFAULT_HTTP_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES, HttpConfig, HttpRequest,
    HttpResponse, HttpTransport, LookupContext, ReqwestTransport, allowed_target, validate_base_url,
    validate_ip,
};
pub use manager::{LocationManager, ManagerBuilder, RequestResolver, UpdateStatus};
pub use maxmind_storage::{DEFAULT_STORAGE_PATH, DEFAULT_STORAGE_TTL, LocalMaxMindDatabase, StorageDisk};
pub use position::Position;
pub use request::LocationRequest;
pub use secret::SecretString;

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_location_core::version().is_empty());
/// ```
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
