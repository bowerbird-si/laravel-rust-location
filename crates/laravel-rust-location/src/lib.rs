//! Rust port of [`stevebauman/location`](https://github.com/stevebauman/location) for
//! [Laravel for Rust](https://github.com/laravel/rust-framework): IP address geolocation with ten
//! built-in drivers, fallback chains, shared lookup deadlines, MaxMind `.mmdb` reading and
//! updates, and testing fakes. Community package, not affiliated with Laravel.
//!
//! # Quick start
//!
//! Register [`LocationServiceProvider`] on your application and look up the visitor's location in
//! a route handler:
//!
//! ```
//! use laravel::Application;
//! use laravel::http::Request;
//! use laravel_rust_location::{LocationServiceProvider, get_for_request};
//!
//! async fn country(request: Request) -> laravel::Result<String> {
//!     let Some(pos) = get_for_request(&request).await? else {
//!         return Ok("Country unavailable".to_owned());
//!     };
//!     Ok(pos.country_code.unwrap_or_else(|| "Unknown".to_owned()))
//! }
//!
//! let _builder = Application::configure()
//!     .with_providers(|providers| {
//!         providers.add(LocationServiceProvider::new());
//!     })
//!     .with_routing(|routing, _| {
//!         routing.web(|route| {
//!             route.get("/country", country);
//!         });
//!     });
//! ```
//!
//! # Safe defaults
//!
//! - `LOCATION_TESTING` defaults to `false` with no testing IP.
//! - Every credential-bearing request requires `https://`, and [`IpInfoDriver`] defaults to
//!   `https://ipinfo.io`.
//! - [`CloudflareDriver`] fails closed unless the direct TCP peer matches
//!   `LOCATION_CLOUDFLARE_TRUSTED_PROXIES`.
//! - [`testing::fake`] and custom fake drivers are rejected outside `APP_ENV=testing`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod command;
pub mod config;
pub mod provider;
pub mod service;
pub mod storage;
pub mod testing;

pub use command::UpdateCommand;
pub use config::{DEFAULT_LOCAL_MAXMIND_PATH, LocationConfig, MaxMindSettings, parse_bool_flag};
pub use provider::LocationServiceProvider;
pub use service::{Location, drivers, get, get_for_request, get_for_request_ip};
pub use storage::LaravelStorageDisk;

pub use laravel_rust_location_core::{
    CloudflareConfig, CloudflareDriver, DEFAULT_HTTP_CONNECT_TIMEOUT, DEFAULT_HTTP_TIMEOUT,
    DEFAULT_MAX_ARCHIVE_BYTES, DEFAULT_MAX_DATABASE_BYTES, DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_MAXMIND_DOWNLOAD_URL, DEFAULT_MAXMIND_WEB_HOST, DEFAULT_STORAGE_PATH, DEFAULT_STORAGE_TTL,
    Driver, FakeRule, GeoPluginDriver, HttpConfig, HttpDriverConfig, HttpRequest, HttpResponse,
    HttpTransport, Ip2LocationIoDriver, IpApiDriver, IpApiProDriver, IpDataDriver, IpInfoDriver,
    IpInfoLiteDriver, KloudendDriver, LocalMaxMindDatabase, LocationError, LocationFake, LocationManager,
    LocationRequest, LookupContext, MaxMindConfig, MaxMindDriver, MaxMindLocalType, Position,
    RequestResolver, ReqwestTransport, SecretString, StorageDisk, Updatable, UpdateStatus, allowed_target,
    extract_mmdb_archive, lookup_mmdb_bytes, normalize_locales, parse_driver_response,
    parse_maxmind_web_json, parse_trusted_proxies, redact_url, sanitize_error, url_origin, validate_base_url,
    validate_ip,
};

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_location::version().is_empty());
/// ```
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
