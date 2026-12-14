//! HTTP-based geolocation drivers (all eight built-in REST providers).
//!
//! Corresponds to PHP's `IpApi`, `IpApiPro`, `IpInfo`, `IpInfoLite`, `IpData`,
//! `Ip2locationio`, `GeoPlugin`, and `Kloudend` drivers.

use std::fmt;

use futures_util::future::BoxFuture;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Serialize;
use serde_json::{Map, Value};
use url::Url;

use crate::drivers::Driver;
use crate::error::LocationError;
use crate::http_client::{HttpConfig, LookupContext, validate_endpoint, validate_ip};
use crate::position::{Position, non_empty, value_to_position_string};
use crate::request::LocationRequest;
use crate::secret::SecretString;

const IP_API_FIELDS: &str = "status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,currency,isp,org,as,query";

/// Shared configuration for the eight built-in HTTP geolocation drivers.
///
/// Custom endpoints and credentials are omitted from [`fmt::Debug`] (emitting presence flags only)
/// and from [`Serialize`].
#[derive(Clone, Default, Serialize)]
#[non_exhaustive]
pub struct HttpDriverConfig {
    /// Optional custom base URL (may include a path prefix). Empty uses the provider default.
    /// Omitted from formatting and serialization because custom endpoints may embed secrets.
    #[serde(skip_serializing)]
    pub base_url: Option<String>,
    /// Optional provider API token. Omitted from formatting and serialization.
    #[serde(skip_serializing)]
    pub token: Option<SecretString>,
    /// HTTP client timeouts, size cap, egress policy, and optional custom transport.
    #[serde(skip_serializing)]
    pub http: HttpConfig,
}

impl fmt::Debug for HttpDriverConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpDriverConfig")
            .field("has_base_url", &self.base_url.is_some())
            .field("has_token", &self.token.as_ref().is_some_and(|t| !t.is_empty()))
            .field("http", &self.http)
            .finish()
    }
}

impl HttpDriverConfig {
    /// Creates a default [`HttpDriverConfig`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the provider base URL.
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        let s = base_url.into();
        self.base_url = (!s.is_empty()).then_some(s);
        self
    }

    /// Sets the provider API token.
    #[must_use]
    pub fn with_token(mut self, token: impl Into<SecretString>) -> Self {
        let secret = token.into();
        self.token = (!secret.is_empty()).then_some(secret);
        self
    }

    /// Sets the HTTP transport configuration.
    #[must_use]
    pub fn with_http(mut self, http: HttpConfig) -> Self {
        self.http = http;
        self
    }

    fn token_str(&self) -> &str {
        self.token.as_ref().map_or("", SecretString::expose)
    }
}

macro_rules! define_http_driver {
    ($struct_name:ident, $driver_name:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Default)]
        pub struct $struct_name {
            config: HttpDriverConfig,
        }

        impl fmt::Debug for $struct_name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str($driver_name)
            }
        }

        impl $struct_name {
            /// Creates this driver with the given [`HttpDriverConfig`].
            #[must_use]
            pub const fn new(config: HttpDriverConfig) -> Self {
                Self { config }
            }

            /// Returns a reference to the driver configuration.
            #[must_use]
            pub const fn config(&self) -> &HttpDriverConfig {
                &self.config
            }

            /// Builds the provider request URL for `ip` (PHP: `HttpDriver::url($ip)`).
            ///
            /// # Errors
            ///
            /// Returns [`LocationError::InvalidIp`] if `ip` is invalid, or
            /// [`LocationError::UnsafeUrl`] if the configured endpoint violates URL or HTTPS rules.
            pub fn url(&self, ip: &str) -> Result<String, LocationError> {
                build_driver_url($driver_name, &self.config, ip).map(String::from)
            }
        }

        impl Driver for $struct_name {
            fn name(&self) -> &str {
                $driver_name
            }

            fn lookup<'a>(
                &'a self,
                ctx: &'a LookupContext,
                req: &'a LocationRequest,
            ) -> BoxFuture<'a, Result<Option<Position>, LocationError>> {
                Box::pin(async move {
                    let ip = req.ip.as_deref().unwrap_or("");
                    lookup_http(ctx, $driver_name, &self.config, ip).await
                })
            }
        }
    };
}

define_http_driver!(
    IpApiDriver,
    "ip_api",
    "Geolocation driver for `ip-api.com` free tier (PHP: `Drivers\\IpApi`)."
);
define_http_driver!(
    IpApiProDriver,
    "ip_api_pro",
    "Geolocation driver for `pro.ip-api.com` over HTTPS (PHP: `Drivers\\IpApiPro`)."
);
define_http_driver!(
    IpInfoDriver,
    "ip_info",
    "Geolocation driver for `ipinfo.io`, defaulting to HTTPS and requiring HTTPS when a token is set (PHP: `Drivers\\IpInfo`)."
);
define_http_driver!(
    IpInfoLiteDriver,
    "ip_info_lite",
    "Geolocation driver for `api.ipinfo.io/lite` (PHP: `Drivers\\IpInfoLite`)."
);
define_http_driver!(
    IpDataDriver,
    "ip_data",
    "Geolocation driver for `api.ipdata.co` over HTTPS (PHP: `Drivers\\IpData`)."
);
define_http_driver!(
    Ip2LocationIoDriver,
    "ip2locationio",
    "Geolocation driver for `api.ip2location.io` over HTTPS (PHP: `Drivers\\Ip2locationio`)."
);
define_http_driver!(
    GeoPluginDriver,
    "geo_plugin",
    "Geolocation driver for `www.geoplugin.net` (PHP: `Drivers\\GeoPlugin`)."
);
define_http_driver!(
    KloudendDriver,
    "kloudend",
    "Geolocation driver for `ipapi.co` (PHP: `Drivers\\Kloudend`)."
);

/// Percent-encodes a query parameter value using RFC 3986 form-safe encoding.
pub(crate) fn query_escape(raw: &str) -> String {
    // Match standard query component encoding (alphanumeric plus `-._~` stay literal).
    utf8_percent_encode(raw, NON_ALPHANUMERIC)
        .to_string()
        .replace("%2D", "-")
        .replace("%2E", ".")
        .replace("%5F", "_")
        .replace("%7E", "~")
}

/// Builds and validates the full endpoint [`Url`] for one of the built-in HTTP drivers.
pub(crate) fn build_driver_url(
    driver: &str,
    cfg: &HttpDriverConfig,
    raw_ip: &str,
) -> Result<Url, LocationError> {
    let ip = validate_ip(raw_ip)?;
    let addr = ip.to_string();
    let raw_token = cfg.token_str();
    let token = query_escape(raw_token);

    let (default_base, suffix, query, require_https): (&str, String, String, bool) = match driver {
        "ip_api" => (
            "http://ip-api.com",
            format!("/json/{addr}"),
            format!("fields={IP_API_FIELDS}"),
            false,
        ),
        "ip_api_pro" => (
            "https://pro.ip-api.com",
            format!("/json/{addr}"),
            format!("key={token}&fields={IP_API_FIELDS}"),
            true,
        ),
        "ip_info" => {
            let (q, https) = if raw_token.is_empty() {
                (String::new(), false)
            } else {
                (format!("token={token}"), true)
            };
            ("https://ipinfo.io", format!("/{addr}"), q, https)
        }
        "ip_info_lite" => {
            let (q, https) = if raw_token.is_empty() {
                (String::new(), false)
            } else {
                (format!("token={token}"), true)
            };
            ("https://api.ipinfo.io", format!("/lite/{addr}"), q, https)
        }
        "ip_data" => (
            "https://api.ipdata.co",
            format!("/{addr}"),
            format!("api-key={token}"),
            true,
        ),
        "ip2locationio" => (
            "https://api.ip2location.io",
            "/".to_owned(),
            format!("key={token}&ip={addr}"),
            true,
        ),
        "geo_plugin" => (
            "http://www.geoplugin.net",
            "/json.gp".to_owned(),
            format!("ip={addr}"),
            false,
        ),
        "kloudend" => {
            let (q, https) = if raw_token.is_empty() {
                (String::new(), false)
            } else {
                (format!("key={token}"), true)
            };
            ("https://ipapi.co", format!("/{addr}/json"), q, https)
        }
        _ => {
            return Err(LocationError::DriverNotFound {
                driver: driver.to_owned(),
            });
        }
    };

    let base = cfg.base_url.as_deref().unwrap_or(default_base);
    append_endpoint_url(base, &suffix, &query, require_https)
}

pub(crate) fn append_endpoint_url(
    base: &str,
    suffix: &str,
    query: &str,
    require_https: bool,
) -> Result<Url, LocationError> {
    let mut parsed = validate_endpoint(base, require_https)?;
    // Custom base URLs containing query strings may carry API keys; require HTTPS.
    if parsed.query().is_some_and(|q| !q.is_empty()) && parsed.scheme() != "https" {
        return Err(LocationError::UnsafeUrl {
            operation: "require HTTPS for custom query",
        });
    }
    let existing_path = parsed.path().trim_end_matches('/').to_owned();
    let new_path = format!("{existing_path}{suffix}");
    parsed.set_path(&new_path);
    parsed.set_fragment(None);
    if !query.is_empty() {
        let combined = match parsed.query() {
            Some(existing) if !existing.is_empty() => format!("{existing}&{query}"),
            _ => query.to_owned(),
        };
        parsed.set_query(Some(&combined));
    }
    Ok(parsed)
}

async fn lookup_http(
    ctx: &LookupContext,
    driver: &'static str,
    cfg: &HttpDriverConfig,
    raw_ip: &str,
) -> Result<Option<Position>, LocationError> {
    let url = build_driver_url(driver, cfg, raw_ip)?;
    let body = cfg.http.get_json(ctx, url, driver, None).await?;
    parse_driver_response(driver, &body)
}

/// Parses and hydrates a JSON response body from one of the eight built-in HTTP drivers.
///
/// Exposed publicly so callers and fuzz targets can exercise response hydration directly.
///
/// # Errors
///
/// Returns [`LocationError::Http`] if `body` is not a single valid JSON object.
pub fn parse_driver_response(driver: &'static str, body: &[u8]) -> Result<Option<Position>, LocationError> {
    let value: Value = serde_json::from_slice(body).map_err(|_| LocationError::Http {
        driver,
        origin: None,
        status: None,
        message: "invalid JSON response".to_owned(),
    })?;
    let Some(record) = value.as_object() else {
        return Err(LocationError::Http {
            driver,
            origin: None,
            status: None,
            message: "expected JSON object".to_owned(),
        });
    };
    let pos = hydrate_http(driver, record);
    if pos.is_empty() { Ok(None) } else { Ok(Some(pos)) }
}

fn hydrate_http(driver: &str, record: &Map<String, Value>) -> Position {
    let get = |key: &str| value_to_position_string(record.get(key));
    let mut p = Position::new();
    match driver {
        "ip_api" | "ip_api_pro" => {
            p.country_name = get("country");
            p.country_code = get("countryCode");
            p.region_code = get("region");
            p.region_name = get("regionName");
            p.city_name = get("city");
            p.postal_code = get("zip");
            p.latitude = get("lat");
            p.longitude = get("lon");
            p.timezone = get("timezone");
            p.currency_code = get("currency");
        }
        "ip_info" => {
            p.country_code = get("country");
            p.region_name = get("region");
            p.city_name = get("city");
            p.postal_code = get("postal");
            p.timezone = get("timezone");
            if let Some(loc) = get("loc") {
                let mut parts = loc.split(',');
                if let Some(lat) = parts.next() {
                    p.latitude = non_empty(lat.to_owned());
                }
                if let Some(lon) = parts.next() {
                    p.longitude = non_empty(lon.to_owned());
                }
            }
        }
        "ip_info_lite" => {
            p.country_code = get("country_code");
            p.country_name = get("country");
        }
        "ip_data" | "kloudend" => {
            p.country_name = get("country_name");
            p.country_code = get("country_code");
            p.region_code = get("region_code");
            p.region_name = get("region");
            p.city_name = get("city");
            p.postal_code = get("postal");
            p.latitude = get("latitude");
            p.longitude = get("longitude");
            if driver == "ip_data" {
                p.timezone = nested_string(record, &["time_zone", "name"]);
                p.currency_code = nested_string(record, &["currency", "code"]);
            } else {
                p.timezone = get("timezone");
                p.currency_code = get("currency");
            }
        }
        "ip2locationio" => {
            p.country_name = get("country_name");
            p.country_code = get("country_code");
            p.region_name = get("region_name");
            p.city_name = get("city_name");
            p.postal_code = get("zip_code");
            p.latitude = get("latitude");
            p.longitude = get("longitude");
            p.timezone = get("time_zone");
            p.region_code = nested_string(record, &["region", "code"]);
            p.currency_code = nested_string(record, &["country", "currency", "code"]);
            p.metro_code = nested_string(record, &["geotargeting", "metro"]);
            p.area_code = get("area_code");
        }
        "geo_plugin" => {
            p.country_code = get("geoplugin_countryCode");
            p.country_name = get("geoplugin_countryName");
            p.region_name = get("geoplugin_regionName");
            p.region_code = get("geoplugin_regionCode");
            p.city_name = get("geoplugin_city");
            p.latitude = get("geoplugin_latitude");
            p.longitude = get("geoplugin_longitude");
            p.area_code = get("geoplugin_areaCode");
            p.timezone = get("geoplugin_timezone");
        }
        _ => {}
    }
    p.zip_code = p.postal_code.clone();
    p
}

fn nested_string(mut current: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    let (&last, parents) = keys.split_last()?;
    for &key in parents {
        current = current.get(key)?.as_object()?;
    }
    value_to_position_string(current.get(last))
}
