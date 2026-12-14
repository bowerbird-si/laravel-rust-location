//! Typed errors and secret-redacting URL/error helpers.
//!
//! Corresponds to PHP's `Stevebauman\Location\Exceptions\LocationException` hierarchy, including
//! `DriverDoesNotExistException`.

use url::Url;

/// Errors returned by location configuration, drivers, HTTP requests, and MaxMind database updates.
///
/// Matches PHP's `LocationException` hierarchy (such as `DriverDoesNotExistException`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LocationError {
    /// A requested driver name is not registered or missing (PHP: `DriverDoesNotExistException`).
    #[error("location driver `{driver}` does not exist")]
    DriverNotFound {
        /// The unknown or missing driver name.
        driver: String,
    },

    /// One or more configuration settings are invalid.
    #[error("location configuration error: {message}")]
    InvalidConfig {
        /// Safe description of the invalid setting.
        message: String,
    },

    /// An IP address could not be parsed as a plain IPv4 or IPv6 literal without zone or control characters.
    #[error("invalid IP address")]
    InvalidIp,

    /// A provider returned no usable geolocation record.
    #[error("position not found")]
    NotFound,

    /// An outbound lookup, dial, handshake, or download exceeded its deadline.
    #[error("location {operation} timed out")]
    Timeout {
        /// Operation that timed out (for example `"request"` or `"lookup"`).
        operation: &'static str,
    },

    /// An HTTP response or archive exceeded its configured byte cap.
    #[error("location response exceeded maximum size of {limit} bytes")]
    ResponseTooLarge {
        /// Maximum permitted size in bytes.
        limit: u64,
    },

    /// A request attempted to use proxy headers (such as Cloudflare `CF-IP*`) from an untrusted peer.
    #[error("location driver `{driver}` rejected headers from an untrusted proxy")]
    UntrustedProxy {
        /// Name of the driver that rejected the request.
        driver: &'static str,
    },

    /// An endpoint URL failed scheme, host, userinfo, HTTPS, or redirect safety validation.
    #[error("unsafe location endpoint URL during {operation}")]
    UnsafeUrl {
        /// Validation step that rejected the URL.
        operation: &'static str,
    },

    /// A downloaded MaxMind `.tar.gz` archive failed structural, size, or path safety validation.
    #[error("invalid MaxMind archive: {message}")]
    ArchiveInvalid {
        /// Safe summary of the archive failure.
        message: String,
    },

    /// A local or shared MaxMind `.mmdb` database failed opening, verification, type, or install checks.
    #[error("invalid MaxMind database: {message}")]
    DatabaseInvalid {
        /// Safe summary of the database failure.
        message: String,
    },

    /// Outbound dialing was blocked by the IANA special-purpose egress policy.
    #[error("outbound geolocation target blocked by network policy")]
    SsrfBlocked,

    /// An HTTP geolocation request failed. Never contains query strings, paths, credentials, or raw bodies.
    #[error("location HTTP request for `{driver}` failed ({origin}): {message}", origin = origin.as_deref().unwrap_or("REDACTED"))]
    Http {
        /// Driver name.
        driver: &'static str,
        /// URL origin (`scheme://host[:port]`) only, with paths, queries, fragments, and userinfo omitted.
        origin: Option<String>,
        /// HTTP status code when the server replied with a non-2xx status.
        status: Option<u16>,
        /// Safe failure category (never raw upstream body or secret-bearing transport error).
        message: String,
    },

    /// The operation was cancelled before completion.
    #[error("location operation cancelled")]
    Cancelled,
}

impl LocationError {
    /// Returns a short, credential-free category string suitable for logging alongside [`url_origin`].
    #[must_use]
    pub const fn category(&self) -> &'static str {
        match self {
            Self::DriverNotFound { .. } => "driver not found",
            Self::InvalidConfig { .. } => "invalid configuration",
            Self::InvalidIp => "invalid IP address",
            Self::NotFound => "position not found",
            Self::Timeout { .. } => "operation timed out",
            Self::ResponseTooLarge { .. } => "response too large",
            Self::UntrustedProxy { .. } => "untrusted proxy",
            Self::UnsafeUrl { .. } => "unsafe URL",
            Self::ArchiveInvalid { .. } => "invalid database archive",
            Self::DatabaseInvalid { .. } => "invalid database",
            Self::SsrfBlocked => "outbound target blocked",
            Self::Http { .. } => "HTTP request failed",
            Self::Cancelled => "operation cancelled",
        }
    }
}

/// Strips userinfo and fragments from `raw` and redacts every query parameter outside the public
/// allowlist (`fields`, `ip`, `edition_id`, `suffix`).
///
/// Note that `redact_url` preserves the URL path so callers can still inspect which endpoint path
/// was called. When logging custom download URLs that may embed credentials in the path segment,
/// use [`url_origin`] instead to emit only `scheme://host[:port]`.
#[must_use]
pub fn redact_url(raw: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw) else {
        return "REDACTED".to_owned();
    };
    if parsed.cannot_be_a_base() || parsed.host_str().is_none() {
        return "REDACTED".to_owned();
    }
    let _ = parsed.set_username("");
    let _ = parsed.set_password(None);
    parsed.set_fragment(None);

    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| {
            let key = k.into_owned();
            let lower = key.to_ascii_lowercase();
            let val = match lower.as_str() {
                "fields" | "ip" | "edition_id" | "suffix" => v.into_owned(),
                _ => "REDACTED".to_owned(),
            };
            (key, val)
        })
        .collect();

    if pairs.is_empty() {
        parsed.set_query(None);
    } else {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in pairs {
            serializer.append_pair(&k, &v);
        }
        let encoded = serializer.finish();
        parsed.set_query(Some(&encoded));
    }

    parsed.to_string()
}

/// Extracts only the HTTP(S) origin (`scheme://host[:port]`) from `raw`, discarding userinfo,
/// paths, query strings, and fragments. Returns `"REDACTED"` if `raw` is not an HTTP(S) URL.
#[must_use]
pub fn url_origin(raw: &str) -> String {
    let Ok(parsed) = Url::parse(raw) else {
        return "REDACTED".to_owned();
    };
    if parsed.cannot_be_a_base() {
        return "REDACTED".to_owned();
    }
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return "REDACTED".to_owned();
    }
    let Some(host) = parsed.host_str() else {
        return "REDACTED".to_owned();
    };
    match parsed.port() {
        Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    }
}

/// Produces a sanitized error string that retains only the URL origin (`scheme://host[:port]`)
/// and the safe error category, never paths, query strings, userinfo, or raw transport text.
#[must_use]
pub fn sanitize_error(url: &str, err: &LocationError) -> String {
    format!("request {}: {}", url_origin(url), err.category())
}
