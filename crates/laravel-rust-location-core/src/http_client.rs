//! SSRF-hardened HTTP client, IANA egress policy, IP/URL validation, and lookup deadline budget.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures_util::future::BoxFuture;
use ipnet::{Ipv4Net, Ipv6Net};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tokio::time::Instant;
use url::{Host, Url};

use crate::error::{LocationError, url_origin};
use crate::secret::SecretString;

/// Default per-request HTTP timeout (3 seconds, matching PHP's `config('location.http.timeout')`).
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(3);

/// Default HTTP connect timeout (3 seconds, matching PHP's `config('location.http.connect_timeout')`).
pub const DEFAULT_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Default maximum HTTP JSON response size (1 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: u64 = 1 << 20;

/// Upper bound for a single lookup timeout duration (365 days) so large values never overflow
/// monotonic clock arithmetic into an unbounded deadline.
const MAX_DEADLINE_DURATION: Duration = Duration::from_secs(365 * 24 * 3600);

/// Per-lookup execution context carrying the shared deadline budget across fallback drivers.
#[derive(Debug, Clone, Default)]
pub struct LookupContext {
    deadline: Option<Instant>,
}

impl LookupContext {
    /// Creates a [`LookupContext`] with no total deadline.
    #[must_use]
    pub const fn new() -> Self {
        Self { deadline: None }
    }

    /// Creates a [`LookupContext`] that expires after `total_timeout`.
    ///
    /// A zero duration expires immediately so drivers are skipped without making network calls.
    /// Excessively large durations are clamped so clock arithmetic never overflows into an
    /// unbounded deadline.
    #[must_use]
    pub fn with_timeout(total_timeout: Duration) -> Self {
        let clamped = total_timeout.min(MAX_DEADLINE_DURATION);
        let now = Instant::now();
        let deadline = now
            .checked_add(clamped)
            .or_else(|| now.checked_add(Duration::from_secs(86_400)))
            .or(Some(now));
        Self { deadline }
    }

    /// Creates a [`LookupContext`] with an explicit deadline instant.
    #[must_use]
    pub const fn with_deadline(deadline: Option<Instant>) -> Self {
        Self { deadline }
    }

    /// Returns the remaining duration before the shared lookup budget expires, if a budget is set.
    #[must_use]
    pub fn remaining(&self) -> Option<Duration> {
        self.deadline.map(|d| d.saturating_duration_since(Instant::now()))
    }

    /// Returns `true` when a deadline is set and has already expired.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() >= d)
    }

    /// Caps a configured duration to the remaining lookup budget.
    ///
    /// Returns `None` if the shared budget is already exhausted.
    #[must_use]
    pub fn cap_duration(&self, configured: Duration) -> Option<Duration> {
        match self.remaining() {
            None => Some(configured),
            Some(rem) if rem.is_zero() => None,
            Some(rem) => Some(configured.min(rem)),
        }
    }
}

/// Outbound HTTP GET request passed to an [`HttpTransport`].
#[derive(Clone)]
#[non_exhaustive]
pub struct HttpRequest {
    /// Fully validated destination URL.
    pub url: Url,
    /// Optional `Accept` header value (for example `"application/json"`).
    pub accept: Option<&'static str>,
    /// Optional HTTP Basic Auth credentials (enforced to HTTPS only).
    pub basic_auth: Option<(SecretString, SecretString)>,
    /// Effective overall request timeout (already capped by any manager total-timeout budget).
    pub timeout: Duration,
    /// Effective TCP/TLS connect timeout (already capped by `timeout` and any total-timeout budget).
    pub connect_timeout: Duration,
    /// Maximum permitted response body size in bytes.
    pub max_response_bytes: u64,
    /// Whether non-global IANA special-purpose targets may be dialed. Defaults to `false`.
    pub allow_private_targets: bool,
    /// Driver name for safe error attribution.
    pub driver: &'static str,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpRequest")
            .field("origin", &url_origin(self.url.as_str()))
            .field("accept", &self.accept)
            .field("has_basic_auth", &self.basic_auth.is_some())
            .field("timeout", &self.timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("allow_private_targets", &self.allow_private_targets)
            .field("driver", &self.driver)
            .finish()
    }
}

/// Outbound HTTP response returned by an [`HttpTransport`].
///
/// [`fmt::Debug`] omits the raw `Location` header value and response body bytes to avoid logging
/// presigned redirect URLs or provider payloads.
#[derive(Clone)]
#[non_exhaustive]
pub struct HttpResponse {
    /// HTTP status code (for example `200` or `302`).
    pub status: u16,
    /// Raw `Location` header value if present (used only for MaxMind's single-hop redirect handoff).
    pub location: Option<String>,
    /// Bounded response body bytes.
    pub body: Bytes,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("has_location", &self.location.is_some())
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl HttpResponse {
    /// Creates an [`HttpResponse`] with no `Location` header.
    #[must_use]
    pub fn new(status: u16, body: impl Into<Bytes>) -> Self {
        Self {
            status,
            location: None,
            body: body.into(),
        }
    }

    /// Creates a redirect [`HttpResponse`] with a `Location` header.
    #[must_use]
    pub fn redirect(status: u16, location: impl Into<String>) -> Self {
        Self {
            status,
            location: Some(location.into()),
            body: Bytes::new(),
        }
    }
}

/// Pluggable async HTTP transport (Rust equivalent of PHP's `HttpDriver::resolveHttpBy`).
///
/// Implementations are responsible for enforcing [`HttpRequest::max_response_bytes`] while
/// streaming the response body; [`HttpConfig`] also verifies the returned [`HttpResponse::body`]
/// length before parsing JSON or archives.
pub trait HttpTransport: Send + Sync {
    /// Executes a single HTTP GET request without automatically following redirects.
    fn get<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, LocationError>>;
}

/// HTTP client configuration for geolocation providers and MaxMind web/download calls.
///
/// Mirrors PHP's `config('location.http')` settings plus SSRF and size-cap hardening.
#[derive(Clone)]
#[non_exhaustive]
pub struct HttpConfig {
    /// Overall per-request timeout (defaults to 3 seconds when zero).
    pub timeout: Duration,
    /// Connect and TLS handshake timeout (defaults to 3 seconds when zero).
    pub connect_timeout: Duration,
    /// Maximum JSON response body size in bytes (defaults to 1 MiB when zero).
    pub max_response_bytes: u64,
    /// Permits dialing private/special-purpose IPs when using the default transport.
    /// Defaults to `false` to prevent SSRF.
    pub allow_private_targets: bool,
    /// Optional custom transport override (equivalent to PHP's `HttpDriver::resolveHttpBy`).
    pub transport: Option<Arc<dyn HttpTransport>>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_HTTP_TIMEOUT,
            connect_timeout: DEFAULT_HTTP_CONNECT_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            allow_private_targets: false,
            transport: None,
        }
    }
}

impl fmt::Debug for HttpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpConfig")
            .field("timeout", &self.timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("allow_private_targets", &self.allow_private_targets)
            .field("custom_transport", &self.transport.is_some())
            .finish()
    }
}

impl HttpConfig {
    /// Sets the per-request timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the connect timeout.
    #[must_use]
    pub const fn with_connect_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }

    /// Sets the maximum JSON response body size in bytes.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: u64) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Enables or disables dialing private/special-purpose IP addresses on the default transport.
    #[must_use]
    pub const fn with_allow_private_targets(mut self, allow: bool) -> Self {
        self.allow_private_targets = allow;
        self
    }

    /// Installs a custom [`HttpTransport`] (PHP: `HttpDriver::resolveHttpBy`).
    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn HttpTransport>) -> Self {
        self.transport = Some(transport);
        self
    }

    /// Installs a caller-supplied [`reqwest::Client`] wrapped as an [`HttpTransport`].
    ///
    /// Callers supplying a custom `reqwest::Client` own its redirect, proxy, and DNS settings.
    /// Request timeouts and response size caps are still enforced by this package.
    #[must_use]
    pub fn with_reqwest_client(mut self, client: reqwest::Client) -> Self {
        self.transport = Some(Arc::new(ReqwestTransport::from_client(client)));
        self
    }

    pub(crate) fn effective_timeouts(&self, ctx: &LookupContext) -> Option<(Duration, Duration)> {
        let remaining = ctx.remaining();
        if let Some(rem) = remaining
            && rem.is_zero()
        {
            return None;
        }
        let timeout = if self.timeout.is_zero() {
            remaining.unwrap_or(DEFAULT_HTTP_TIMEOUT)
        } else {
            ctx.cap_duration(self.timeout)?
        };
        let connect = if self.connect_timeout.is_zero() {
            remaining.unwrap_or(DEFAULT_HTTP_CONNECT_TIMEOUT).min(timeout)
        } else {
            ctx.cap_duration(self.connect_timeout)?.min(timeout)
        };
        Some((timeout, connect))
    }

    pub(crate) fn effective_max_response_bytes(&self) -> u64 {
        if self.max_response_bytes == 0 {
            DEFAULT_MAX_RESPONSE_BYTES
        } else {
            self.max_response_bytes
        }
    }

    pub(crate) async fn send_request(
        &self,
        ctx: &LookupContext,
        url: Url,
        driver: &'static str,
        accept: Option<&'static str>,
        basic_auth: Option<(SecretString, SecretString)>,
        max_bytes: u64,
    ) -> Result<HttpResponse, LocationError> {
        if basic_auth.is_some() && url.scheme() != "https" {
            return Err(LocationError::UnsafeUrl {
                operation: "require HTTPS",
            });
        }
        let Some((timeout, connect_timeout)) = self.effective_timeouts(ctx) else {
            return Err(LocationError::Timeout { operation: "lookup" });
        };
        let req = HttpRequest {
            url,
            accept,
            basic_auth,
            timeout,
            connect_timeout,
            max_response_bytes: max_bytes,
            allow_private_targets: self.allow_private_targets,
            driver,
        };
        let resp = if let Some(transport) = &self.transport {
            tokio::time::timeout(timeout, transport.get(req))
                .await
                .map_err(|_| LocationError::Timeout { operation: "request" })??
        } else {
            ReqwestTransport::default().get(req).await?
        };
        if (resp.body.len() as u64) > max_bytes {
            return Err(LocationError::ResponseTooLarge { limit: max_bytes });
        }
        Ok(resp)
    }

    pub(crate) async fn get_json(
        &self,
        ctx: &LookupContext,
        url: Url,
        driver: &'static str,
        basic_auth: Option<(SecretString, SecretString)>,
    ) -> Result<Bytes, LocationError> {
        let origin = url_origin(url.as_str());
        let resp = self
            .send_request(
                ctx,
                url,
                driver,
                Some("application/json"),
                basic_auth,
                self.effective_max_response_bytes(),
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(LocationError::Http {
                driver,
                origin: Some(origin),
                status: Some(resp.status),
                message: format!("status {}", resp.status),
            });
        }
        Ok(resp.body)
    }
}

/// Default [`HttpTransport`] backed by `reqwest` with verified DNS dialing, disabled redirects,
/// disabled environment proxies, bounded timeouts, and strict streaming response caps.
#[derive(Clone, Default)]
pub struct ReqwestTransport {
    custom_client: Option<reqwest::Client>,
}

impl fmt::Debug for ReqwestTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReqwestTransport")
            .field("custom_client", &self.custom_client.is_some())
            .finish()
    }
}

impl ReqwestTransport {
    /// Creates a [`ReqwestTransport`] that builds hardened per-request clients using `rustls`.
    #[must_use]
    pub const fn new() -> Self {
        Self { custom_client: None }
    }

    /// Wraps a caller-supplied [`reqwest::Client`].
    #[must_use]
    pub const fn from_client(client: reqwest::Client) -> Self {
        Self {
            custom_client: Some(client),
        }
    }
}

impl HttpTransport for ReqwestTransport {
    fn get<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, LocationError>> {
        Box::pin(async move {
            let origin = url_origin(req.url.as_str());
            if req.basic_auth.is_some() && req.url.scheme() != "https" {
                return Err(LocationError::UnsafeUrl {
                    operation: "require HTTPS",
                });
            }

            let client = if let Some(custom) = &self.custom_client {
                custom.clone()
            } else {
                // Enforce the egress policy for literal IP URLs before invoking reqwest,
                // because hyper dials IP literals directly without invoking `dns_resolver`.
                if !req.allow_private_targets {
                    match req.url.host() {
                        Some(Host::Ipv4(v4)) if !allowed_target(IpAddr::V4(v4)) => {
                            return Err(LocationError::SsrfBlocked);
                        }
                        Some(Host::Ipv6(v6)) if !allowed_target(IpAddr::V6(v6)) => {
                            return Err(LocationError::SsrfBlocked);
                        }
                        None => {
                            return Err(LocationError::UnsafeUrl {
                                operation: "parse endpoint",
                            });
                        }
                        _ => {}
                    }
                }
                ensure_tls_provider();
                let mut builder = reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .no_proxy()
                    .pool_max_idle_per_host(0)
                    .connect_timeout(req.connect_timeout)
                    .read_timeout(req.timeout)
                    .timeout(req.timeout);
                if !req.allow_private_targets {
                    builder = builder.dns_resolver(Arc::new(SafeDnsResolver {
                        connect_timeout: req.connect_timeout,
                    }));
                }
                builder.build().map_err(|_| LocationError::Http {
                    driver: req.driver,
                    origin: Some(origin.clone()),
                    status: None,
                    message: "failed to construct HTTP client".to_owned(),
                })?
            };

            let mut builder = client.get(req.url.clone());
            if let Some(accept) = req.accept {
                builder = builder.header(reqwest::header::ACCEPT, accept);
            }
            if let Some((user, pass)) = &req.basic_auth {
                builder = builder.basic_auth(user.expose(), Some(pass.expose()));
            }

            let fut = async {
                let mut resp = builder
                    .send()
                    .await
                    .map_err(|err| classify_reqwest_error(&err, req.driver, &origin))?;
                let status = resp.status().as_u16();
                let location = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);

                if (300..400).contains(&status) {
                    // Drain at most 2 KiB for redirect responses without loading arbitrary bodies.
                    let _ = read_bounded_body(&mut resp, 2048, req.driver, &origin).await;
                    return Ok(HttpResponse {
                        status,
                        location,
                        body: Bytes::new(),
                    });
                }

                if let Some(len) = resp.content_length()
                    && len > req.max_response_bytes
                {
                    return Err(LocationError::ResponseTooLarge {
                        limit: req.max_response_bytes,
                    });
                }

                let body = read_bounded_body(&mut resp, req.max_response_bytes, req.driver, &origin).await?;
                Ok(HttpResponse {
                    status,
                    location,
                    body,
                })
            };

            tokio::time::timeout(req.timeout, fut)
                .await
                .map_err(|_| LocationError::Timeout { operation: "request" })?
        })
    }
}

async fn read_bounded_body(
    resp: &mut reqwest::Response,
    limit: u64,
    driver: &'static str,
    origin: &str,
) -> Result<Bytes, LocationError> {
    let mut out = BytesMut::new();
    let mut total: u64 = 0;
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| classify_reqwest_error(&err, driver, origin))?
    {
        total = total.saturating_add(chunk.len() as u64);
        if total > limit {
            return Err(LocationError::ResponseTooLarge { limit });
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out.freeze())
}

fn classify_reqwest_error(err: &reqwest::Error, driver: &'static str, origin: &str) -> LocationError {
    if error_chain_contains_ssrf(err) {
        return LocationError::SsrfBlocked;
    }
    if err.is_timeout() {
        return LocationError::Timeout { operation: "request" };
    }
    LocationError::Http {
        driver,
        origin: Some(origin.to_owned()),
        status: err.status().map(|s| s.as_u16()),
        message: "HTTP request failed".to_owned(),
    }
}

fn error_chain_contains_ssrf(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.downcast_ref::<SsrfBlockedMarker>().is_some() {
            return true;
        }
        if let Some(io_err) = e.downcast_ref::<io::Error>()
            && io_err
                .get_ref()
                .is_some_and(|inner| inner.downcast_ref::<SsrfBlockedMarker>().is_some())
        {
            return true;
        }
        cur = e.source();
    }
    false
}

#[derive(Debug)]
struct SsrfBlockedMarker;

impl fmt::Display for SsrfBlockedMarker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("outbound target blocked")
    }
}

impl std::error::Error for SsrfBlockedMarker {}

struct SafeDnsResolver {
    connect_timeout: Duration,
}

impl Resolve for SafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        self.resolve_with(
            async move { tokio::net::lookup_host((host, 0)).await },
            allowed_target,
        )
    }
}

impl SafeDnsResolver {
    fn resolve_with<I: Iterator<Item = SocketAddr> + Send + 'static>(
        &self,
        lookup: impl Future<Output = io::Result<I>> + Send + 'static,
        allowed: fn(IpAddr) -> bool,
    ) -> Resolving {
        let timeout = self.connect_timeout;
        Box::pin(async move {
            type BoxErr = Box<dyn std::error::Error + Send + Sync>;
            let addrs: Vec<SocketAddr> = match tokio::time::timeout(timeout, lookup).await {
                Ok(Ok(lookup)) => lookup.collect(),
                Ok(Err(err)) => return Err(Box::new(err) as BoxErr),
                Err(_) => {
                    return Err(
                        Box::new(io::Error::new(io::ErrorKind::TimedOut, "DNS lookup timed out")) as BoxErr,
                    );
                }
            };
            validate_answers(&addrs, allowed)?;
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Ensures a `rustls` crypto provider is installed so `reqwest` with `rustls-no-provider`
/// never panics when used outside a booted Laravel for Rust application.
pub(crate) fn ensure_tls_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        // Match the crypto provider installed by Laravel for Rust (`ring`).
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let _ = provider.install_default();
    }
}

/// Validates and parses a plain IPv4 or IPv6 literal for geolocation driver URLs.
///
/// Rejects control characters, zone identifiers (`%eth0`), ports, slashes, query delimiters,
/// and hostnames.
///
/// # Errors
///
/// Returns [`LocationError::InvalidIp`] when `raw` is not a valid literal IP address.
pub fn validate_ip(raw: &str) -> Result<IpAddr, LocationError> {
    if raw.chars().any(char::is_control) {
        return Err(LocationError::InvalidIp);
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('%') {
        return Err(LocationError::InvalidIp);
    }
    IpAddr::from_str(trimmed).map_err(|_| LocationError::InvalidIp)
}

/// Validates an absolute `http://` or `https://` base URL with a non-empty host and no userinfo.
///
/// # Errors
///
/// Returns [`LocationError::UnsafeUrl`] when the URL uses another scheme, has no host, or
/// embeds userinfo.
pub fn validate_base_url(raw: &str) -> Result<Url, LocationError> {
    let parsed = Url::parse(raw).map_err(|_| LocationError::UnsafeUrl {
        operation: "parse endpoint",
    })?;
    if parsed.cannot_be_a_base()
        || (parsed.scheme() != "http" && parsed.scheme() != "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(LocationError::UnsafeUrl {
            operation: "parse endpoint",
        });
    }
    Ok(parsed)
}

pub(crate) fn validate_endpoint(raw: &str, require_https: bool) -> Result<Url, LocationError> {
    let parsed = validate_base_url(raw)?;
    if require_https && parsed.scheme() != "https" {
        return Err(LocationError::UnsafeUrl {
            operation: "require HTTPS",
        });
    }
    Ok(parsed)
}

struct SpecialPurposeRanges {
    v4: Vec<Ipv4Net>,
    v6: Vec<Ipv6Net>,
}

fn special_purpose_ranges() -> &'static SpecialPurposeRanges {
    static RANGES: OnceLock<SpecialPurposeRanges> = OnceLock::new();
    RANGES.get_or_init(|| {
        let v4_specs = [
            (Ipv4Addr::new(0, 0, 0, 0), 8),
            (Ipv4Addr::new(10, 0, 0, 0), 8),
            (Ipv4Addr::new(100, 64, 0, 0), 10),
            (Ipv4Addr::new(127, 0, 0, 0), 8),
            (Ipv4Addr::new(169, 254, 0, 0), 16),
            (Ipv4Addr::new(172, 16, 0, 0), 12),
            (Ipv4Addr::new(192, 0, 0, 0), 24),
            (Ipv4Addr::new(192, 0, 2, 0), 24),
            (Ipv4Addr::new(192, 31, 196, 0), 24),
            (Ipv4Addr::new(192, 52, 193, 0), 24),
            (Ipv4Addr::new(192, 88, 99, 0), 24),
            (Ipv4Addr::new(192, 168, 0, 0), 16),
            (Ipv4Addr::new(192, 175, 48, 0), 24),
            (Ipv4Addr::new(198, 18, 0, 0), 15),
            (Ipv4Addr::new(198, 51, 100, 0), 24),
            (Ipv4Addr::new(203, 0, 113, 0), 24),
            (Ipv4Addr::new(224, 0, 0, 0), 4),
            (Ipv4Addr::new(240, 0, 0, 0), 4),
        ];
        let v6_specs = [
            (Ipv6Addr::UNSPECIFIED, 128),
            (Ipv6Addr::LOCALHOST, 128),
            (Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
            (Ipv6Addr::new(0x0064, 0xff9b, 1, 0, 0, 0, 0, 0), 48),
            (Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0), 64),
            (Ipv6Addr::new(0x0100, 0, 0, 1, 0, 0, 0, 0), 64),
            (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
            (Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0), 32),
            (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
            (Ipv6Addr::new(0x2620, 0x004f, 0x8000, 0, 0, 0, 0, 0), 48),
            (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
            (Ipv6Addr::new(0x5f00, 0, 0, 0, 0, 0, 0, 0), 16),
            (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
            (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
            (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
        ];
        let v4 = v4_specs
            .into_iter()
            .filter_map(|(addr, prefix)| Ipv4Net::new(addr, prefix).ok())
            .collect();
        let v6 = v6_specs
            .into_iter()
            .filter_map(|(addr, prefix)| Ipv6Net::new(addr, prefix).ok())
            .collect();
        SpecialPurposeRanges { v4, v6 }
    })
}

/// Returns `true` when `ip` is globally reachable outside all blocked IANA special-purpose
/// IPv4 and IPv6 ranges (including IPv4-mapped IPv6 equivalents).
#[must_use]
pub fn allowed_target(ip: IpAddr) -> bool {
    let ranges = special_purpose_ranges();
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            if v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
            {
                return false;
            }
            !ranges.v4.iter().any(|net| net.contains(&v4))
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
                return false;
            }
            !ranges.v6.iter().any(|net| net.contains(&v6))
        }
    }
}

fn validate_answers(
    addrs: &[SocketAddr],
    allowed: impl Fn(IpAddr) -> bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    type BoxErr = Box<dyn std::error::Error + Send + Sync>;
    if addrs.is_empty() {
        return Err(Box::new(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "DNS lookup returned no addresses",
        )) as BoxErr);
    }
    for addr in addrs {
        if !allowed(addr.ip()) {
            return Err(
                Box::new(io::Error::new(io::ErrorKind::PermissionDenied, SsrfBlockedMarker)) as BoxErr,
            );
        }
    }

    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn resolver_checks_the_entire_answer() {
    let public = SocketAddr::from(([192, 0, 2, 1], 443));
    let private = SocketAddr::from(([192, 0, 2, 2], 443));
    // Model both classifications using documentation addresses.
    let resolver = SafeDnsResolver {
        connect_timeout: Duration::from_secs(1),
    };
    let resolve = |answers: Vec<SocketAddr>| {
        resolver.resolve_with(async move { Ok(answers.into_iter()) }, |ip| {
            ip == IpAddr::from([192, 0, 2, 1])
        })
    };
    assert!(resolve(vec![public]).await.is_ok());
    assert!(resolve(vec![public, private]).await.is_err());
    assert!(resolve(vec![private, public]).await.is_err());
}
