//! Request context passed to geolocation drivers.
//!
//! Corresponds to PHP's `Stevebauman\Location\Request`.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use http::HeaderMap;
use http::header::{HeaderName, HeaderValue};

use crate::http_client::validate_ip;

/// Carries the explicit client IP, HTTP headers, direct peer address, and proxy trust flag for a
/// lookup (PHP: `Stevebauman\Location\Request`).
///
/// Neither `LocationRequest` nor any built-in driver parses `X-Forwarded-For`, `Forwarded`,
/// `X-Real-IP`, or `CF-Connecting-IP`. Populate [`Self::ip`] from your framework's trusted-proxy
/// IP resolver (for example `request.ip()` in Laravel for Rust) and [`Self::peer_addr`] from the
/// direct socket peer.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct LocationRequest {
    /// Explicit or framework-resolved client IP address to geolocate.
    pub ip: Option<String>,
    /// HTTP headers associated with the incoming request (used by the Cloudflare driver).
    pub headers: HeaderMap,
    /// Direct TCP peer address (`"192.0.2.5:443"` or `"192.0.2.5"`), used for trusted-proxy checks.
    pub peer_addr: Option<String>,
    /// Explicit opt-in indicating that a trusted upstream proxy already verified the request headers.
    /// Defaults to `false`.
    pub trusted_proxy: bool,
}

impl fmt::Debug for LocationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocationRequest")
            .field("ip", &self.ip)
            .field("header_count", &self.headers.len())
            .field("peer_addr", &self.peer_addr)
            .field("trusted_proxy", &self.trusted_proxy)
            .finish()
    }
}

impl LocationRequest {
    /// Creates an empty [`LocationRequest`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`LocationRequest`] targeting an explicit IP string.
    #[must_use]
    pub fn for_ip(ip: impl Into<String>) -> Self {
        let ip = ip.into();
        Self {
            ip: (!ip.is_empty()).then_some(ip),
            ..Self::default()
        }
    }

    /// Builds a [`LocationRequest`] from an HTTP header map, optional direct peer address, and
    /// optional framework-resolved client IP.
    ///
    /// When `client_ip` is `None` or empty, falls back only to the direct peer IP parsed from
    /// `peer_addr` (never to `X-Forwarded-For` or other client-supplied headers).
    #[must_use]
    pub fn from_parts(client_ip: Option<String>, peer_addr: Option<SocketAddr>, headers: HeaderMap) -> Self {
        let peer_str = peer_addr.map(|addr| addr.to_string());
        let resolved_ip = client_ip
            .filter(|ip| !ip.is_empty())
            .or_else(|| peer_addr.map(|addr| addr.ip().to_canonical().to_string()));
        Self {
            ip: resolved_ip,
            headers,
            peer_addr: peer_str,
            trusted_proxy: false,
        }
    }

    /// Sets the target IP address.
    #[must_use]
    pub fn with_ip(mut self, ip: impl Into<String>) -> Self {
        let ip = ip.into();
        self.ip = (!ip.is_empty()).then_some(ip);
        self
    }

    /// Sets the direct peer address string (for example `"192.0.2.5:443"` or `"192.0.2.5"`).
    #[must_use]
    pub fn with_peer_addr(mut self, peer_addr: impl Into<String>) -> Self {
        let peer = peer_addr.into();
        self.peer_addr = (!peer.is_empty()).then_some(peer);
        self
    }

    /// Sets the direct peer IP address.
    #[must_use]
    pub fn with_peer_ip(mut self, peer_ip: IpAddr) -> Self {
        self.peer_addr = Some(peer_ip.to_canonical().to_string());
        self
    }

    /// Replaces the request header map.
    #[must_use]
    pub fn with_headers(mut self, headers: HeaderMap) -> Self {
        self.headers = headers;
        self
    }

    /// Appends a single HTTP header to the request (preserving multiple values if appended twice).
    #[must_use]
    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.append(name, value);
        self
    }

    /// Explicitly marks whether the request arrived through a verified trusted proxy.
    #[must_use]
    pub const fn with_trusted_proxy(mut self, trusted: bool) -> Self {
        self.trusted_proxy = trusted;
        self
    }

    /// Returns the direct peer IP parsed from [`Self::peer_addr`], if valid.
    #[must_use]
    pub fn peer_ip(&self) -> Option<IpAddr> {
        self.peer_addr.as_deref().and_then(parse_peer_ip)
    }
}

/// Parses a direct peer address (`"192.0.2.5:443"`, `"[2001:db8::1]:443"`, or bare IP literal)
/// into a canonical [`IpAddr`].
#[must_use]
pub(crate) fn parse_peer_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Some(sock.ip().to_canonical());
    }
    validate_ip(trimmed).ok().map(|ip| ip.to_canonical())
}
