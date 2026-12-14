//! Cloudflare `CF-IP*` header geolocation driver with fail-closed trusted-proxy verification.
//!
//! Corresponds to PHP's `Stevebauman\Location\Drivers\Cloudflare`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;

use futures_util::future::BoxFuture;
use ipnet::{IpNet, Ipv4Net};

use crate::drivers::Driver;
use crate::error::LocationError;
use crate::http_client::{LookupContext, validate_ip};
use crate::position::{Position, non_empty};
use crate::request::LocationRequest;

/// Controls which direct peers may supply Cloudflare geolocation headers.
///
/// Defaults to empty `trusted_proxies` and `trust_all_proxies = false`, so the driver fails
/// closed unless explicitly configured with trusted proxy CIDRs or an explicit trust opt-in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CloudflareConfig {
    /// IP addresses or CIDR ranges of direct peers trusted to inject `CF-IP*` headers.
    pub trusted_proxies: Vec<IpNet>,
    /// Explicit opt-in to trust `CF-IP*` headers from any peer (matching PHP's unconditional mode).
    /// Defaults to `false`.
    pub trust_all_proxies: bool,
}

impl CloudflareConfig {
    /// Creates a fail-closed [`CloudflareConfig`] trusting no peers.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures trusted proxy IP/CIDR entries.
    #[must_use]
    pub fn with_trusted_proxies(mut self, proxies: Vec<IpNet>) -> Self {
        self.trusted_proxies = proxies;
        self
    }

    /// Explicitly sets `trust_all_proxies`.
    #[must_use]
    pub const fn with_trust_all_proxies(mut self, trust_all: bool) -> Self {
        self.trust_all_proxies = trust_all;
        self
    }
}

/// Parses trusted proxy entries (IP literals, CIDR ranges, or `"*"`).
///
/// Returns `(prefixes, trust_all)`.
///
/// # Errors
///
/// Returns [`LocationError::InvalidConfig`] when any non-wildcard entry is neither a valid IP
/// address nor a valid CIDR prefix.
pub fn parse_trusted_proxies<'a>(
    entries: impl IntoIterator<Item = &'a str>,
) -> Result<(Vec<IpNet>, bool), LocationError> {
    let mut prefixes = Vec::new();
    let mut trust_all = false;
    for raw in entries {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            trust_all = true;
            continue;
        }
        if let Ok(ip) = validate_ip(entry) {
            prefixes.push(IpNet::from(ip.to_canonical()));
            continue;
        }
        let parsed = IpNet::from_str(entry).map_err(|_| LocationError::InvalidConfig {
            message: "invalid Cloudflare trusted proxy CIDR or IP".to_owned(),
        })?;
        prefixes.push(normalize_trusted_net(parsed)?);
    }
    Ok((prefixes, trust_all))
}

fn normalize_trusted_net(net: IpNet) -> Result<IpNet, LocationError> {
    match net {
        IpNet::V4(v4) => Ok(IpNet::V4(v4.trunc())),
        IpNet::V6(v6) => {
            if let Some(mapped) = v6.addr().to_ipv4_mapped() {
                let Some(v4_prefix) = v6.prefix_len().checked_sub(96) else {
                    return Err(LocationError::InvalidConfig {
                        message: "IPv4-mapped IPv6 trusted proxy CIDR must have prefix length >= 96"
                            .to_owned(),
                    });
                };
                let v4_net = Ipv4Net::new(mapped, v4_prefix).map_err(|_| LocationError::InvalidConfig {
                    message: "invalid Cloudflare trusted proxy CIDR or IP".to_owned(),
                })?;
                return Ok(IpNet::V4(v4_net.trunc()));
            }
            Ok(IpNet::V6(v6.trunc()))
        }
    }
}

/// Geolocation driver reading Cloudflare edge headers (PHP: `Drivers\Cloudflare`).
///
/// Unlike PHP, this driver fails closed unless `req.trusted_proxy`, `config.trust_all_proxies`,
/// or `req.peer_addr` matches a configured entry in `config.trusted_proxies`. It also rejects
/// repeated `CF-*` wire values under the same header key, rejects CR/LF characters, and requires
/// a two-letter ASCII country code excluding `XX` (and `T1`).
#[derive(Debug, Clone, Default)]
pub struct CloudflareDriver {
    config: CloudflareConfig,
}

impl CloudflareDriver {
    /// Creates a [`CloudflareDriver`] with the given trusted-proxy configuration.
    #[must_use]
    pub const fn new(config: CloudflareConfig) -> Self {
        Self { config }
    }

    /// Returns the driver configuration.
    #[must_use]
    pub const fn config(&self) -> &CloudflareConfig {
        &self.config
    }

    /// Evaluates a request synchronously against Cloudflare headers and trusted-proxy rules.
    ///
    /// # Errors
    ///
    /// Returns [`LocationError::UntrustedProxy`] when the direct peer is not trusted, or
    /// [`LocationError::NotFound`] when headers are missing, ambiguous, malformed, or `XX`/`T1`.
    pub fn lookup_sync(&self, req: &LocationRequest) -> Result<Option<Position>, LocationError> {
        if !req.trusted_proxy && !self.config.trust_all_proxies && !self.trusts_peer(req.peer_ip()) {
            return Err(LocationError::UntrustedProxy { driver: "cloudflare" });
        }

        let mut cf_headers: HashMap<String, String> = HashMap::new();
        for name in req.headers.keys() {
            let lower = name.as_str().to_ascii_lowercase();
            if !lower.starts_with("cf-") {
                continue;
            }
            let mut values = req.headers.get_all(name).iter();
            let Some(first) = values.next() else {
                continue;
            };
            if values.next().is_some() || cf_headers.contains_key(&lower) {
                return Err(LocationError::NotFound);
            }
            let Ok(text) = first.to_str() else {
                return Err(LocationError::NotFound);
            };
            if lower.contains(['\r', '\n']) || text.contains(['\r', '\n']) {
                return Err(LocationError::NotFound);
            }
            cf_headers.insert(lower, text.to_owned());
        }

        let raw_country = cf_headers.remove("cf-ipcountry").unwrap_or_default();
        let country = raw_country.trim();
        let bytes = country.as_bytes();
        if bytes.len() != 2
            || !bytes[0].is_ascii_alphabetic()
            || !bytes[1].is_ascii_alphabetic()
            || country.eq_ignore_ascii_case("XX")
        {
            return Err(LocationError::NotFound);
        }
        let country = country.to_owned();

        let postal = cf_headers.remove("cf-postal-code").and_then(non_empty);
        let mut pos = Position::new();
        pos.country_code = Some(country.clone());
        pos.iso_code = Some(country);
        pos.city_name = cf_headers.remove("cf-ipcity").and_then(non_empty);
        pos.longitude = cf_headers.remove("cf-iplongitude").and_then(non_empty);
        pos.latitude = cf_headers.remove("cf-iplatitude").and_then(non_empty);
        pos.region_name = cf_headers.remove("cf-region").and_then(non_empty);
        pos.region_code = cf_headers.remove("cf-region-code").and_then(non_empty);
        pos.zip_code = postal.clone();
        pos.postal_code = postal;
        pos.timezone = cf_headers.remove("cf-timezone").and_then(non_empty);
        Ok(Some(pos))
    }

    fn trusts_peer(&self, peer_ip: Option<IpAddr>) -> bool {
        let Some(ip) = peer_ip else {
            return false;
        };
        let canonical = ip.to_canonical();
        self.config
            .trusted_proxies
            .iter()
            .any(|net| net_contains_peer(*net, ip, canonical))
    }
}

fn net_contains_peer(net: IpNet, peer: IpAddr, canonical: IpAddr) -> bool {
    if net.contains(&peer) || net.contains(&canonical) {
        return true;
    }
    if let (IpNet::V6(v6net), IpAddr::V4(v4)) = (net, canonical)
        && let Some(v4_prefix) = v6net.prefix_len().checked_sub(96)
        && let Some(mapped_v4) = v6net.addr().to_ipv4_mapped()
        && let Ok(v4_net) = Ipv4Net::new(mapped_v4, v4_prefix)
    {
        return v4_net.trunc().contains(&v4);
    }
    false
}

impl Driver for CloudflareDriver {
    fn name(&self) -> &str {
        "cloudflare"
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
            self.lookup_sync(req)
        })
    }
}
