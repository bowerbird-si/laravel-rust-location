//! In-memory testing fake for IP geolocation lookups.
//!
//! Corresponds to PHP's `Stevebauman\Location\Testing\LocationFake`.

use std::sync::{Arc, Mutex};

use futures_util::future::BoxFuture;

use crate::drivers::Driver;
use crate::error::LocationError;
use crate::http_client::LookupContext;
use crate::manager::LocationManager;
use crate::position::Position;
use crate::request::LocationRequest;

/// Maps an IP address or wildcard pattern (`"192.0.2.*"`, `"2001:db8:*"`) to a [`Position`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeRule {
    /// Exact IP address or `*`-wildcard pattern.
    pub pattern: String,
    /// Canned position returned when the pattern matches.
    pub position: Position,
}

impl FakeRule {
    /// Creates a [`FakeRule`].
    #[must_use]
    pub fn new(pattern: impl Into<String>, position: Position) -> Self {
        Self {
            pattern: pattern.into(),
            position,
        }
    }
}

#[derive(Debug)]
struct FakeInner {
    rules: Vec<FakeRule>,
    manager: Option<LocationManager>,
    lookups: Mutex<Vec<String>>,
}

/// Concurrent-safe testing fake matching PHP's `LocationFake`.
///
/// Supports exact IP matching, wildcard `*` matching (IPv4 and IPv6), lookup recording,
/// forwarding `drivers()` to an optional [`LocationManager`], and adapting into a [`Driver`]
/// via [`Self::as_driver`].
#[derive(Debug, Clone)]
pub struct LocationFake {
    inner: Arc<FakeInner>,
}

impl LocationFake {
    /// Builds a [`LocationFake`] from pattern/position pairs, sorting exact patterns before
    /// wildcard patterns (then lexically). Use [`Self::ordered`] to preserve exact insertion order.
    #[must_use]
    pub fn new<I, K>(responses: I) -> Self
    where
        I: IntoIterator<Item = (K, Position)>,
        K: Into<String>,
    {
        let mut rules: Vec<FakeRule> = responses
            .into_iter()
            .map(|(pattern, position)| FakeRule {
                pattern: pattern.into(),
                position,
            })
            .collect();
        rules.sort_by(|a, b| {
            let left_wc = a.pattern.contains('*');
            let right_wc = b.pattern.contains('*');
            left_wc.cmp(&right_wc).then_with(|| a.pattern.cmp(&b.pattern))
        });
        Self::ordered(rules)
    }

    /// Builds a [`LocationFake`] that evaluates `rules` in exact insertion order, matching PHP.
    #[must_use]
    pub fn ordered(rules: Vec<FakeRule>) -> Self {
        Self {
            inner: Arc::new(FakeInner {
                rules,
                manager: None,
                lookups: Mutex::new(Vec::new()),
            }),
        }
    }

    /// Attaches an underlying [`LocationManager`] so [`Self::drivers`] forwards to it
    /// (PHP: `LocationFake::__call`).
    #[must_use]
    pub fn with_manager(self, manager: LocationManager) -> Self {
        Self {
            inner: Arc::new(FakeInner {
                rules: self.inner.rules.clone(),
                manager: Some(manager),
                lookups: Mutex::new(self.lookups()),
            }),
        }
    }

    /// Resolves `ip` against the configured fake rules (PHP: `LocationFake::get`).
    ///
    /// Empty or `None` IPs default to `"127.0.0.1"`. Every call is recorded in [`Self::lookups`],
    /// including unmatched requests.
    #[must_use]
    pub fn get(&self, ip: Option<&str>) -> Option<Position> {
        let req = match ip {
            Some(addr) if !addr.is_empty() => LocationRequest::for_ip(addr),
            _ => LocationRequest::new(),
        };
        self.lookup(&req)
    }

    /// Resolves `req` against the configured fake rules.
    #[must_use]
    pub fn lookup(&self, req: &LocationRequest) -> Option<Position> {
        let ip = req
            .ip
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("127.0.0.1")
            .to_owned();
        if let Ok(mut guard) = self.inner.lookups.lock() {
            guard.push(ip.clone());
        }
        for rule in &self.inner.rules {
            if matches_wildcard(&rule.pattern, &ip) {
                let mut pos = rule.position.clone();
                pos.ip = Some(ip);
                return Some(pos);
            }
        }
        None
    }

    /// Forwards to the attached [`LocationManager::drivers`], or returns an empty `Vec` if none
    /// was attached (PHP: `LocationFake::__call` forwarding `drivers()`).
    #[must_use]
    pub fn drivers(&self) -> Vec<Arc<dyn Driver>> {
        self.inner
            .manager
            .as_ref()
            .map(LocationManager::drivers)
            .unwrap_or_default()
    }

    /// Returns a snapshot of every IP passed to this fake in call order.
    #[must_use]
    pub fn lookups(&self) -> Vec<String> {
        self.inner
            .lookups
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// Clears recorded lookups while keeping all configured rules.
    pub fn reset(&self) {
        if let Ok(mut guard) = self.inner.lookups.lock() {
            guard.clear();
        }
    }

    /// Adapts this fake as a [`Driver`] (with `Driver::is_fake() == true`) for use in a
    /// [`LocationManager`] driver chain.
    #[must_use]
    pub fn as_driver(&self) -> Arc<dyn Driver> {
        Arc::new(FakeDriver { fake: self.clone() })
    }
}

#[derive(Debug, Clone)]
struct FakeDriver {
    fake: LocationFake,
}

impl Driver for FakeDriver {
    fn name(&self) -> &str {
        "fake"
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
            Ok(self.fake.lookup(req))
        })
    }

    fn is_fake(&self) -> bool {
        true
    }
}

/// Matches a `*`-wildcard pattern against `value` (PHP: `Str::is`).
pub(crate) fn matches_wildcard(pattern: &str, value: &str) -> bool {
    let Some((prefix, mut rest)) = pattern.split_once('*') else {
        return pattern == value;
    };
    let Some(mut remaining) = value.strip_prefix(prefix) else {
        return false;
    };
    loop {
        if let Some((segment, next)) = rest.split_once('*') {
            let Some(idx) = remaining.find(segment) else {
                return false;
            };
            remaining = &remaining[idx + segment.len()..];
            rest = next;
        } else {
            return remaining.ends_with(rest);
        }
    }
}
