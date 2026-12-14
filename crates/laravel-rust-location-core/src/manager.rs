//! Geolocation manager orchestrating primary/fallback driver chains, shared deadlines, and updates.
//!
//! Corresponds to PHP's `Stevebauman\Location\LocationManager`.

use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde::{Serialize, Serializer};

use crate::drivers::Driver;
use crate::error::LocationError;
use crate::http_client::LookupContext;
use crate::position::Position;
use crate::request::{LocationRequest, parse_peer_ip};

/// Callback signature for custom request resolution (PHP: `LocationManager::resolveRequestUsing`).
pub type RequestResolver = Arc<dyn Fn() -> LocationRequest + Send + Sync>;

/// Progress state emitted during [`LocationManager::update`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UpdateStatus {
    /// Driver update is starting.
    Updating,
    /// Driver update completed successfully.
    Updated,
    /// Driver update failed.
    Failed,
}

/// Builder for [`LocationManager`].
#[derive(Default)]
pub struct ManagerBuilder {
    primary: Option<Arc<dyn Driver>>,
    fallbacks: Vec<Arc<dyn Driver>>,
    total_timeout: Option<Duration>,
    testing_enabled: bool,
    testing_ip: Option<String>,
    request_resolver: Option<RequestResolver>,
}

impl fmt::Debug for ManagerBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagerBuilder")
            .field("primary", &self.primary.as_ref().map(|d| d.name()))
            .field(
                "fallbacks",
                &self.fallbacks.iter().map(|d| d.name()).collect::<Vec<_>>(),
            )
            .field("total_timeout", &self.total_timeout)
            .field("testing_enabled", &self.testing_enabled)
            .finish()
    }
}

impl ManagerBuilder {
    /// Creates an empty [`ManagerBuilder`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the primary driver (PHP: `config('location.driver')`).
    #[must_use]
    pub fn driver(mut self, driver: impl Driver + 'static) -> Self {
        self.primary = Some(Arc::new(driver));
        self
    }

    /// Sets the primary driver from an [`Arc<dyn Driver>`].
    #[must_use]
    pub fn driver_arc(mut self, driver: Arc<dyn Driver>) -> Self {
        self.primary = Some(driver);
        self
    }

    /// Appends a single fallback driver (PHP: `config('location.fallbacks')`).
    #[must_use]
    pub fn fallback(mut self, driver: impl Driver + 'static) -> Self {
        self.fallbacks.push(Arc::new(driver));
        self
    }

    /// Replaces the ordered list of fallback drivers.
    #[must_use]
    pub fn fallbacks(mut self, drivers: Vec<Arc<dyn Driver>>) -> Self {
        self.fallbacks = drivers;
        self
    }

    /// Sets the total lookup deadline across the entire fallback chain
    /// (PHP: `config('location.total_timeout')`).
    ///
    /// A zero duration skips all drivers immediately.
    #[must_use]
    pub const fn total_timeout(mut self, timeout: Duration) -> Self {
        self.total_timeout = Some(timeout);
        self
    }

    /// Sets an optional total lookup deadline.
    #[must_use]
    pub const fn total_timeout_opt(mut self, timeout: Option<Duration>) -> Self {
        self.total_timeout = timeout;
        self
    }

    /// Configures testing mode (PHP: `config('location.testing')`).
    ///
    /// Defaults to disabled (`false`).
    #[must_use]
    pub fn testing(mut self, enabled: bool, ip: impl Into<String>) -> Self {
        self.testing_enabled = enabled;
        let ip = ip.into();
        self.testing_ip = (!ip.is_empty()).then_some(ip);
        self
    }

    /// Installs a custom request resolver callback (PHP: `LocationManager::resolveRequestUsing`).
    #[must_use]
    pub fn resolve_request_using(
        mut self,
        resolver: impl Fn() -> LocationRequest + Send + Sync + 'static,
    ) -> Self {
        self.request_resolver = Some(Arc::new(resolver));
        self
    }

    /// Builds the [`LocationManager`].
    ///
    /// # Errors
    ///
    /// Returns [`LocationError::DriverNotFound`] when no primary driver was configured.
    pub fn build(self) -> Result<LocationManager, LocationError> {
        let Some(primary) = self.primary else {
            return Err(LocationError::DriverNotFound {
                driver: String::new(),
            });
        };
        Ok(LocationManager {
            inner: Arc::new(ManagerInner {
                primary: RwLock::new(primary),
                fallbacks: self.fallbacks,
                total_timeout: self.total_timeout,
                testing_enabled: self.testing_enabled,
                testing_ip: self.testing_ip,
                resolver: RwLock::new(self.request_resolver),
            }),
        })
    }
}

struct ManagerInner {
    primary: RwLock<Arc<dyn Driver>>,
    fallbacks: Vec<Arc<dyn Driver>>,
    total_timeout: Option<Duration>,
    testing_enabled: bool,
    testing_ip: Option<String>,
    resolver: RwLock<Option<RequestResolver>>,
}

/// Concurrent-safe geolocation manager (PHP: `Stevebauman\Location\LocationManager`).
///
/// Cloning a `LocationManager` shares the underlying driver chain and request resolver.
/// [`fmt::Debug`], [`fmt::Display`], and [`Serialize`] emit only the ordered driver names
/// without exposing any driver credentials.
#[derive(Clone)]
pub struct LocationManager {
    inner: Arc<ManagerInner>,
}

impl LocationManager {
    /// Starts a [`ManagerBuilder`].
    #[must_use]
    pub fn builder() -> ManagerBuilder {
        ManagerBuilder::new()
    }

    /// Replaces the primary driver while preserving configured fallbacks and updating [`Self::drivers`]
    /// (PHP: `LocationManager::setDriver`).
    pub fn set_driver(&self, driver: Arc<dyn Driver>) {
        if let Ok(mut guard) = self.inner.primary.write() {
            *guard = driver;
        }
    }

    /// Replaces the custom request resolver callback (PHP: `LocationManager::resolveRequestUsing`).
    pub fn resolve_request_using(&self, resolver: impl Fn() -> LocationRequest + Send + Sync + 'static) {
        if let Ok(mut guard) = self.inner.resolver.write() {
            *guard = Some(Arc::new(resolver));
        }
    }

    /// Returns the primary driver followed by all fallback drivers in lookup order
    /// (PHP: `LocationManager::drivers`).
    #[must_use]
    pub fn drivers(&self) -> Vec<Arc<dyn Driver>> {
        let mut list = Vec::with_capacity(1 + self.inner.fallbacks.len());
        if let Ok(guard) = self.inner.primary.read() {
            list.push(Arc::clone(&guard));
        }
        list.extend(self.inner.fallbacks.iter().cloned());
        list
    }

    /// Returns the driver names in lookup order.
    #[must_use]
    pub fn driver_names(&self) -> Vec<String> {
        self.drivers().into_iter().map(|d| d.name().to_owned()).collect()
    }

    /// Returns `true` if any configured driver in the chain is backed by a testing fake.
    #[must_use]
    pub fn contains_fake(&self) -> bool {
        self.drivers().iter().any(|d| d.is_fake())
    }

    /// Resolves an explicit IP or obtains the request from the configured resolver
    /// (PHP: `LocationManager::get(?string $ip = null)`).
    ///
    /// Explicit non-empty `ip` takes precedence over `testing_ip`, which takes precedence over the
    /// resolved client IP.
    pub async fn get(&self, ip: Option<&str>) -> Option<Position> {
        let ctx = self.build_context();
        if ctx.is_expired() {
            return None;
        }
        let resolver = self.inner.resolver.read().ok().and_then(|guard| guard.clone());
        let mut req = resolver.map_or_else(LocationRequest::new, |f| f());

        let explicit = ip.filter(|s| !s.is_empty());
        if let Some(explicit_ip) = explicit {
            req.ip = Some(explicit_ip.to_owned());
        } else if self.inner.testing_enabled {
            req.ip = self.inner.testing_ip.clone();
        } else if req.ip.as_deref().unwrap_or("").is_empty() {
            req.ip = req
                .peer_addr
                .as_deref()
                .and_then(parse_peer_ip)
                .map(|addr| addr.to_string());
        }

        self.lookup_with_ctx(&ctx, req).await
    }

    /// Resolves a [`LocationRequest`] across the primary driver and fallbacks
    /// (PHP: `Driver::fallback` chain).
    pub async fn lookup(&self, mut req: LocationRequest) -> Option<Position> {
        let ctx = self.build_context();
        if ctx.is_expired() {
            return None;
        }
        if req.ip.as_deref().unwrap_or("").is_empty() {
            if self.inner.testing_enabled {
                req.ip = self.inner.testing_ip.clone();
            } else {
                req.ip = req
                    .peer_addr
                    .as_deref()
                    .and_then(parse_peer_ip)
                    .map(|addr| addr.to_string());
            }
        }
        self.lookup_with_ctx(&ctx, req).await
    }

    /// Runs `location:update` across all [`crate::Updatable`] drivers in lookup order.
    ///
    /// Emits [`UpdateStatus::Updating`] then [`UpdateStatus::Updated`] or [`UpdateStatus::Failed`],
    /// stopping at the first error.
    ///
    /// # Errors
    ///
    /// Returns the first error encountered while updating a driver.
    pub async fn update(&self, mut on_progress: impl FnMut(&str, UpdateStatus)) -> Result<(), LocationError> {
        for driver in self.drivers() {
            let Some(updatable) = driver.as_updatable() else {
                continue;
            };
            let name = driver.name();
            on_progress(name, UpdateStatus::Updating);
            if let Err(err) = updatable.update().await {
                on_progress(name, UpdateStatus::Failed);
                return Err(err);
            }
            on_progress(name, UpdateStatus::Updated);
        }
        Ok(())
    }

    fn build_context(&self) -> LookupContext {
        match self.inner.total_timeout {
            Some(total) => LookupContext::with_timeout(total),
            None => LookupContext::new(),
        }
    }

    async fn lookup_with_ctx(&self, ctx: &LookupContext, req: LocationRequest) -> Option<Position> {
        for driver in self.drivers() {
            let lookup_result = match ctx.remaining() {
                Some(rem) if rem.is_zero() => break,
                Some(rem) => match tokio::time::timeout(rem, driver.lookup(ctx, &req)).await {
                    Ok(res) => res,
                    Err(_) => break,
                },
                None => driver.lookup(ctx, &req).await,
            };
            if let Ok(Some(mut pos)) = lookup_result
                && !pos.is_empty()
                && !ctx.is_expired()
            {
                pos.ip = req.ip.clone();
                if !driver.is_fake() {
                    pos.driver = Some(driver.name().to_owned());
                }
                return Some(pos);
            }
        }
        None
    }
}

impl fmt::Debug for LocationManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocationManager")
            .field("drivers", &self.driver_names())
            .finish()
    }
}

impl fmt::Display for LocationManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LocationManager{{drivers:{:?}}}", self.driver_names())
    }
}

impl Serialize for LocationManager {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry("drivers", &self.driver_names())?;
        map.end()
    }
}
