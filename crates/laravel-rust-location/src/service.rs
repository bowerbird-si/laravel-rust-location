//! Application-scoped [`Location`] service and top-level lookup helpers.

use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use axum::extract::ConnectInfo;
use laravel::http::Request;
use laravel_rust_location_core::{
    Driver, LocationError, LocationFake, LocationManager, LocationRequest, Position, UpdateStatus,
};

use crate::config::LocationConfig;

struct LocationInner {
    config: LocationConfig,
    manager: LocationManager,
    fake: RwLock<Option<(u64, LocationFake)>>,
    next_generation: AtomicU64,
}

/// Application-scoped geolocation service registered by [`crate::LocationServiceProvider`]
/// (PHP: `Location` facade / `LocationManager` singleton).
///
/// Inject via `Inject<Location>` in route handlers or console commands, or call the top-level
/// helpers [`get`], [`get_for_request`], [`get_for_request_ip`], and [`drivers`].
#[derive(Clone)]
pub struct Location {
    inner: Arc<LocationInner>,
}

impl fmt::Debug for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Location")
            .field("drivers", &self.driver_names())
            .field(
                "fake_active",
                &self.inner.fake.read().ok().is_some_and(|g| g.is_some()),
            )
            .finish()
    }
}

impl Location {
    /// Builds a [`Location`] service from a validated [`LocationConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`LocationError`] if configuration validation or driver construction fails.
    pub fn from_config(config: LocationConfig) -> Result<Self, LocationError> {
        let manager = config.build_manager()?;
        Ok(Self {
            inner: Arc::new(LocationInner {
                config,
                manager,
                fake: RwLock::new(None),
                next_generation: AtomicU64::new(1),
            }),
        })
    }

    /// Returns a reference to the resolved [`LocationConfig`].
    #[must_use]
    pub fn config(&self) -> &LocationConfig {
        &self.inner.config
    }

    /// Returns a reference to the underlying [`LocationManager`].
    #[must_use]
    pub fn manager(&self) -> &LocationManager {
        &self.inner.manager
    }

    /// Resolves an explicit IP address (PHP: `Location::get($ip)`).
    ///
    /// When `ip` is `None` or empty and `testing_enabled` is true, uses `testing_ip`.
    /// In HTTP route handlers, prefer [`Self::get_for_request`] so the framework's
    /// trusted-proxy client IP and request headers are forwarded.
    pub async fn get(&self, ip: Option<&str>) -> Option<Position> {
        let effective = ip.filter(|s| !s.is_empty()).or_else(|| {
            if self.inner.config.testing_enabled {
                self.inner.config.testing_ip.as_deref()
            } else {
                None
            }
        });
        if let Some(fake) = self.active_fake() {
            return fake.get(effective);
        }
        self.inner.manager.get(effective).await
    }

    /// Resolves the geolocation for the current HTTP request (PHP: `Location::get()`).
    ///
    /// Reads the client IP strictly from `request.ip()` (honoring Laravel for Rust's
    /// `MiddlewareConfig::trust_proxies`) and forwards the direct socket peer
    /// (`ConnectInfo<SocketAddr>`) and headers for drivers such as `cloudflare`.
    pub async fn get_for_request(&self, request: &Request) -> Option<Position> {
        self.get_for_request_ip(request, None).await
    }

    /// Resolves an explicit IP while forwarding `request`'s headers and direct peer address.
    ///
    /// When `ip` is `None` or empty, uses `testing_ip` if testing mode is enabled, or
    /// `request.ip()` otherwise. Note that when an explicit `ip` is supplied alongside a
    /// Cloudflare-fronted request, the request's `CF-IP*` headers still describe the HTTP
    /// visitor; call [`Self::get`] instead for a pure IP lookup without request headers.
    pub async fn get_for_request_ip(&self, request: &Request, ip: Option<&str>) -> Option<Position> {
        let resolved_ip = match ip.filter(|s| !s.is_empty()) {
            Some(explicit) => explicit.to_owned(),
            None if self.inner.config.testing_enabled => self
                .inner
                .config
                .testing_ip
                .clone()
                .unwrap_or_else(|| request.ip().to_string()),
            None => request.ip().to_string(),
        };

        let peer_addr = request.extension::<ConnectInfo<SocketAddr>>().map(|info| info.0);
        let mut loc_req =
            LocationRequest::from_parts(Some(resolved_ip), peer_addr, request.headers().clone());
        // Keep `peer_addr` strictly from `ConnectInfo` so untrusted clients cannot spoof it.
        if peer_addr.is_none() {
            loc_req.peer_addr = None;
        }
        self.lookup(loc_req).await
    }

    /// Resolves a pre-built [`LocationRequest`].
    pub async fn lookup(&self, req: LocationRequest) -> Option<Position> {
        if let Some(fake) = self.active_fake() {
            return fake.lookup(&req);
        }
        self.inner.manager.lookup(req).await
    }

    /// Returns the ordered primary and fallback drivers (PHP: `Location::drivers()`).
    #[must_use]
    pub fn drivers(&self) -> Vec<Arc<dyn Driver>> {
        if let Some(fake) = self.active_fake() {
            return fake.drivers();
        }
        self.inner.manager.drivers()
    }

    /// Returns the driver names in lookup order.
    #[must_use]
    pub fn driver_names(&self) -> Vec<String> {
        self.drivers().into_iter().map(|d| d.name().to_owned()).collect()
    }

    /// Replaces the primary driver while preserving configured fallbacks
    /// (PHP: `Location::setDriver($driver)`).
    pub fn set_driver(&self, driver: Arc<dyn Driver>) {
        self.inner.manager.set_driver(driver);
    }

    /// Runs `location:update` across all updatable drivers in lookup order.
    ///
    /// # Errors
    ///
    /// Returns the first error encountered while updating a driver.
    pub async fn update(&self, on_progress: impl FnMut(&str, UpdateStatus)) -> Result<(), LocationError> {
        self.inner.manager.update(on_progress).await
    }

    pub(crate) fn install_fake(&self, fake: LocationFake) -> (u64, LocationFake) {
        let attached = fake.with_manager(self.inner.manager.clone());
        let generation = self.inner.next_generation.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut guard) = self.inner.fake.write() {
            *guard = Some((generation, attached.clone()));
        }
        (generation, attached)
    }

    pub(crate) fn clear_fake(&self) {
        if let Ok(mut guard) = self.inner.fake.write() {
            *guard = None;
        }
    }

    pub(crate) fn fake_for_generation(&self, generation: u64) -> Option<LocationFake> {
        self.inner.fake.read().ok().and_then(|g| {
            g.as_ref()
                .filter(|(gen_id, _)| *gen_id == generation)
                .map(|(_, f)| f.clone())
        })
    }

    fn active_fake(&self) -> Option<LocationFake> {
        self.inner
            .fake
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|(_, f)| f.clone()))
    }
}

/// Resolves an explicit IP using the active application's [`Location`] service
/// (PHP: `Location::get($ip)`).
///
/// # Errors
///
/// Returns an error if [`Location`] is not registered in the active application container.
pub async fn get(ip: Option<&str>) -> laravel::Result<Option<Position>> {
    let svc = laravel::resolve::<Location>().await?;
    Ok(svc.get(ip).await)
}

/// Resolves the geolocation for `request` using the active application's [`Location`] service
/// (PHP: `Location::get()`).
///
/// # Errors
///
/// Returns an error if [`Location`] is not registered in the active application container.
pub async fn get_for_request(request: &Request) -> laravel::Result<Option<Position>> {
    let svc = laravel::resolve::<Location>().await?;
    Ok(svc.get_for_request(request).await)
}

/// Resolves an explicit IP alongside `request`'s headers and direct peer using the active
/// application's [`Location`] service.
///
/// # Errors
///
/// Returns an error if [`Location`] is not registered in the active application container.
pub async fn get_for_request_ip(request: &Request, ip: Option<&str>) -> laravel::Result<Option<Position>> {
    let svc = laravel::resolve::<Location>().await?;
    Ok(svc.get_for_request_ip(request, ip).await)
}

/// Returns the ordered drivers registered on the active application's [`Location`] service
/// (PHP: `Location::drivers()`).
///
/// # Errors
///
/// Returns an error if [`Location`] is not registered in the active application container.
pub async fn drivers() -> laravel::Result<Vec<Arc<dyn Driver>>> {
    let svc = laravel::resolve::<Location>().await?;
    Ok(svc.drivers())
}
