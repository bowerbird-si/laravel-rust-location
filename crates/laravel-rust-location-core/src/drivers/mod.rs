//! Built-in geolocation drivers and the [`Driver`] / [`Updatable`] traits.
//!
//! Corresponds to PHP's `Stevebauman\Location\Drivers\*` classes.

pub mod cloudflare;
pub mod http;
pub mod maxmind;

use futures_util::future::BoxFuture;

use crate::error::LocationError;
use crate::http_client::LookupContext;
use crate::position::Position;
use crate::request::LocationRequest;

/// Resolves a [`LocationRequest`] into a [`Position`] (PHP: `Stevebauman\Location\Drivers\Driver`).
pub trait Driver: Send + Sync {
    /// Returns the configuration name of this driver (for example `"ip_api"` or `"maxmind"`).
    fn name(&self) -> &str;

    /// Performs a geolocation lookup within `ctx`.
    ///
    /// Returning `Ok(None)` or `Err(_)` causes [`crate::LocationManager`] to continue to the
    /// next fallback driver while budget remains.
    fn lookup<'a>(
        &'a self,
        ctx: &'a LookupContext,
        req: &'a LocationRequest,
    ) -> BoxFuture<'a, Result<Option<Position>, LocationError>>;

    /// Returns a reference to [`Updatable`] when this driver supports `location:update`.
    fn as_updatable(&self) -> Option<&dyn Updatable> {
        None
    }

    /// Returns `true` when this driver is backed by a testing fake.
    ///
    /// Framework adapters inspect this flag to refuse testing fakes outside `APP_ENV=testing`.
    fn is_fake(&self) -> bool {
        false
    }
}

/// Optional update capability for drivers with local data files (PHP: `Drivers\Updatable`).
pub trait Updatable: Send + Sync {
    /// Downloads, validates, and installs updated driver data.
    fn update(&self) -> BoxFuture<'_, Result<(), LocationError>>;
}
