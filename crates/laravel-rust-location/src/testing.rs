//! Application testing fake helpers (`APP_ENV=testing` only).
//!
//! Corresponds to PHP's `Location::fake($responses)`.

use laravel::config::app::Environment;
use laravel_rust_location_core::{FakeRule, LocationFake, Position};

use crate::service::Location;

/// Handle to the active [`LocationFake`] installed on the current application's [`Location`]
/// service.
///
/// Bound to the generation that installed it so stale handles cannot inspect or reset a newer
/// fake after [`restore`] or a subsequent [`fake`] call.
#[derive(Debug, Clone)]
pub struct LocationFakeHandle {
    service: Location,
    generation: u64,
}

impl LocationFakeHandle {
    /// Returns the IPs looked up through this fake in call order, or empty if superseded/restored.
    #[must_use]
    pub fn lookups(&self) -> Vec<String> {
        self.service
            .fake_for_generation(self.generation)
            .map(|f| f.lookups())
            .unwrap_or_default()
    }

    /// Clears recorded lookups while keeping all configured responses.
    pub fn reset(&self) {
        if let Some(f) = self.service.fake_for_generation(self.generation) {
            f.reset();
        }
    }

    /// Panics unless `ip` was looked up at least once through this fake.
    #[track_caller]
    pub fn assert_looked_up(&self, ip: &str) -> &Self {
        let recorded = self.lookups();
        assert!(
            recorded.iter().any(|seen| seen == ip),
            "expected IP `{ip}` to be looked up, recorded: {recorded:?}"
        );
        self
    }

    /// Panics if `ip` was looked up through this fake.
    #[track_caller]
    pub fn assert_not_looked_up(&self, ip: &str) -> &Self {
        let recorded = self.lookups();
        assert!(
            !recorded.iter().any(|seen| seen == ip),
            "expected IP `{ip}` not to be looked up, recorded: {recorded:?}"
        );
        self
    }

    /// Panics unless the fake handled exactly `count` lookups.
    #[track_caller]
    pub fn assert_lookup_count(&self, count: usize) -> &Self {
        let recorded = self.lookups();
        assert_eq!(
            recorded.len(),
            count,
            "expected {count} location lookup(s), got {}: {recorded:?}",
            recorded.len()
        );
        self
    }
}

/// Installs an in-memory fake on the active application's [`Location`] service
/// (PHP: `Location::fake($responses)`).
///
/// Rules are evaluated in exact insertion order (first matching rule wins), matching PHP's
/// `LocationFake`. Supports exact IPs and `*` wildcards (`"192.0.2.*"`, `"2001:db8:*"`).
///
/// Refuses outside `APP_ENV=testing` so test fakes cannot accidentally override production
/// geolocation.
///
/// # Errors
///
/// Returns an error if `APP_ENV` is not `testing` or [`Location`] is not registered.
pub async fn fake<I, K>(responses: I) -> laravel::Result<LocationFakeHandle>
where
    I: IntoIterator<Item = (K, Position)>,
    K: Into<String>,
{
    install_fake(LocationFake::new(responses)).await
}

/// Installs an ordered [`LocationFake`] on the active application's [`Location`] service.
///
/// # Errors
///
/// Returns an error if `APP_ENV` is not `testing` or [`Location`] is not registered.
pub async fn fake_ordered(rules: Vec<FakeRule>) -> laravel::Result<LocationFakeHandle> {
    install_fake(LocationFake::ordered(rules)).await
}

async fn install_fake(fake: LocationFake) -> laravel::Result<LocationFakeHandle> {
    let service = (*laravel::resolve::<Location>().await?).clone();
    if !matches!(laravel::config().app.env, Environment::Testing) {
        return Err(laravel::abort_with(
            500,
            "the location fake can only be installed in the testing environment (APP_ENV=testing)",
        ));
    }
    let (generation, _) = service.install_fake(fake);
    Ok(LocationFakeHandle { service, generation })
}

/// Removes any active fake from the current application's [`Location`] service.
///
/// # Errors
///
/// Returns an error if [`Location`] is not registered.
pub async fn restore() -> laravel::Result<()> {
    let service = (*laravel::resolve::<Location>().await?).clone();
    service.clear_fake();
    Ok(())
}
