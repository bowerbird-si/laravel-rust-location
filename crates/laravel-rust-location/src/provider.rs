//! Service provider for `laravel-rust-location`.
//!
//! Corresponds to PHP's `Stevebauman\Location\LocationServiceProvider`.

use laravel::config::{Config, Env, app::Environment};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::command::UpdateCommand;
use crate::config::LocationConfig;
use crate::service::Location;

/// Registers [`LocationConfig`], the [`Location`] singleton, and the `location:update` console
/// command (PHP: `LocationServiceProvider`).
///
/// ```
/// use laravel::Application;
/// use laravel_rust_location::LocationServiceProvider;
///
/// let _builder = Application::configure().with_providers(|providers| {
///     providers.add(LocationServiceProvider::new());
/// });
/// ```
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct LocationServiceProvider;

impl LocationServiceProvider {
    /// Creates a new [`LocationServiceProvider`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl ServiceProvider for LocationServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let base_path = config.app.base_path.clone();
        let location_cfg = LocationConfig::from_env(env, Some(&base_path));
        config.set(location_cfg);
    }

    fn register(&self, app: &mut Registrar) {
        app.singleton(|app: Container| async move {
            let cfg = app.config().section::<LocationConfig>().clone();
            let is_testing = matches!(app.config().app.env, Environment::Testing);
            if !is_testing {
                for driver in cfg.custom_drivers.values() {
                    if driver.is_fake() {
                        return Err(laravel::abort_with(
                            500,
                            "a location test fake requires APP_ENV=testing",
                        ));
                    }
                }
            }
            if let Some(disk_name) = cfg.maxmind.storage_disk.as_deref().filter(|d| !d.is_empty())
                && cfg.maxmind.custom_storage_disk.is_none()
                && !app.config().filesystems.disks.contains_key(disk_name)
            {
                return Err(laravel::abort_with(
                    500,
                    format!("MaxMind storage disk `{disk_name}` is not configured"),
                ));
            }
            let location =
                Location::from_config(cfg).map_err(|err| laravel::abort_with(500, err.to_string()))?;
            if !is_testing && location.manager().contains_fake() {
                return Err(laravel::abort_with(
                    500,
                    "a location test fake requires APP_ENV=testing",
                ));
            }
            Ok(location)
        });

        app.commands().add::<UpdateCommand>();
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        app.resolve::<Location>().await?;
        Ok(())
    }
}
