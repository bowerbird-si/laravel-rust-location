//! Console command `location:update` (PHP: `Stevebauman\Location\Commands\Update`).

use laravel::console::{Console, clap};
use laravel::container::Inject;
use laravel_rust_location_core::UpdateStatus;

use crate::service::Location;

/// Updates all configured [`laravel_rust_location_core::Updatable`] drivers (for example,
/// downloading and verifying the local MaxMind `.mmdb` database).
///
/// Registered automatically by [`crate::LocationServiceProvider`] under `location:update`.
#[derive(Debug, clap::Parser)]
#[command(name = "location:update", about = "Update the configured drivers.")]
pub struct UpdateCommand;

#[laravel::console::command]
impl UpdateCommand {
    async fn handle(self, console: &mut Console, location: Inject<Location>) -> laravel::Result<()> {
        location
            .update(|driver_name, status| match status {
                UpdateStatus::Updating => {
                    console.line(format!("Updating driver [{driver_name}]..."));
                }
                UpdateStatus::Updated => {
                    console.line(format!("Successfully updated driver [{driver_name}]."));
                }
                UpdateStatus::Failed | _ => {}
            })
            .await
            .map_err(|err| laravel::abort_with(500, err.to_string()))?;

        console.line("All configured drivers have been updated.");
        Ok(())
    }
}
