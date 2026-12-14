//! Quick-start example: register `LocationServiceProvider` in a Laravel for Rust app and
//! resolve a visitor's location with the framework-free core manager.

use std::time::Duration;

use http::header::{HeaderName, HeaderValue};
use laravel::Application;
use laravel::http::Request;
use laravel_rust_location::{
    CloudflareConfig, CloudflareDriver, LocationManager, LocationRequest, LocationServiceProvider,
    get_for_request, parse_trusted_proxies,
};

async fn country(request: Request) -> laravel::Result<String> {
    let Some(position) = get_for_request(&request).await? else {
        return Ok("Country unavailable".to_owned());
    };
    Ok(position.country_code.unwrap_or_else(|| "Unknown".to_owned()))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Wire LocationServiceProvider into a Laravel for Rust application.
    let _app = Application::configure()
        .with_providers(|providers| {
            providers.add(LocationServiceProvider::new());
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/country", country);
            });
        });

    // 2. Or run the framework-free core manager directly.
    let (prefixes, _) = parse_trusted_proxies(["192.0.2.0/24"])?;
    let manager = LocationManager::builder()
        .driver(CloudflareDriver::new(
            CloudflareConfig::new().with_trusted_proxies(prefixes),
        ))
        .total_timeout(Duration::from_secs(3))
        .build()?;

    let req = LocationRequest::for_ip("192.0.2.10")
        .with_peer_addr("192.0.2.5:443")
        .with_header(
            HeaderName::from_static("cf-ipcountry"),
            HeaderValue::from_static("GB"),
        )
        .with_header(
            HeaderName::from_static("cf-ipcity"),
            HeaderValue::from_static("Exampleford"),
        );

    if let Some(pos) = manager.lookup(req).await {
        println!(
            "{} ({}) via {}",
            pos.city_name.as_deref().unwrap_or("Unknown"),
            pos.country_code.as_deref().unwrap_or("--"),
            pos.driver.as_deref().unwrap_or("unknown"),
        );
    }

    Ok(())
}
