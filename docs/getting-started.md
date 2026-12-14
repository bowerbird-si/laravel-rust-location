# Getting started

Install `laravel-rust-location`, register `LocationServiceProvider`, and resolve a visitor's country in a Laravel for Rust route or with the framework-free core crate.

## Prerequisites

- Rust 1.99 or newer (edition 2024).
- A Laravel for Rust 0.3 application (or any async Rust application if using `laravel-rust-location-core` directly).

## Install

Add the Laravel for Rust adapter crate:

```sh
cargo add --git https://github.com/bowerbird-si/laravel-rust-location laravel-rust-location
```

Or add only the framework-free core crate:

```sh
cargo add --git https://github.com/bowerbird-si/laravel-rust-location laravel-rust-location-core
```

## Wire into Laravel for Rust

Register `LocationServiceProvider` on your `Application::configure()` builder and call `get_for_request(&request)` inside a handler:

```rust
use laravel::Application;
use laravel::http::Request;
use laravel_rust_location::{LocationServiceProvider, get_for_request};

async fn country(request: Request) -> laravel::Result<String> {
    let Some(position) = get_for_request(&request).await? else {
        return Ok("Country unavailable".to_owned());
    };
    Ok(position
        .country_code
        .unwrap_or_else(|| "Unknown".to_owned()))
}

let _builder = Application::configure()
    .with_providers(|providers| {
        providers.add(LocationServiceProvider::new());
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.get("/country", country);
        });
    });
```

`LocationServiceProvider` loads `LocationConfig` from environment variables, registers the `Location` singleton in the container, and adds the `location:update` console command.

## Use the framework-free core crate

You can run `LocationManager` directly in any Tokio service without importing Laravel for Rust:

```rust
use std::time::Duration;

use http::header::{HeaderName, HeaderValue};
use laravel_rust_location_core::{
    CloudflareConfig, CloudflareDriver, LocationManager, LocationRequest, parse_trusted_proxies,
};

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
    );

if let Some(pos) = manager.lookup(req).await {
    println!("{:?}", pos.country_code);
}
```

## Next

- Review all ten built-in providers in [Drivers](drivers.md).
- Configure timeouts, tokens, and fallbacks in [Configuration](configuration.md).
- Set up offline route tests in [Testing](testing.md).
