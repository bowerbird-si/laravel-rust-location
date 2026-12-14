# Cookbook

Follow complete, compile-checked recipes for Cloudflare behind trusted proxies, local MaxMind with shared storage, custom drivers, and fixed-budget fallback chains.

## Cloudflare headers behind trusted proxies

**Goal:** Resolve visitor countries from Cloudflare `CF-IP*` headers with zero external HTTP latency when the request arrives from your Cloudflare/edge proxy CIDR, and fall back safely for direct or untrusted peers.

**Setup:** Configure both `MiddlewareConfig::trust_proxies` (for `X-Forwarded-For` client IP resolution) and `LOCATION_CLOUDFLARE_TRUSTED_PROXIES` (for `CF-IP*` header trust).

```rust
use std::net::{IpAddr, Ipv4Addr};

use laravel::Application;
use laravel::config::Env;
use laravel::http::Request;
use laravel::testing::MakesHttpRequests;
use laravel_rust_location::{LocationServiceProvider, get_for_request};

let app = Application::configure()
    .replace_env(Env::from_iter([
        ("APP_ENV", "testing"),
        ("APP_KEY", "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
        ("LOCATION_DRIVER", "cloudflare"),
        ("LOCATION_FALLBACKS", "none"),
        ("LOCATION_CLOUDFLARE_TRUSTED_PROXIES", "192.0.2.0/24"),
    ]))
    .with_providers(|providers| {
        providers.add(LocationServiceProvider::new());
    })
    .with_middleware(|middleware, _| {
        middleware.trust_proxies(["192.0.2.0/24"]);
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.get("/edge", |req: Request| async move {
                let pos = get_for_request(&req).await?;
                Ok::<_, laravel::Error>(
                    pos.and_then(|p| p.country_code)
                        .unwrap_or_else(|| "untrusted".to_owned()),
                )
            });
        });
    })
    .create();

// Trusted edge peer: headers are accepted.
app.get("/edge")
    .with_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))
    .header("CF-IPCountry", "GB")
    .await
    .assert_ok()
    .assert_see("GB");

// Untrusted direct client spoofing CF-IPCountry: rejected.
app.get("/edge")
    .with_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 25)))
    .header("CF-IPCountry", "GB")
    .await
    .assert_ok()
    .assert_see("untrusted");
```

**How it works and pitfalls:** `Location::get_for_request` reads the client IP from `request.ip()` and the direct socket peer from `ConnectInfo<SocketAddr>`. Always verify that your edge proxy strips or overwrites client-supplied `CF-IP*` headers before forwarding requests.

## Shared MaxMind database across instances

**Goal:** Run `location:update` on one worker or cron job, publish the validated `.mmdb` to a Laravel storage disk, and let web instances refresh their local cache automatically after `MAXMIND_STORAGE_TTL`.

**Setup:** Register a named filesystem disk (local shared mount or S3) and set `MAXMIND_STORAGE_DISK`, `MAXMIND_STORAGE_PATH`, and `MAXMIND_STORAGE_TTL`.

```rust
use laravel::Application;
use laravel::config::Env;
use laravel::config::filesystems::LocalDisk;
use laravel_rust_location::LocationServiceProvider;

let shared_dir = tempfile::tempdir()?;
let local_path = shared_dir.path().join("cache/GeoLite2-City.mmdb");

let _app = Application::configure()
    .replace_env(Env::from_iter([
        ("LOCATION_DRIVER", "maxmind"),
        ("LOCATION_FALLBACKS", "none"),
        ("MAXMIND_LOCAL_PATH", local_path.to_str().unwrap_or_default()),
        ("MAXMIND_STORAGE_DISK", "geo_shared"),
        ("MAXMIND_STORAGE_PATH", "maxmind/GeoLite2-City.mmdb"),
        ("MAXMIND_STORAGE_TTL", "1h"),
    ]))
    .with_providers(|providers| {
        providers.add(LocationServiceProvider::new());
    })
    .with_config(move |config, _| {
        config
            .filesystems
            .add_disk("geo_shared", LocalDisk::new(shared_dir.path()));
    })
    .create();
```

**How it works and pitfalls:** `LocalMaxMindDatabase` verifies candidate `.mmdb` files with `maxminddb::Reader::verify()` and checks `database_type` against `MAXMIND_LOCAL_TYPE` before atomically replacing `MAXMIND_LOCAL_PATH` under an exclusive `.lock` file. If the shared disk is temporarily unreachable, existing instances keep serving from their last verified local `.mmdb`.

## Custom driver

**Goal:** Add an internal or custom geolocation driver and plug it into `LocationConfig` as primary or fallback.

**Setup:** Implement `laravel_rust_location::Driver` and call `config.register_driver(...)` inside `with_config`.

```rust
use std::sync::Arc;

use futures_util::future::BoxFuture;
use laravel::Application;
use laravel::config::Env;
use laravel_rust_location::{
    Driver, LocationConfig, LocationError, LocationRequest, LocationServiceProvider,
    LookupContext, Position, get,
};

struct InternalOfficeDriver;

impl Driver for InternalOfficeDriver {
    fn name(&self) -> &str {
        "internal_office"
    }

    fn lookup<'a>(
        &'a self,
        _ctx: &'a LookupContext,
        req: &'a LocationRequest,
    ) -> BoxFuture<'a, Result<Option<Position>, LocationError>> {
        let ip = req.ip.clone();
        Box::pin(async move {
            if ip.as_deref() == Some("198.51.100.10") {
                return Ok(Some(
                    Position::new()
                        .with_country_code("NL")
                        .with_city_name("Exampleburg"),
                ));
            }
            Ok(None)
        })
    }
}

let app = Application::configure()
    .replace_env(Env::from_iter([
        ("APP_ENV", "testing"),
        ("LOCATION_DRIVER", "internal_office"),
        ("LOCATION_FALLBACKS", "none"),
    ]))
    .with_providers(|providers| {
        providers.add(LocationServiceProvider::new());
    })
    .with_config(|config, _| {
        config
            .section_mut::<LocationConfig>()
            .register_driver("internal_office", Arc::new(InternalOfficeDriver));
    })
    .create();

let pos = app
    .scope(|| async { get(Some("198.51.100.10")).await })
    .await?
    .expect("custom driver hit");
assert_eq!(pos.country_code.as_deref(), Some("NL"));
assert_eq!(pos.driver.as_deref(), Some("internal_office"));
```

**How it works and pitfalls:** Returning `Ok(None)` lets `LocationManager` continue to the next fallback driver. Returning `Ok(Some(pos))` with an empty position (`pos.is_empty() == true`) is also treated as a miss.

## Bounded fallback budget in the core crate

**Goal:** Bound total lookup latency across multiple external providers so slow upstreams cannot stall a request handler.

**Setup:** Set `.total_timeout(...)` on `LocationManager::builder()`.

```rust
use std::time::Duration;

use laravel_rust_location_core::{
    GeoPluginDriver, IpApiDriver, IpInfoDriver, LocationManager,
};

let manager = LocationManager::builder()
    .driver(IpApiDriver::default())
    .fallback(IpInfoDriver::default())
    .fallback(GeoPluginDriver::default())
    .total_timeout(Duration::from_secs(2))
    .build()?;

assert_eq!(
    manager.driver_names(),
    vec!["ip_api", "ip_info", "geo_plugin"]
);
```

**How it works and pitfalls:** Every HTTP driver caps both its `timeout` and `connect_timeout` to the remaining budget in `LookupContext`. Setting `total_timeout(Duration::ZERO)` skips all drivers immediately and returns `None`.
