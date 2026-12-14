//! Compile-checked and executed tests backing the recipes in `docs/cookbook.md` and `docs/testing.md`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use laravel::Application;
use laravel::config::Env;
use laravel::config::filesystems::LocalDisk;
use laravel::http::Request;
use laravel::testing::MakesHttpRequests;

use laravel_rust_location::{
    Driver, GeoPluginDriver, IpApiDriver, IpInfoDriver, LocationConfig, LocationError, LocationManager,
    LocationRequest, LocationServiceProvider, LookupContext, Position, get, get_for_request, testing,
};

#[tokio::test]
async fn recipe_cloudflare_behind_trusted_proxies() {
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

    app.get("/edge")
        .with_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))
        .header("CF-IPCountry", "GB")
        .await
        .assert_ok()
        .assert_see("GB");

    app.get("/edge")
        .with_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 25)))
        .header("CF-IPCountry", "GB")
        .await
        .assert_ok()
        .assert_see("untrusted");
}

#[tokio::test]
async fn recipe_shared_maxmind_storage_config() {
    let shared_dir = tempfile::tempdir().expect("tempdir");
    let local_path = shared_dir.path().join("cache/GeoLite2-City.mmdb");

    let app = Application::configure()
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

    app.boot().await.expect("boot shared maxmind config");
}

#[tokio::test]
async fn recipe_custom_driver() {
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
        .await
        .expect("get ok")
        .expect("custom driver hit");
    assert_eq!(pos.country_code.as_deref(), Some("NL"));
    assert_eq!(pos.driver.as_deref(), Some("internal_office"));
}

#[tokio::test]
async fn recipe_bounded_fallback_and_testing_fake_route() {
    let manager = LocationManager::builder()
        .driver(IpApiDriver::default())
        .fallback(IpInfoDriver::default())
        .fallback(GeoPluginDriver::default())
        .total_timeout(Duration::from_secs(2))
        .build()
        .expect("build manager");
    assert_eq!(manager.driver_names(), vec!["ip_api", "ip_info", "geo_plugin"]);

    let app = Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            ("APP_KEY", "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
        ]))
        .with_providers(|providers| {
            providers.add(LocationServiceProvider::new());
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/country", |req: Request| async move {
                    let pos = get_for_request(&req).await?;
                    Ok::<_, laravel::Error>(
                        pos.and_then(|p| p.country_code)
                            .unwrap_or_else(|| "none".to_owned()),
                    )
                });
            });
        })
        .create();

    let handle = app
        .scope(|| async {
            testing::fake([(
                "192.0.2.*",
                Position::new()
                    .with_country_code("GB")
                    .with_city_name("Exampleford"),
            )])
            .await
        })
        .await
        .expect("install fake");

    app.get("/country")
        .with_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)))
        .await
        .assert_ok()
        .assert_see("GB");

    handle.assert_looked_up("192.0.2.42").assert_lookup_count(1);
}
