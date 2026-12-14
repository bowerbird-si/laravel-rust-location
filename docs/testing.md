# Testing

Stub geolocation lookups in tests using `testing::fake` or `LocationFake` without making external HTTP calls, and assert which IPs were resolved.

## Faking lookups in Laravel for Rust tests

Inside `APP_ENV=testing`, install a fake on the active application's `Location` service with `testing::fake`:

```rust
use std::net::{IpAddr, Ipv4Addr};

use laravel::Application;
use laravel::config::Env;
use laravel::http::Request;
use laravel::testing::MakesHttpRequests;
use laravel_rust_location::{LocationServiceProvider, Position, get_for_request, testing};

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
    .await?;

app.get("/country")
    .with_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)))
    .await
    .assert_ok()
    .assert_see("GB");

handle.assert_looked_up("192.0.2.42").assert_lookup_count(1);
```

### Matching order

- `testing::fake` (and `LocationFake::new`) evaluates rules in exact insertion order (first matching rule wins), matching PHP's `Location::fake` array order.
- `testing::fake_ordered` (and `LocationFake::ordered`) provides the same insertion-order evaluation from an explicit `Vec<FakeRule>`.
- Unmatched IPs return `None`, and are still recorded in `handle.lookups()`.
- `drivers()` continues forwarding to the underlying `LocationManager` while a fake is active.
- Call `testing::restore().await?` to detach the fake and return to the configured driver chain.

## Environment guard

`testing::fake` and `testing::fake_ordered` return an error unless `APP_ENV=testing`. Likewise, `LocationServiceProvider::boot` refuses to boot if any fake driver (`LocationFake::as_driver()`) is registered in `LocationConfig::custom_drivers` outside `APP_ENV=testing`.

## Using `LocationFake` directly in core tests

When testing code that depends only on `laravel-rust-location-core`, construct `LocationFake` or pass `fake.as_driver()` to `LocationManager::builder()`:

```rust
use laravel_rust_location_core::{FakeRule, LocationFake, Position};

let fake = LocationFake::ordered(vec![
    FakeRule::new("192.0.2.*", Position::new().with_country_code("GB")),
    FakeRule::new("2001:db8:*", Position::new().with_country_code("DE")),
]);

assert_eq!(
    fake.get(Some("192.0.2.10")).and_then(|p| p.country_code),
    Some("GB".to_owned()),
);
assert_eq!(fake.lookups(), vec!["192.0.2.10"]);
```

## Synthetic test data

Use documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and fictional place names in tests. Never commit real provider API tokens or GeoLite2 `.mmdb` databases.
