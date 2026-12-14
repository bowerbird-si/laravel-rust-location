# Migrating from PHP

Map `stevebauman/location` v7.8.2 facade calls, drivers, config keys, fakes, and console commands to `laravel-rust-location`, and review every deliberate difference.

## Side-by-side examples

### Route lookup

PHP:

```php
use Stevebauman\Location\Facades\Location;

Route::get('/country', function () {
    $position = Location::get();

    return $position ? $position->countryCode : 'Country unavailable';
});
```

Rust (`laravel-rust-location`):

```rust
use laravel::http::Request;
use laravel_rust_location::get_for_request;

async fn country(request: Request) -> laravel::Result<String> {
    let Some(position) = get_for_request(&request).await? else {
        return Ok("Country unavailable".to_owned());
    };
    Ok(position
        .country_code
        .unwrap_or_else(|| "Unknown".to_owned()))
}
```

### Testing with a fake

PHP:

```php
Location::fake([
    '192.0.2.*' => Position::make(['countryCode' => 'GB']),
]);

$position = Location::get('192.0.2.10');
```

Rust (`laravel-rust-location`):

```rust
use laravel_rust_location::{Position, get, testing};

let handle = testing::fake([(
    "192.0.2.*",
    Position::new().with_country_code("GB"),
)])
.await?;

let position = get(Some("192.0.2.10")).await?;
handle.assert_looked_up("192.0.2.10");
```

## API mapping

| PHP (`stevebauman/location`) | Rust (`laravel-rust-location` / `laravel-rust-location-core`) |
| --- | --- |
| `Location::get()` | `get_for_request(&request).await?` |
| `Location::get($ip)` | `get(Some(ip)).await?` or `get_for_request_ip(&request, Some(ip)).await?` |
| `Location::drivers()` | `drivers().await?` or `manager.drivers()` |
| `Location::setDriver($driver)` | `manager.set_driver(driver)` or `location.set_driver(driver)` |
| `Location::resolveRequestUsing($cb)` | `manager.resolve_request_using(cb)` |
| `Location::fake($responses)` | `testing::fake(responses).await?` or `testing::fake_ordered(rules).await?` |
| `Position::make($attrs)` | `Position::make(&attrs)` or `Position::new().with_...()` |
| `$position->isEmpty()` | `position.is_empty()` |
| `$position->toArray()` | `position.to_php_map()` |
| `HttpDriver::resolveHttpBy($cb)` | `HttpConfig::default().with_transport(...)` / `.with_reqwest_client(...)` |
| `php artisan location:update` | `location:update` registered by `LocationServiceProvider` |
| `DriverDoesNotExistException` | `LocationError::DriverNotFound { driver }` |

## Config key mapping

| PHP `config/location.php` | Rust `LocationConfig` | Environment variable |
| --- | --- | --- |
| `driver` | `driver` | `LOCATION_DRIVER` |
| `fallbacks` | `fallbacks` | `LOCATION_FALLBACKS` |
| `http.timeout` | `http_timeout` | `LOCATION_HTTP_TIMEOUT` |
| `http.connect_timeout` | `http_connect_timeout` | `LOCATION_HTTP_CONNECT_TIMEOUT` |
| `total_timeout` | `total_timeout` | `LOCATION_TOTAL_TIMEOUT` |
| `testing.enabled` | `testing_enabled` | `LOCATION_TESTING` |
| `testing.ip` | `testing_ip` | `LOCATION_TESTING_IP` |
| `maxmind.license_key` | `maxmind.license_key` | `MAXMIND_LICENSE_KEY` |
| `maxmind.web.enabled` | `maxmind.web_enabled` | `MAXMIND_WEB_ENABLED` |
| `maxmind.web.user_id` | `maxmind.web_user_id` | `MAXMIND_WEB_USER_ID` (fallback alias: `MAXMIND_USER_ID`) |
| `maxmind.web.locales` | `maxmind.locales` | `MAXMIND_WEB_LOCALES` |
| `maxmind.web.options.host` | `maxmind.web_host` | `MAXMIND_WEB_HOST` |
| `maxmind.local.type` | `maxmind.local_type` | `MAXMIND_LOCAL_TYPE` |
| `maxmind.local.path` | `maxmind.local_path` | `MAXMIND_LOCAL_PATH` |
| `maxmind.local.url` | `maxmind.download_url` | `MAXMIND_LOCAL_URL` |
| `maxmind.storage.disk` | `maxmind.storage_disk` | `MAXMIND_STORAGE_DISK` |
| `maxmind.storage.path` | `maxmind.storage_path` | `MAXMIND_STORAGE_PATH` |
| `maxmind.storage.ttl` | `maxmind.storage_ttl` | `MAXMIND_STORAGE_TTL` |
| `ip_api.token` | `ip_api_token` | `IP_API_TOKEN` |
| `ipinfo.token` | `ip_info_token` | `IPINFO_TOKEN` |
| `ipdata.token` | `ip_data_token` | `IPDATA_TOKEN` |
| `ip2locationio.token` | `ip2locationio_token` | `IP2LOCATIONIO_TOKEN` |
| `kloudend.token` | `kloudend_token` | `KLOUDEND_TOKEN` |

## Deliberate differences from PHP

Every `diverged` entry in [`parity.toml`](../parity.toml):

1. **Testing mode defaults to disabled (`request.testing_default`):** `testing_enabled` defaults to `false` with `testing_ip = None`. Set `LOCATION_TESTING=true` and an explicit `LOCATION_TESTING_IP` when you want local development lookups to use a fixed address.
2. **Cloudflare driver requires trusted proxy verification (`driver.cloudflare.trusted_proxy`):** `CloudflareDriver` refuses `CF-IP*` headers unless the direct peer matches `CloudflareConfig::trusted_proxies` (`LOCATION_CLOUDFLARE_TRUSTED_PROXIES`), or `trust_all_proxies` / `LocationRequest::trusted_proxy` is explicitly enabled, rejects repeated `CF-*` values, and requires a two-letter ASCII country code excluding `XX`.
3. **HTTPS, redirect, and archive hardening (`driver.ip_info`):** `IpInfoDriver` defaults to `https://ipinfo.io` and requires HTTPS whenever a token is configured. More broadly, all credential-bearing endpoints (tokens, license keys, Basic Auth, and custom base URLs with query strings) and MaxMind downloads require HTTPS, outbound lookups block IANA special-purpose IP ranges and disable redirects, `HttpConfig` enforces response byte caps on both default and custom transports, and `extract_mmdb_archive` requires a single complete gzip member containing one safe regular `.mmdb` file with no trailing bytes.
4. **Typed `Position` struct (`position.custom_class`):** Rust returns a typed `Position` struct rather than instantiating a configured subclass name. Wrap a `Driver` to normalize or enrich returned positions.
5. **Primary replacement preserves fallbacks (`manager.set_driver`):** `LocationManager::set_driver` swaps the primary driver while retaining configured fallbacks and updating `drivers()`.
6. **Immutable driver chains (`manager.set_default_driver`):** Construct driver chains through `LocationManager::builder` or `LocationServiceProvider` and swap the primary driver with `set_driver` rather than re-reading mutable global configuration.
7. **No runtime `Macroable` injection (`manager.macroable`):** Extend lookup behaviour by implementing `Driver` or writing extension traits.
8. **Standard `http::HeaderMap` (`request.get_header`):** `LocationRequest::headers` exposes `http::HeaderMap` directly instead of a PHP accessor with a caller-supplied default.
9. **Typed `Driver::lookup` (`http.process`):** Rust HTTP drivers return `Result<Option<Position>, LocationError>` directly from `lookup` rather than an untyped intermediate map.
10. **Typed MaxMind web options (`driver.maxmind.web_options`):** `MaxMindConfig` exposes typed `web_host`, `web_base_url`, `locales`, `http`, and `license_key` fields instead of an untyped MaxMind GeoIP2 client options array or duplicate `web.license_key` alias. When `maxmind.web_enabled` is `true` for a configured `maxmind` driver, both `web_user_id` and `license_key` are validated as non-empty.
11. **Environment and struct configuration (`provider.publish_config`):** Laravel for Rust packages configure settings via environment variables and typed `LocationConfig` structs instead of publishing a PHP `config/location.php` file.

## Migration traps

- **Blank `LOCATION_FALLBACKS=`:** An empty env value is treated as unset, keeping the four default fallbacks. Set `LOCATION_FALLBACKS=none` to disable fallbacks via environment variables.
- **MaxMind Country mode updates:** Setting `MAXMIND_LOCAL_TYPE=country` requires an explicit `MAXMIND_LOCAL_URL` pointing at a Country `.tar.gz` archive when running `location:update`; the built-in default URL is City-only and is rejected before download in Country mode.
- **Unset `Position` fields:** Optional `Position` fields are `Option<String>` in Rust; `Position::to_php_map()` omits unset `ip`/`driver` and emits JSON `null` for unset nullable fields, matching PHP's `Position::toArray()`.
- **Return value on miss:** Lookups return `Option<Position>` (`None` on miss) rather than `Position|false`.
