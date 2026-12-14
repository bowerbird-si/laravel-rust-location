# Configuration

Configure `laravel-rust-location` through environment variables or typed `LocationConfig` callbacks during application startup.

## Environment variables

| Variable | Config field | Default | Notes |
| --- | --- | --- | --- |
| `LOCATION_DRIVER` | `driver` | `"ip_api"` | Primary driver name |
| `LOCATION_FALLBACKS` | `fallbacks` | `ip2locationio,ip_info,geo_plugin,maxmind` | Comma-separated names, or `none` to disable fallbacks |
| `LOCATION_HTTP_TIMEOUT` | `http_timeout` | `3s` | Positive seconds or duration (`ms`, `s`, `m`, `h`) |
| `LOCATION_HTTP_CONNECT_TIMEOUT` | `http_connect_timeout` | `3s` | Positive seconds or duration |
| `LOCATION_HTTP_MAX_RESPONSE_BYTES` | `http_max_response_bytes` | `1048576` | Positive byte cap (1 MiB) |
| `LOCATION_TOTAL_TIMEOUT` | `total_timeout` | unset (`None`) | Non-negative budget across all fallbacks; `0` skips lookups |
| `LOCATION_TESTING` | `testing_enabled` | `false` | Opt in explicitly to override client IP with `testing_ip` |
| `LOCATION_TESTING_IP` | `testing_ip` | unset (`None`) | Required valid IP literal when `LOCATION_TESTING=true` |
| `LOCATION_CLOUDFLARE_TRUSTED_PROXIES` | `cloudflare_trusted_proxies` | empty | Comma-separated IPs, CIDRs, or `*` |
| `IP_API_TOKEN` | `ip_api_token` | unset | Token for `ip_api_pro` |
| `IPINFO_TOKEN` | `ip_info_token` | unset | Optional token for `ip_info` and `ip_info_lite` |
| `IPDATA_TOKEN` | `ip_data_token` | unset | Token for `ip_data` |
| `IP2LOCATIONIO_TOKEN` | `ip2locationio_token` | unset | Token for `ip2locationio` |
| `KLOUDEND_TOKEN` | `kloudend_token` | unset | Optional token for `kloudend` |
| `MAXMIND_LICENSE_KEY` | `maxmind.license_key` | unset | License key for MaxMind downloads and Web Service |
| `MAXMIND_WEB_ENABLED` | `maxmind.web_enabled` | `false` | Switch MaxMind driver to GeoIP2 Web Service |
| `MAXMIND_WEB_USER_ID` | `maxmind.web_user_id` | unset | Account/user ID for GeoIP2 Web Service (also accepts PHP's `MAXMIND_USER_ID` as a fallback alias) |
| `MAXMIND_WEB_LOCALES` | `maxmind.locales` | `en` | Comma-separated locales (`en` appended automatically) |
| `MAXMIND_WEB_HOST` | `maxmind.web_host` | `geoip.maxmind.com` | Hostname with optional port |
| `MAXMIND_LOCAL_TYPE` | `maxmind.local_type` | `city` | `city` or `country` (`country` requires `MAXMIND_LOCAL_URL` when running `location:update`) |
| `MAXMIND_LOCAL_PATH` | `maxmind.local_path` | `database/maxmind/GeoLite2-City.mmdb` | Resolved relative to `config.app.base_path` |
| `MAXMIND_LOCAL_URL` | `maxmind.download_url` | MaxMind GeoLite2-City URL (in `city` mode) | Custom HTTPS template using `{key}` in path/query; required for `location:update` in `country` mode |
| `MAXMIND_STORAGE_DISK` | `maxmind.storage_disk` | unset | Named disk from `config.filesystems.disks` |
| `MAXMIND_STORAGE_PATH` | `maxmind.storage_path` | `maxmind/GeoLite2-City.mmdb` | Object path on `storage_disk` |
| `MAXMIND_STORAGE_TTL` | `maxmind.storage_ttl` | `1h` | Positive refresh interval for shared storage |

## Typed overrides in Rust

Customize `LocationConfig` after environment loading with `Application::configure().with_config(...)`:

```rust
use std::time::Duration;

use laravel::Application;
use laravel_rust_location::{LocationConfig, LocationServiceProvider};

let _builder = Application::configure()
    .with_providers(|providers| {
        providers.add(LocationServiceProvider::new());
    })
    .with_config(|config, _| {
        let loc = config.section_mut::<LocationConfig>();
        loc.driver = "maxmind".to_owned();
        loc.fallbacks = vec!["ip_info".to_owned()];
        loc.total_timeout = Some(Duration::from_secs(4));
    });
```

## Validation at boot

`LocationServiceProvider::boot` validates `LocationConfig` eagerly and aborts startup if:

- a configured primary or fallback driver name does not exist (`LocationError::DriverNotFound`),
- `testing_enabled` is `true` without a valid `testing_ip` (`LocationError::InvalidIp`),
- any `cloudflare_trusted_proxies` entry is not a valid IP, CIDR, or `*` (`LocationError::InvalidConfig`),
- `maxmind.local_type` is neither `"city"` nor `"country"`,
- `maxmind.web_enabled` is `true` for a configured `maxmind` driver without both `web_user_id` and `license_key`,
- `maxmind.download_url` or `maxmind.web_base_url` does not use `https://` (`LocationError::UnsafeUrl`),
- any configured timeout or TTL exceeds 365 days (`LocationError::InvalidConfig`),
- `maxmind.storage_disk` names a disk not registered in `config.filesystems.disks`, or
- any fake driver is configured outside `APP_ENV=testing`.
