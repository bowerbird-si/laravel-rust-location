# Drivers

Choose among the ten built-in geolocation drivers — eight HTTP APIs, Cloudflare edge headers, and local or web MaxMind GeoIP2 — or implement the `Driver` trait for a custom source.

## Built-in driver summary

| Driver name | Struct | Transport | Credentials | Notes |
| --- | --- | --- | --- | --- |
| `ip_api` | `IpApiDriver` | HTTP (`http://ip-api.com`) | None | Free tier; default primary driver |
| `ip_api_pro` | `IpApiProDriver` | HTTPS (`https://pro.ip-api.com`) | `IP_API_TOKEN` | Requires HTTPS |
| `ip_info` | `IpInfoDriver` | HTTPS (`https://ipinfo.io`) | Optional `IPINFO_TOKEN` | Defaults to HTTPS; HTTPS required with token |
| `ip_info_lite` | `IpInfoLiteDriver` | HTTPS (`https://api.ipinfo.io/lite`) | Optional `IPINFO_TOKEN` | Country-only fields; HTTPS required with token |
| `ip_data` | `IpDataDriver` | HTTPS (`https://api.ipdata.co`) | `IPDATA_TOKEN` | Requires HTTPS |
| `ip2locationio` | `Ip2LocationIoDriver` | HTTPS (`https://api.ip2location.io`) | `IP2LOCATIONIO_TOKEN` | Requires HTTPS |
| `geo_plugin` | `GeoPluginDriver` | HTTP (`http://www.geoplugin.net`) | None | Token-free HTTP |
| `kloudend` | `KloudendDriver` | HTTPS (`https://ipapi.co`) | Optional `KLOUDEND_TOKEN` | HTTPS required with token |
| `cloudflare` | `CloudflareDriver` | Request headers (`CF-IP*`) | None | Requires trusted proxy peer match |
| `maxmind` | `MaxMindDriver` | Local `.mmdb` or GeoIP2 HTTPS Web | `MAXMIND_LICENSE_KEY` (and `MAXMIND_WEB_USER_ID` for Web) | Supports `location:update` and shared storage |

## Fallback chains

`LocationManager` tries the primary driver first, then each fallback in order, stopping at the first driver that returns `Ok(Some(position))` with `!position.is_empty()`. Driver misses (`Ok(None)`) and driver errors (`Err(LocationError)`) automatically advance to the next fallback while the shared `total_timeout` budget remains.

The default chain matches PHP: primary `ip_api` with fallbacks `ip2locationio`, `ip_info`, `geo_plugin`, and `maxmind`.

## Cloudflare driver

`CloudflareDriver` reads Cloudflare geolocation headers (`CF-IPCountry`, `CF-IPCity`, `CF-IPLatitude`, `CF-IPLongitude`, `CF-Region`, `CF-Region-Code`, `CF-Postal-Code`, `CF-Timezone`).

By default it fails closed and returns `LocationError::UntrustedProxy` unless:

1. the direct TCP peer matches an entry in `CloudflareConfig::trusted_proxies` (`LOCATION_CLOUDFLARE_TRUSTED_PROXIES`), or
2. `CloudflareConfig::trust_all_proxies` or `LocationRequest::trusted_proxy` is explicitly enabled.

Headers with repeated `CF-*` keys, CR/LF characters, or `CF-IPCountry` values that are not two ASCII letters (including `XX` and `T1`) return `LocationError::NotFound` so `LocationManager` falls through to the next driver.

## MaxMind driver

`MaxMindDriver` supports two modes:

- **Local `.mmdb` (default):** Reads a user-supplied GeoLite2 or GeoIP2 City (`local_type = "city"`) or Country (`local_type = "country"`) database with the pure-Rust `laravel-rust-mmdb-core` crate. Checks that `metadata().database_type` matches `local_type`.
- **GeoIP2 Web Service (`MAXMIND_WEB_ENABLED=true`):** Queries `https://{web_host}/geoip/v2.1/city/{ip}` using HTTP Basic Auth (`MAXMIND_WEB_USER_ID` or `MAXMIND_USER_ID`, and `MAXMIND_LICENSE_KEY`). Both credentials are required when web mode is enabled.

Both modes apply `normalize_locales`, appending `"en"` automatically when absent.

### Updating and shared storage

`MaxMindDriver` implements `Updatable`. Running `location:update` downloads the `.tar.gz` archive over HTTPS (supporting at most one HTTPS redirect handoff, with `{key}` expansion restricted to path and query components), extracts and validates the single `.mmdb` entry (requiring complete gzip consumption and rejecting non-regular entries or unsafe paths), checks `Reader::verify()` and `database_type`, atomically replaces `MAXMIND_LOCAL_PATH` under an async deadline-aware `.lock` file without altering existing parent directory permissions, and publishes to `MAXMIND_STORAGE_DISK` when configured.

In `city` mode, `location:update` uses MaxMind's `GeoLite2-City` download template by default. In `country` mode (`MAXMIND_LOCAL_TYPE=country`), you must set `MAXMIND_LOCAL_URL` to a Country edition HTTPS template (for example `edition_id=GeoLite2-Country`); otherwise `location:update` fails fast with `LocationError::InvalidConfig` before downloading.

On multi-instance deployments with `MAXMIND_STORAGE_DISK` configured, `LocalMaxMindDatabase` checks the shared disk after `MAXMIND_STORAGE_TTL` (default 1 hour) and refreshes the local copy atomically whenever the remote version changes.


Use exactly one regular `.mmdb` file per gzip archive. After the tar end marker only zero padding is accepted. The supported database types are `GeoLite2-City` and `GeoIP2-City` in city mode, and `GeoLite2-Country` and `GeoIP2-Country` in country mode.

Each driver and its clones share one reader for their configured path. Alternating between drivers keeps both databases open. Install updates by atomic replacement. A failed verification leaves the previous database in place. Set `MAXMIND_PUBLISH_TIMEOUT` (for example `30s`) to give shared storage its own upload budget. By default publication uses the remaining HTTP timeout.

Each refresh reads the shared object once, even if its timestamp is unchanged. Set the TTL with that transfer cost in mind. The local `.version` file contains the lowercase SHA-256 digest of the installed bytes. Two publishers can write during the same second without hiding a change.

## Custom drivers

Implement `laravel_rust_location_core::Driver` and register it on `LocationConfig::register_driver` (or pass it to `LocationManager::builder()`). See [Cookbook](cookbook.md#custom-driver) for an end-to-end example.
