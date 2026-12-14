# laravel-rust-location

Rust port of [`stevebauman/location`](https://github.com/stevebauman/location): IP address geolocation with pluggable drivers, fallbacks, MaxMind DB, and testing fakes.

It resolves visitor locations through ten built-in drivers (eight HTTP providers, Cloudflare headers, and local or web MaxMind GeoIP2), supports ordered fallback chains with a shared lookup deadline, and ships a framework-free core crate (`laravel-rust-location-core`) alongside a Laravel for Rust adapter (`laravel-rust-location`).

| If you want to… | Read |
| --- | --- |
| Install the package and look up your first visitor | [Getting started](getting-started.md) |
| Choose between HTTP providers, Cloudflare, and MaxMind | [Drivers](drivers.md) |
| Configure environment variables, timeouts, and fallbacks | [Configuration](configuration.md) |
| Test location-aware routes without external network calls | [Testing](testing.md) |
| Follow end-to-end recipes for proxies, MaxMind, and custom drivers | [Cookbook](cookbook.md) |
| Map PHP calls, facades, and config keys to Rust | [Migrating from PHP](migrating-from-php.md) |
| Diagnose lookup misses, proxy mismatches, or update failures | [Troubleshooting](troubleshooting.md) |
| Review SSRF protections, header trust rules, and secret redaction | [Security](security.md) |

See the [README](../README.md#differences-from-php) for the summary of every deliberate difference from the PHP package.

Community package, not affiliated with Laravel.
