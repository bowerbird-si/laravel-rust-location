# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.1.0] - 2026-12-14

### Added

- Framework-free `laravel-rust-location-core` crate porting `stevebauman/location` v7.8.2 with all ten built-in drivers (`ip_api`, `ip_api_pro`, `ip_info`, `ip_info_lite`, `ip_data`, `ip2locationio`, `geo_plugin`, `kloudend`, `cloudflare`, `maxmind`), ordered fallback chains, shared `total_timeout` budgets, local `.mmdb` reading and shared-storage sync (`LocalMaxMindDatabase`), verified `.tar.gz` database updates, and `LocationFake`.
- Laravel for Rust 0.3 adapter crate `laravel-rust-location` with `LocationServiceProvider`, typed `LocationConfig` and environment loading, `Location` service and helpers (`get`, `get_for_request`, `get_for_request_ip`, `drivers`), `LaravelStorageDisk`, `location:update` console command, and `APP_ENV=testing`-guarded `testing::fake` / `testing::fake_ordered` / `testing::restore`.
- SSRF-hardened default HTTP transport blocking non-global IANA special-purpose IP ranges, disabling redirects on lookups, enforcing HTTPS for credential-bearing requests, redacting secrets across `Debug`/`Display`/`Serialize`/errors, and bounding response sizes and deadlines.
- Full parity matrix (`parity.toml`) covering all 46 shared abilities across 66 synced PHP fixtures, six libFuzzer targets with synthetic seed corpora, and package documentation.
