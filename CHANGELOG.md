# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.5.1] - 2026-12-30

### Fixed

- Share the local MaxMind reader with drivers cloned before the first lookup. Each database path keeps its own driver and reader.

## [0.5.0] - 2026-12-30

### Changed

- **Breaking:** local lookup accepts the four GeoLite2 and GeoIP2 City and Country editions. Archives must contain exactly one database and only zero padding after the tar end marker.
- Reuse the Bowerbird MMDB reader and replace it after a verified update.
- Track shared databases by SHA-256. Refresh reads the object once per TTL.
- Set `MAXMIND_PUBLISH_TIMEOUT` to configure the upload timeout separately.
- Source reads and metadata writes use Tokio's blocking pool.

### Migration from 0.4

Replace custom database type names with the matching MaxMind edition. For example, use `GeoLite2-City` instead of `Custom-City`. The next refresh replaces timestamp sidecars automatically. If you construct `MaxMindConfig` or `MaxMindSettings` with a full struct literal, add `publish_timeout: Duration::ZERO` to keep the previous timeout behaviour.

## [0.4.0] - 2026-12-27

Requires `laravel-rust` 0.7 (was 0.5).

### Changed

- **Breaking:** requires `laravel-rust` 0.7 (was 0.5).

### Migration from 0.3
Update your dependencies in `Cargo.toml`.
Before:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-location = "0.3"
```

After:

```toml
[dependencies]
laravel-rust = "0.7"
laravel-rust-location = "0.4"
```

If you use only `laravel-rust-location-core`, update it to `"0.4"`. The core crate remains independent of Laravel.

## [0.3.0] - 2026-12-23

Requires `laravel-rust` 0.5 (was 0.4).

### Changed

- **Breaking:** requires `laravel-rust` 0.5 (was 0.4).

### Added

- A Discord community badge, a "Questions and help" contact in the issue chooser and `SUPPORT.md`.

### Fixed

- The requirement lines in the README and the guides name the current framework version.

### Migration from 0.2

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-location = "0.2"
```

After:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-location = "0.3"
```

If you use only `laravel-rust-location-core`, update it to `"0.3"`. The core crate remains independent of Laravel.

## [0.2.0] - 2026-12-17

Requires `laravel-rust` 0.4 (was 0.3).

### Changed

- **Breaking:** requires `laravel-rust` 0.4 (was 0.3).

### Migration from 0.1

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-location = "0.1"
```

After:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-location = "0.2"
```

If you use only `laravel-rust-location-core`, update it to `"0.2"`. The core crate remains independent of Laravel.

## [0.1.0] - 2026-12-14

### Added

- Framework-free `laravel-rust-location-core` crate porting `stevebauman/location` v7.8.2 with all ten built-in drivers (`ip_api`, `ip_api_pro`, `ip_info`, `ip_info_lite`, `ip_data`, `ip2locationio`, `geo_plugin`, `kloudend`, `cloudflare`, `maxmind`), ordered fallback chains, shared `total_timeout` budgets, local `.mmdb` reading and shared-storage sync (`LocalMaxMindDatabase`), verified `.tar.gz` database updates, and `LocationFake`.
- Laravel for Rust 0.3 adapter crate `laravel-rust-location` with `LocationServiceProvider`, typed `LocationConfig` and environment loading, `Location` service and helpers (`get`, `get_for_request`, `get_for_request_ip`, `drivers`), `LaravelStorageDisk`, `location:update` console command, and `APP_ENV=testing`-guarded `testing::fake` / `testing::fake_ordered` / `testing::restore`.
- SSRF-hardened default HTTP transport blocking non-global IANA special-purpose IP ranges, disabling redirects on lookups, enforcing HTTPS for credential-bearing requests, redacting secrets across `Debug`/`Display`/`Serialize`/errors, and bounding response sizes and deadlines.
- Full parity matrix (`parity.toml`) covering all 46 shared abilities across 66 synced PHP fixtures, six libFuzzer targets with synthetic seed corpora, and package documentation.
