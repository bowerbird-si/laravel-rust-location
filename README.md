# laravel-rust-location

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-rust-location/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-rust-location/actions/workflows/ci.yml) [![status: pre-release](https://img.shields.io/badge/status-pre--release-orange?style=flat)](#status-and-licence) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://github.com/bowerbird-si/laravel-rust-location/blob/main/docs/index.md) [![PHP parity: full](https://img.shields.io/badge/parity-full%20%C2%B7%2066%20fixtures-brightgreen?style=flat&logo=php)](#php-parity) [![MSRV 1.99](https://img.shields.io/badge/MSRV-1.99-blue?style=flat&logo=rust)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE)
<!-- /kit:badges -->

Rust port of [`stevebauman/location`](https://github.com/stevebauman/location): IP address geolocation with pluggable drivers, fallbacks, MaxMind DB, and testing fakes.

It aims to produce the same output as the PHP package on Laravel for Rust, and is tested against fixtures
that PHP itself generates.

**Status:** in development, not released yet.

## Quick start

```toml
[dependencies]
laravel-rust-location = { git = "https://github.com/bowerbird-si/laravel-rust-location" }
```

```rust
//! Quick start: the README shows this program, and CI builds and runs it.

fn main() {
    println!("laravel-rust-location {}", laravel_rust_location::version());
}
```

The same program is [`crates/laravel-rust-location/examples/quickstart.rs`](https://github.com/bowerbird-si/laravel-rust-location/blob/main/crates/laravel-rust-location/examples/quickstart.rs);
CI builds and runs it.

## PHP parity

<!-- kit:parity -->
Follows [stevebauman/location](https://github.com/stevebauman/location) 7.8.2 (commit `c6e679bea60e`).

| Parity level | Abilities | Covered | Diverged | Planned | PHP fixtures | Last verified |
| --- | --- | --- | --- | --- | --- | --- |
| full | 46 | 35 | 11 | 0 | 66 | 2026-12-14 |

Every ability is listed in [`parity.toml`](https://github.com/bowerbird-si/laravel-rust-location/blob/main/parity.toml), with the tests that cover it or the reason it differs.
<!-- /kit:parity -->

## Differences from PHP

None yet. Every deliberate difference is listed here, with its reason.

## Installation and configuration

See the [guide](https://github.com/bowerbird-si/laravel-rust-location/blob/main/docs/index.md).

## Compatibility

<!-- kit:compatibility -->
| Crate | Framework | Lowest supported | Latest tested | MSRV |
| --- | --- | --- | --- | --- |
| `laravel-rust-location` | `laravel-rust` 0.3 | 0.3.0 | 0.3.0 | 1.99 |
| `laravel-rust-location-core` | none | — | — | 1.99 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
17 tests · 66 PHP fixtures · 6 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-go-location`](https://github.com/bowerbird-si/laravel-go-location): the Go version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Based on [stevebauman/location](https://github.com/stevebauman/location). Its licence notice is in [NOTICE](NOTICE).

## Status and licence

Maintenance status: active. MIT licensed, see [LICENSE](LICENSE).

Community package, not affiliated with Laravel.
