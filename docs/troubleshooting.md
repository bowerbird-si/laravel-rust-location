# Troubleshooting

Diagnose common lookup misses, trusted-proxy rejections, MaxMind update errors, and testing fake failures with concrete causes and fixes.

## `CloudflareDriver` always returns `None` or falls back

- **Symptom:** `CF-IPCountry` is present on incoming requests, yet `cloudflare` does not return a position (or returns `LocationError::UntrustedProxy` when called directly).
- **Cause:** `LOCATION_CLOUDFLARE_TRUSTED_PROXIES` is empty by default, the direct socket peer (`ConnectInfo<SocketAddr>`) does not match a configured CIDR, a `CF-*` header was sent more than once, or `CF-IPCountry` is `XX` / `T1`.
- **Fix:** Set `LOCATION_CLOUDFLARE_TRUSTED_PROXIES` to your Cloudflare or reverse-proxy CIDRs (and verify your edge proxy strips client-supplied `CF-*` headers). For unit tests without a socket peer, set `LocationRequest::with_trusted_proxy(true)` or `CloudflareConfig::with_trust_all_proxies(true)`.

## Lookups return `None` in local development (`127.0.0.1`)

- **Symptom:** `get_for_request` returns `None` when browsing `http://localhost:8000`.
- **Cause:** `LOCATION_TESTING` defaults to `false`, and external geolocation APIs have no location data for loopback (`127.0.0.1` / `::1`).
- **Fix:** Set `LOCATION_TESTING=true` and `LOCATION_TESTING_IP=192.0.2.10` (or another test address) in your local `.env` only, or install `testing::fake` in automated tests.

## Outbound request fails with `LocationError::SsrfBlocked`

- **Symptom:** Calling a local mock server or internal geolocation mirror fails with `LocationError::SsrfBlocked`.
- **Cause:** The default `ReqwestTransport` blocks loopback, RFC 1918 / ULA, link-local, metadata, documentation, and other IANA special-purpose IP ranges.
- **Fix:** In tests or for trusted internal mirrors, set `HttpConfig::with_allow_private_targets(true)` (or `LocationConfig::allow_private_targets = true`), or inject an in-memory `HttpTransport`.

## `MaxMindDriver` fails with `LocationError::DatabaseInvalid`

- **Symptom:** Local `.mmdb` lookups or `location:update` reject a database file.
- **Cause:** The file is corrupted, exceeds `max_database_bytes`, is a symlink (rejected on Unix by `O_NOFOLLOW`), or its `database_type` metadata does not match `MAXMIND_LOCAL_TYPE` (for example opening `GeoLite2-Country.mmdb` with `MAXMIND_LOCAL_TYPE=city`).
- **Fix:** Match `MAXMIND_LOCAL_TYPE` (`city` vs `country`) to your `.mmdb` edition, store the database as a regular file inside an application-owned directory, and re-run `location:update`.

## `location:update` fails with `LocationError::UnsafeUrl` or `LocationError::ArchiveInvalid`

- **Symptom:** Downloading a MaxMind database fails before installation.
- **Cause:** `MAXMIND_LOCAL_URL` used `http://` instead of `https://`, a redirect reflected the license key or pointed to `http://`, or the archive contained symlinks, unsafe paths, multiple `.mmdb` entries, or non-zero trailing tar bytes.
- **Fix:** Use an `https://` download URL that serves a clean `.tar.gz` containing exactly one valid `.mmdb` file, and verify your `MAXMIND_LICENSE_KEY`.

## `testing::fake` returns a 500 error

- **Symptom:** Calling `testing::fake` or booting with a fake driver fails with `"requires APP_ENV=testing"`.
- **Cause:** `APP_ENV` is not `testing`.
- **Fix:** Set `APP_ENV=testing` in your test environment (`Env::from_iter([("APP_ENV", "testing")])`). Never use fakes in staging or production.
