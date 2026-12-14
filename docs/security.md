# Security

Review the trust boundaries, SSRF defenses, header-spoofing protections, secret redaction guarantees, and archive validation enforced by `laravel-rust-location`.

For reporting vulnerabilities privately, see the [security policy](../SECURITY.md). The detailed threat model lives in [`design/threat-model.md`](../design/threat-model.md).

## SSRF and outbound HTTP protections

- **Strict IP validation:** Every HTTP geolocation driver and the MaxMind web service validate the IP with `validate_ip` (rejecting control characters, zone IDs, `/`, `?`, `#`, `@`, `%`, and hostnames) before formatting the request URL.
- **Redirect policy:** Lookups refuse all redirects (`reqwest::redirect::Policy::none()`). `MaxMindDriver::update` restricts `{key}` template expansion to path and query components and follows at most one HTTPS redirect to a presigned download URL; the follow-up request enforces HTTPS, rejects non-UTF-8 percent-encoded paths/queries and targets that reflect the license key (checked on both UTF-8 and decoded octets) or inherit a `{key}` path segment, uses the same verified DNS dial policy, and omits `Authorization` and `Referer`.
- **Verified DNS dialing:** Unless `allow_private_targets` is explicitly enabled (or a custom `HttpTransport` / `reqwest::Client` is supplied), `ReqwestTransport` disables environment proxies (`no_proxy()`), validates literal IP URL hosts upfront, resolves DNS via `SafeDnsResolver`, checks every returned address against all 33 blocked IANA special-purpose IPv4 and IPv6 prefixes (including loopback, RFC 1918/ULA private ranges, link-local and cloud metadata ranges, CGNAT per RFC 6598, benchmarking, documentation, translation prefixes, and IPv4-mapped equivalents), and hands verified IP literals directly to the TCP connector.
- **URL and credential transport validation:** Custom base URLs and MaxMind download URLs require `http` or `https` with a non-empty host and no embedded userinfo. Every request sending provider credentials (API tokens, license keys, or Basic Auth), custom base URLs with query strings, and MaxMind downloads require `https`. `IpInfoDriver` defaults to `https://ipinfo.io`. Token-free default endpoints for `ip_api` and `geo_plugin` use plain HTTP, which exposes looked-up IPs in transit and allows on-path tampering; choose an HTTPS driver or local MaxMind database when confidentiality or integrity matters.
- **Deadlines and response size caps:** `LocationManager` bounds every driver future (including custom drivers) by the shared `total_timeout`. Built-in HTTP drivers enforce per-request `timeout` (default `3s`), `connect_timeout` (default `3s`), and response byte caps (`max_response_bytes`, default 1 MiB for JSON responses, enforced both while streaming on the default transport and on returned bodies from custom transports). Wrapping the full request and body stream in `tokio::time::timeout` drops stalled TLS handshakes and closes connections promptly.

## Trusted proxies and header spoofing

- **Forwarded headers (`X-Forwarded-For`, `Forwarded`):** Neither `laravel-rust-location-core` nor `laravel-rust-location` parses forwarded headers. `get_for_request` reads `request.ip()`, delegating forwarded-header evaluation strictly to Laravel for Rust's `MiddlewareConfig::trust_proxies`. Core `LocationRequest::from_parts` falls back only to the direct socket peer.
- **Cloudflare `CF-IP*` headers:** `CloudflareDriver` fails closed by default and refuses `CF-IP*` headers unless the direct socket peer (`ConnectInfo<SocketAddr>`) matches `CloudflareConfig::trusted_proxies`, or `trust_all_proxies` / `LocationRequest::trusted_proxy` is explicitly opted in. Repeated `CF-*` header values and CR/LF characters are rejected, and `CF-IPCountry` must be a two-letter ASCII code excluding `XX` (and `T1`).
- **Safe defaults:** `testing_enabled` defaults to `false`, and both `testing::fake` and `LocationServiceProvider::boot` reject test fakes outside `APP_ENV=testing`.

## Secret redaction

- `SecretString` wraps `zeroize::Zeroizing<String>`, redacts to `"[REDACTED]"` in `Debug`, `Display`, and `Serialize`, and zeroizes memory on drop.
- `redact_url` strips userinfo and fragments and redacts query values outside `fields`, `ip`, `edition_id`, and `suffix` (preserving the URL path). Use `url_origin` when logging custom download URLs that may embed credentials in paths.
- `LocationError::Http` and `sanitize_error` retain only the HTTP origin (`scheme://host[:port]`) and a safe error category, omitting paths, query strings, fragments, userinfo, and raw upstream bodies.
- `HttpDriverConfig`, `MaxMindConfig`, `LocationManager`, `LocationConfig`, and `MaxMindSettings` emit credential-free `Debug` and `Serialize` output (omitting secrets and custom endpoint URLs/hosts). `LocationRequest` and `HttpResponse` use field-selective `Debug` output without raw headers, `Location` values, or response bodies.

## Archive and `.mmdb` hardening

- `MaxMindDriver::update` caps downloaded `.tar.gz` archives at `max_archive_bytes` (default 256 MiB) and extracted `.mmdb` databases at `max_database_bytes` (default 512 MiB), draining through the gzip trailer to verify CRC32, bound trailing padding, and require complete consumption of a single gzip member with no trailing bytes or extra members.
- `extract_mmdb_archive` accepts only validated relative directory and regular-file entries, rejecting `..` traversal, absolute paths (including `/`), symlinks, hardlinks, device/FIFO entries, multiple `.mmdb` files, zero `.mmdb` files, and non-zero trailing tar bytes.
- Candidate `.mmdb` bytes are verified with `verify_mmdb_bytes` (`maxminddb::Reader::from_source` + `Reader::verify()` + `database_type` check) on Tokio's blocking pool before writing a private temporary file in the destination directory and atomically replacing `local_path` under an async deadline-aware `.lock` advisory file lock. Newly created cache directories receive `0700` permissions while existing parent directories keep their existing permissions. On Unix, `.lock`, `.version`, and `.mmdb` opens refuse symlinks and non-regular files (`O_NOFOLLOW | O_NONBLOCK`).

## What your application must still do

- Configure `MiddlewareConfig::trust_proxies` in Laravel for Rust with only the exact proxy IPs/CIDRs in front of your application.
- Configure `LOCATION_CLOUDFLARE_TRUSTED_PROXIES` with only your Cloudflare or edge proxy CIDRs before enabling the `cloudflare` driver, and ensure your edge proxy strips or overwrites client-supplied `CF-IP*` headers before forwarding requests.
- Place `MAXMIND_LOCAL_PATH` in an application-owned directory with trusted parent directories.
- Supply your own MaxMind `.mmdb` file and license key; never commit GeoLite2 databases to public repositories.
- Rate-limit endpoints that trigger external geolocation API calls so untrusted traffic cannot exhaust third-party provider quotas.
