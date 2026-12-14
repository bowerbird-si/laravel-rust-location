# Threat model: laravel-rust-location

## Scope and assets

`laravel-rust-location` and `laravel-rust-location-core` resolve IP addresses to geographic
positions via pluggable drivers: external HTTP geolocation APIs (`ip_api`, `ip_api_pro`,
`ip_info`, `ip_info_lite`, `ip_data`, `ip2locationio`, `geo_plugin`, `kloudend`, MaxMind GeoIP2
Web Service), proxy-injected headers (`cloudflare`), and local MaxMind `.mmdb` databases
(`maxmind`, including optional shared-storage refresh and `.tar.gz` updates).

Assets protected by this package:

1. **Internal network and cloud metadata endpoints** against Server-Side Request Forgery (SSRF) via
   caller-supplied IP inputs, misconfigured URLs, HTTP redirects, or DNS rebinding.
2. **Location integrity** against HTTP header spoofing (`X-Forwarded-For`, `Forwarded`, `CF-IP*`)
   by untrusted direct clients.
3. **API tokens and MaxMind license keys** against leakage into error strings, logs, `Debug` /
   `Display` output, JSON serialization, or redirect targets.
4. **Host filesystem and memory** against malicious or corrupted `.tar.gz` / `.mmdb` files and
   unbounded HTTP responses.
5. **Request latency** against hung upstream providers, stalled TLS handshakes, or unbounded
   fallback chains.

## Trust boundaries

- **Untrusted:** incoming HTTP request headers (`X-Forwarded-For`, `Forwarded`, `CF-IP*`),
  application-supplied IP strings derived from user input, remote HTTP geolocation API responses
  (status, headers, redirects, body), downloaded `.tar.gz` archives, and `.mmdb` database bytes.
- **Trusted:** application configuration and environment variables, the `laravel-rust` HTTP
  kernel's `MiddlewareConfig::trust_proxies` evaluation (`Request::ip()`), direct TCP peer
  information (`ConnectInfo<SocketAddr>`), explicitly configured `CloudflareConfig::trusted_proxies`
  CIDRs, an application-owned MaxMind cache directory with trusted ancestors, and
  operator-provisioned local/shared `.mmdb` files.

## Threats and mitigations

### 1. SSRF and outbound HTTP security

- **IP interpolation injection:** Every HTTP driver and MaxMind web lookup validates the IP with
  `validate_ip` (rejecting control characters, zone IDs, `/`, `?`, `#`, `@`, `%`, and hostnames)
  before formatting the canonical IP into the URL path or query.
- **Redirect pivoting:** Lookup requests disable redirects (`reqwest::redirect::Policy::none()`).
  `MaxMindDriver::update` supports at most one HTTPS redirect handoff for presigned downloads; the
  follow-up request enforces HTTPS, uses the same verified DNS dial policy, rejects any redirect
  target that reflects the license key (raw or percent-encoded) or inherits a `{key}` path segment,
  and omits `Authorization` and `Referer`.
- **Private-network dialing & DNS rebinding:** The default `ReqwestTransport` disables environment
  proxies (`no_proxy()`), validates literal IP URL hosts before dialing, and installs a custom
  `SafeDnsResolver` (`reqwest::dns::Resolve`) that resolves DNS via `tokio::net::lookup_host`,
  validates every returned address against the 33-prefix IANA special-purpose egress policy
  (blocking loopback, RFC 1918 / ULA private ranges, link-local, cloud metadata, unspecified,
  multicast, carrier-grade NAT per RFC 6598, benchmarking, documentation, IETF protocol
  assignments, NAT64/6to4 translation, and IPv4-mapped equivalents), and hands the verified IP
  literals directly to the TCP connector to close TOCTOU DNS rebinding windows.
  `allow_private_targets` is `false` by default and reserved for explicit tests or internal mirrors.
  Caller-supplied custom `reqwest::Client` or `HttpTransport` implementations own their own
  dialing, proxy routing, and redirect policy.
- **URL scheme and credential transport:** Custom base URLs and MaxMind download URLs require
  `http` or `https` with a non-empty host and no embedded userinfo. Requests transmitting provider
  credentials (tokens, license keys, or Basic Auth), custom base URLs carrying query strings, and
  MaxMind downloads require `https`. `IpInfoDriver` defaults to `https://ipinfo.io`. Token-free
  default endpoints for `ip_api` and `geo_plugin` use plain HTTP, which exposes looked-up IPs in
  transit and allows on-path tampering; choose an HTTPS provider or local MaxMind database when
  confidentiality or integrity matters.

### 2. Header spoofing

- **Forwarded headers (`X-Forwarded-For`, `Forwarded`):** Neither `laravel-rust-location-core` nor
  `laravel-rust-location` parses `X-Forwarded-For`, `Forwarded`, `X-Real-IP`, or `CF-Connecting-IP`.
  In `laravel-rust-location`, the client IP comes strictly from `Request::ip()`, which enforces the
  framework's `MiddlewareConfig::trust_proxies`. Direct peer verification reads only
  `ConnectInfo<SocketAddr>`.
- **Cloudflare `CF-IP*` headers:** `CloudflareDriver` fails closed by default and refuses `CF-*`
  headers unless the direct peer matches `CloudflareConfig::trusted_proxies`, or
  `trust_all_proxies` / `LocationRequest::trusted_proxy` is explicitly enabled. The driver rejects
  repeated `CF-*` values under the same header key, rejects non-ASCII or CR/LF values, and requires
  a two-letter ASCII country code excluding `XX` (and `T1`).
- **Default testing mode:** `testing_enabled` defaults to `false` with `testing_ip = None` so
  unconfigured production deployments never attribute visitors to a fixed address.
- **Test fake outside testing:** `LocationServiceProvider` and `testing::fake` reject test fakes
  (including `LocationFake::as_driver()` registered in `custom_drivers`) unless `APP_ENV=testing`.

### 3. Secret leakage in errors, logs, and memory

- All credentials (`SecretString`) wrap `zeroize::Zeroizing<String>`, redact to `"[REDACTED]"` in
  `Debug`, `Display`, and `Serialize`, and zeroize on drop.
- `HttpDriverConfig`, `MaxMindConfig`, `LocationManager`, `LocationConfig`, and `MaxMindSettings`
  omit credentials from `Debug`, `Display`, and `Serialize`.
- `LocationError::Http` and `sanitize_error` retain only the URL origin (`scheme://host[:port]`)
  and a safe error category, omitting paths, query strings, fragments, userinfo, and raw response
  bodies.
- `redact_url` strips userinfo and fragments and redacts query values outside the public allowlist
  (`fields`, `ip`, `edition_id`, `suffix`).

### 4. Unbounded responses, timeouts, and archive / MMDB parsing

- **Response size caps:** HTTP responses are streamed chunk by chunk with an explicit byte counter
  and rejected with `LocationError::ResponseTooLarge` as soon as the limit is exceeded (default
  1 MiB for JSON, 256 MiB for MaxMind archives, 512 MiB for extracted `.mmdb` databases).
- **Deadlines and cancellation:** `ReqwestTransport` enforces `connect_timeout`, `read_timeout`,
  `timeout`, and wraps the entire send + body stream in `tokio::time::timeout` capped by
  `LocationManager`'s `total_timeout`, dropping the future and closing the socket on timeout.
- **Tar archive extraction (`extract_mmdb_archive`):** Accepts only validated relative directories
  and regular files; rejects symlinks, hardlinks, FIFOs, devices, path traversal (`..`, absolute
  paths, `\`, `:`, NUL bytes), multiple `.mmdb` entries, zero `.mmdb` entries, oversized entries,
  non-zero trailing bytes after tar EOF, and gzip decompression bombs (draining through the gzip
  trailer to verify CRC32).
- **Atomic installation & sidecar hardening (`LocalMaxMindDatabase`):** Validates candidate bytes
  with `maxminddb::Reader::from_source` + `Reader::verify()` and checks `database_type` against
  `local_type` before writing a private temporary file in the destination directory and atomically
  renaming it under an exclusive `.lock` advisory file lock (`std::fs::File::lock`). On Unix,
  `.lock`, `.version`, and local `.mmdb` opens refuse symlinks (`O_NOFOLLOW`) and require regular
  files. Sidecar `.version` records both shared-storage version/timestamp and SHA-256 content
  digest. Note that `Reader::verify()` runs synchronously under the `.lock` lock.
- **Binary `.mmdb` parsing:** Delegated to the pure-Rust ISC-licensed `maxminddb` crate (default
  features, `#![forbid(unsafe_code)]` in our workspace).

## Fuzz targets

Six `libFuzzer` targets live under `fuzz/` with committed seed corpora:

- `parse_driver_responses` — JSON hydration across all eight HTTP drivers.
- `cloudflare_headers` — `CF-IP*` header parsing, repeated headers, peer/CIDR matching, and trusted-proxy gating.
- `maxmind_db` — `.mmdb` binary parsing and lookup decoding (City and Country).
- `maxmind_web_json` — MaxMind GeoIP2 Web Service JSON decoding and locale fallback.
- `extract_mmdb_archive` — gzip/tar `.mmdb` archive extraction hardening.
- `validate_ip` — IP validation, driver URL construction, and URL redaction.

## Application responsibilities

- Configure `MiddlewareConfig::trust_proxies` in Laravel for Rust with only the exact proxy
  IPs/CIDRs in front of your application.
- Configure `LOCATION_CLOUDFLARE_TRUSTED_PROXIES` with only your Cloudflare or edge proxy CIDRs
  before enabling the `cloudflare` driver, and ensure that edge proxy strips or overwrites
  client-supplied `CF-IP*` headers before forwarding requests.
- Place `MAXMIND_LOCAL_PATH` in an application-owned directory with trusted parent directories.
- Supply your own MaxMind `.mmdb` file and license key; never commit GeoLite2 databases to public
  repositories.
- Rate-limit endpoints that trigger external geolocation lookups to protect provider quotas.
