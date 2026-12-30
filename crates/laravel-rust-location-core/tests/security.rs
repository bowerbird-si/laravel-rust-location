//! Security, SSRF, secret redaction, archive hardening, MaxMind storage, and manager tests.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::header::{HeaderName, HeaderValue};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use laravel_rust_location_core::{
    CloudflareConfig, CloudflareDriver, Driver, FakeRule, HttpConfig, HttpDriverConfig, HttpRequest,
    HttpResponse, HttpTransport, Ip2LocationIoDriver, IpApiDriver, IpApiProDriver, IpDataDriver,
    IpInfoDriver, IpInfoLiteDriver, KloudendDriver, LocalMaxMindDatabase, LocationError, LocationFake,
    LocationManager, LocationRequest, LookupContext, MaxMindConfig, MaxMindDriver, MaxMindLocalType,
    Position, SecretString, StorageDisk, Updatable, UpdateStatus, allowed_target, extract_mmdb_archive,
    parse_trusted_proxies, redact_url, sanitize_error, url_origin, validate_base_url, validate_ip,
};

struct FnTransport<F>(F);

impl<F> HttpTransport for FnTransport<F>
where
    F: Fn(HttpRequest) -> Result<HttpResponse, LocationError> + Send + Sync,
{
    fn get<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, LocationError>> {
        let res = (self.0)(req);
        Box::pin(async move { res })
    }
}

#[derive(Default)]
struct MemoryDisk {
    entries: Mutex<BTreeMap<String, (Bytes, SystemTime)>>,
    read_count: AtomicUsize,
}

impl MemoryDisk {
    fn put_now(&self, path: &str, bytes: Bytes, ts: SystemTime) {
        self.entries
            .lock()
            .expect("lock disk")
            .insert(path.to_owned(), (bytes, ts));
    }

    fn reads(&self) -> usize {
        self.read_count.load(Ordering::SeqCst)
    }
}

impl StorageDisk for MemoryDisk {
    fn last_modified<'a>(
        &'a self,
        path: &'a str,
    ) -> BoxFuture<'a, Result<Option<SystemTime>, LocationError>> {
        let ts = self
            .entries
            .lock()
            .expect("lock disk")
            .get(path)
            .map(|(_, ts)| *ts);
        Box::pin(async move { Ok(ts) })
    }

    fn read<'a>(&'a self, path: &'a str, max_bytes: u64) -> BoxFuture<'a, Result<Bytes, LocationError>> {
        self.read_count.fetch_add(1, Ordering::SeqCst);
        let entry = self
            .entries
            .lock()
            .expect("lock disk")
            .get(path)
            .map(|(b, _)| b.clone());
        Box::pin(async move {
            let Some(bytes) = entry else {
                return Err(LocationError::NotFound);
            };
            if (bytes.len() as u64) > max_bytes {
                return Err(LocationError::ResponseTooLarge { limit: max_bytes });
            }
            Ok(bytes)
        })
    }

    fn write<'a>(&'a self, path: &'a str, contents: Bytes) -> BoxFuture<'a, Result<(), LocationError>> {
        let now = SystemTime::now();
        self.entries
            .lock()
            .expect("lock disk")
            .insert(path.to_owned(), (contents, now));
        Box::pin(async move { Ok(()) })
    }
}

fn synthetic_city_mmdb() -> Vec<u8> {
    let mut entries = BTreeMap::new();
    entries.insert(
        "192.0.2.0/24".to_owned(),
        json!({
            "city": { "names": { "en": "Exampleford" } },
            "country": { "iso_code": "GB", "names": { "en": "United Kingdom" } },
            "location": {
                "latitude": { "__type": "double", "value": 51.75 },
                "longitude": { "__type": "double", "value": -1.25 },
                "time_zone": "Europe/London"
            }
        }),
    );
    common::build_synthetic_mmdb("GeoLite2-City", &["en".to_owned()], &entries)
}

fn synthetic_country_mmdb() -> Vec<u8> {
    let mut entries = BTreeMap::new();
    entries.insert(
        "192.0.2.0/24".to_owned(),
        json!({
            "country": { "iso_code": "GB", "names": { "en": "United Kingdom" } }
        }),
    );
    common::build_synthetic_mmdb("GeoLite2-Country", &["en".to_owned()], &entries)
}

#[test]
fn ip_validation_and_token_encoding() {
    assert!(validate_ip("192.0.2.10").is_ok());
    assert!(validate_ip("2001:db8::1").is_ok());
    for bad in [
        "",
        "   ",
        "192.0.2.10/24",
        "192.0.2.10?foo=bar",
        "192.0.2.10#frag",
        "192.0.2.10@evil",
        "fe80::1%eth0",
        "192.0.2.10\r\nX-Injected: 1",
        "example.test",
    ] {
        assert_eq!(validate_ip(bad), Err(LocationError::InvalidIp), "ip={bad:?}");
    }

    let driver = IpApiProDriver::new(HttpDriverConfig::new().with_token("tok&extra=1/2#frag"));
    let url = driver.url("192.0.2.10").expect("build encoded url");
    assert!(url.starts_with("https://pro.ip-api.com/json/192.0.2.10?key=tok%26extra%3D1%2F2%23frag"));
}

#[test]
fn iana_special_purpose_egress_policy_blocks_all_ranges() {
    let blocked = [
        "0.0.0.1",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.0.0.1",
        "192.0.2.1",
        "192.31.196.1",
        "192.52.193.1",
        "192.88.99.1",
        "192.168.1.1",
        "192.175.48.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:192.175.48.1",
        "64:ff9b::1",
        "64:ff9b:1::1",
        "100::1",
        "100:0:0:1::1",
        "2001::1",
        "2001:db8::1",
        "2002::1",
        "2620:4f:8000::1",
        "3fff::1",
        "5f00::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "ff02::1",
    ];
    for raw in blocked {
        let ip = IpAddr::from_str(raw).expect("parse ip");
        assert!(!allowed_target(ip), "expected {raw} to be blocked");
    }

    for public in ["93.184.216.34", "1.1.1.1", "2606:2800:220:1:248:1893:25c8:1946"] {
        let ip = IpAddr::from_str(public).expect("parse public ip");
        assert!(allowed_target(ip), "expected {public} to be allowed");
    }
}

#[tokio::test]
async fn credential_bearing_requests_require_https() {
    let http_base = HttpDriverConfig::new()
        .with_base_url("http://geo.example.test")
        .with_token("secret-token-value");

    assert!(matches!(
        IpApiProDriver::new(http_base.clone()).url("192.0.2.10"),
        Err(LocationError::UnsafeUrl { .. })
    ));
    assert!(matches!(
        IpDataDriver::new(http_base.clone()).url("192.0.2.10"),
        Err(LocationError::UnsafeUrl { .. })
    ));
    assert!(matches!(
        Ip2LocationIoDriver::new(http_base.clone()).url("192.0.2.10"),
        Err(LocationError::UnsafeUrl { .. })
    ));
    assert!(matches!(
        IpInfoDriver::new(http_base.clone()).url("192.0.2.10"),
        Err(LocationError::UnsafeUrl { .. })
    ));
    assert!(matches!(
        IpInfoLiteDriver::new(http_base.clone()).url("192.0.2.10"),
        Err(LocationError::UnsafeUrl { .. })
    ));
    assert!(matches!(
        KloudendDriver::new(http_base).url("192.0.2.10"),
        Err(LocationError::UnsafeUrl { .. })
    ));

    // Custom base URLs containing query strings also require HTTPS.
    let http_with_query = HttpDriverConfig::new().with_base_url("http://geo.example.test?api_key=abc");
    assert!(matches!(
        IpApiDriver::new(http_with_query).url("192.0.2.10"),
        Err(LocationError::UnsafeUrl { .. })
    ));

    // IpInfo defaults to HTTPS even without a token.
    let default_ipinfo = IpInfoDriver::default().url("192.0.2.10").expect("ipinfo url");
    assert!(default_ipinfo.starts_with("https://ipinfo.io/"));

    // MaxMind web over plain HTTP is rejected.
    let mm_web = MaxMindDriver::new(
        MaxMindConfig::new()
            .with_web_enabled(true)
            .with_web_base_url("http://maxmind.example.test")
            .with_web_user_id("12345")
            .with_license_key("secret-mm-key"),
    );
    let err = mm_web
        .lookup(&LookupContext::new(), &LocationRequest::for_ip("192.0.2.10"))
        .await
        .expect_err("plain HTTP MaxMind web must fail");
    assert!(matches!(err, LocationError::UnsafeUrl { .. }));

    // MaxMind download over plain HTTP is rejected.
    let dir = tempfile::tempdir().expect("tempdir");
    let mm_dl = MaxMindDriver::new(
        MaxMindConfig::new()
            .with_local_path(dir.path().join("GeoLite2-City.mmdb"))
            .with_download_url("http://downloads.example.test/db.tar.gz?key={key}")
            .with_license_key("secret-mm-key"),
    );
    let err = mm_dl.update().await.expect_err("plain HTTP download must fail");
    assert!(matches!(err, LocationError::UnsafeUrl { .. }));

    // Base URL with embedded userinfo is rejected.
    assert!(matches!(
        validate_base_url("https://user:pass@geo.example.test"),
        Err(LocationError::UnsafeUrl { .. })
    ));
}

#[test]
fn secret_redaction_across_debug_display_json_and_urls() {
    let secret = "super-secret-api-token-9876";
    let secret_str = SecretString::new(secret);
    assert!(!format!("{secret_str:?}").contains(secret));
    assert!(!format!("{secret_str}").contains(secret));
    assert!(!serde_json::to_string(&secret_str).expect("json").contains(secret));

    let driver_cfg = HttpDriverConfig::new()
        .with_base_url("https://geo.example.test/path-secret-aaa?sig=query-secret-bbb")
        .with_token(secret);
    let driver_dbg = format!("{driver_cfg:?}");
    let driver_json = serde_json::to_string(&driver_cfg).expect("json");
    for needle in [secret, "path-secret-aaa", "query-secret-bbb"] {
        assert!(!driver_dbg.contains(needle), "Debug leaked {needle}");
        assert!(!driver_json.contains(needle), "Serialize leaked {needle}");
    }

    let driver = IpApiProDriver::new(driver_cfg);
    assert!(!format!("{driver:?}").contains(secret));

    let mm_cfg = MaxMindConfig::new()
        .with_license_key(secret)
        .with_web_user_id("acct-secret-id")
        .with_web_host(r"geoip.example.test\backslash-secret-ccc")
        .with_web_base_url("https://geoip.example.test/web-path-eee?sig=web-query-fff")
        .with_download_url("https://download.example.test/dl-path-ggg?sig=dl-query-hhh&license_key={key}");
    let mm_dbg = format!("{mm_cfg:?}");
    for needle in [
        secret,
        "acct-secret-id",
        "backslash-secret-ccc",
        "geoip.example.test",
        "web-path-eee",
        "web-query-fff",
        "dl-path-ggg",
        "dl-query-hhh",
    ] {
        assert!(!mm_dbg.contains(needle), "MaxMindConfig Debug leaked {needle}");
    }

    // LocationRequest and HttpResponse Debug omit raw header values, Location headers, and bodies.
    let req_with_auth = LocationRequest::for_ip("192.0.2.10").with_header(
        HeaderName::from_static("authorization"),
        HeaderValue::from_static("Bearer header-secret-iii"),
    );
    assert!(!format!("{req_with_auth:?}").contains("header-secret-iii"));
    let resp_with_presigned = HttpResponse::redirect(
        302,
        "https://cdn.example.test/presigned?X-Amz-Signature=presigned-secret-jjj",
    );
    assert!(!format!("{resp_with_presigned:?}").contains("presigned-secret-jjj"));
    let resp_with_body = HttpResponse::new(200, "raw-body-secret-kkk");
    assert!(!format!("{resp_with_body:?}").contains("raw-body-secret-kkk"));

    let manager = LocationManager::builder()
        .driver(driver)
        .fallback(MaxMindDriver::new(mm_cfg))
        .build()
        .expect("build manager");
    assert!(!format!("{manager:?}").contains(secret));
    assert!(!format!("{manager}").contains(secret));
    assert!(!serde_json::to_string(&manager).expect("json").contains(secret));

    let url = "https://user:pass@pro.ip-api.com/json/192.0.2.10?key=super-secret&fields=country,city&custom=hide#frag";
    let redacted = redact_url(url);
    assert!(!redacted.contains("super-secret"));
    assert!(!redacted.contains("user:pass"));
    assert!(!redacted.contains("hide"));
    assert!(!redacted.contains("#frag"));
    assert!(redacted.contains("key=REDACTED"));
    assert!(redacted.contains("fields=country%2Ccity") || redacted.contains("fields=country,city"));

    assert_eq!(url_origin(url), "https://pro.ip-api.com");
    let sanitized = sanitize_error(url, &LocationError::Timeout { operation: "request" });
    assert_eq!(sanitized, "request https://pro.ip-api.com: operation timed out");
    assert!(!sanitized.contains("super-secret"));
    assert!(!sanitized.contains("/json/"));
}

#[tokio::test]
async fn cloudflare_trusted_proxy_and_header_hardening() {
    let (prefixes, trust_all) =
        parse_trusted_proxies(["192.0.2.0/24", "2001:db8::/32"]).expect("parse proxies");
    assert!(!trust_all);
    let driver = CloudflareDriver::new(CloudflareConfig::new().with_trusted_proxies(prefixes));

    let base_req = LocationRequest::for_ip("203.0.113.10")
        .with_header(
            HeaderName::from_static("cf-ipcountry"),
            HeaderValue::from_static("GB"),
        )
        .with_header(
            HeaderName::from_static("cf-ipcity"),
            HeaderValue::from_static("Exampleford"),
        );

    // Untrusted peer is rejected (fail closed).
    let untrusted = base_req.clone().with_peer_addr("198.51.100.5:443");
    assert!(matches!(
        driver.lookup(&LookupContext::new(), &untrusted).await,
        Err(LocationError::UntrustedProxy { driver: "cloudflare" })
    ));

    // Trusted peer succeeds (including IPv4-mapped IPv6).
    let trusted = base_req.clone().with_peer_addr("[::ffff:192.0.2.5]:443");
    let pos = driver
        .lookup(&LookupContext::new(), &trusted)
        .await
        .expect("lookup ok")
        .expect("position");
    assert_eq!(pos.country_code.as_deref(), Some("GB"));
    assert_eq!(pos.city_name.as_deref(), Some("Exampleford"));

    // Repeated CF-IPCountry header is rejected as ambiguous.
    let dup = trusted.clone().with_header(
        HeaderName::from_static("cf-ipcountry"),
        HeaderValue::from_static("US"),
    );
    assert!(matches!(
        driver.lookup(&LookupContext::new(), &dup).await,
        Err(LocationError::NotFound)
    ));

    // Invalid country codes (XX, T1, 1A, USA) are rejected.
    for bad in ["XX", "xx", "T1", "1A", "USA", "G", ""] {
        let req = LocationRequest::for_ip("203.0.113.10")
            .with_peer_addr("192.0.2.5:443")
            .with_header(
                HeaderName::from_static("cf-ipcountry"),
                HeaderValue::from_str(bad).expect("header val"),
            );
        assert!(
            matches!(
                driver.lookup(&LookupContext::new(), &req).await,
                Err(LocationError::NotFound)
            ),
            "expected country code {bad:?} to be rejected"
        );
    }

    // Invalid CIDR entry fails parse_trusted_proxies.
    assert!(matches!(
        parse_trusted_proxies(["not-a-cidr"]),
        Err(LocationError::InvalidConfig { .. })
    ));

    // IPv4-mapped IPv6 CIDR is normalized to IPv4 and matches both IPv4 and mapped IPv6 peers.
    let (mapped_prefixes, _) = parse_trusted_proxies(["::ffff:192.0.2.0/120"]).expect("parse mapped CIDR");
    let mapped_driver = CloudflareDriver::new(CloudflareConfig::new().with_trusted_proxies(mapped_prefixes));
    let v4_peer = base_req.clone().with_peer_addr("192.0.2.5:443");
    assert!(
        mapped_driver
            .lookup(&LookupContext::new(), &v4_peer)
            .await
            .is_ok()
    );
    let v6_mapped_peer = base_req.clone().with_peer_addr("[::ffff:192.0.2.5]:443");
    assert!(
        mapped_driver
            .lookup(&LookupContext::new(), &v6_mapped_peer)
            .await
            .is_ok()
    );
    assert!(matches!(
        parse_trusted_proxies(["::ffff:192.0.2.0/64"]),
        Err(LocationError::InvalidConfig { .. })
    ));

    // IPv6-only networks (::/0, ::/64) must NEVER match native IPv4 peers.
    for v6_cidr in ["::/0", "::/64"] {
        let (v6_only, _) = parse_trusted_proxies([v6_cidr]).expect("parse v6 CIDR");
        let v6_driver = CloudflareDriver::new(CloudflareConfig::new().with_trusted_proxies(v6_only));
        let native_v4 = base_req.clone().with_peer_addr("192.0.2.5:443");
        assert!(
            matches!(
                v6_driver.lookup(&LookupContext::new(), &native_v4).await,
                Err(LocationError::UntrustedProxy { driver: "cloudflare" })
            ),
            "IPv6-only CIDR {v6_cidr} must not trust native IPv4 peer"
        );
    }
}

#[tokio::test]
async fn reqwest_transport_blocks_loopback_redirects_oversized_and_timeouts() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");

    let server = tokio::spawn(async move {
        for _ in 0..6 {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /redirect/") {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/other\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await;
                } else if req.starts_with("GET /large/") {
                    let body = "a".repeat(2048);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                } else if req.starts_with("GET /chunked/") {
                    let chunk = "b".repeat(400);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                        chunk.len(),
                        chunk,
                        chunk.len(),
                        chunk
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                } else if req.starts_with("GET /slow/") {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                } else {
                    let body = r#"{"country":"Exampleland","countryCode":"EX"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    // 1. Default transport blocks loopback (SSRF defense).
    let blocked_driver = IpApiDriver::new(HttpDriverConfig::new().with_base_url(format!("http://{addr}")));
    let err = blocked_driver
        .lookup(&LookupContext::new(), &LocationRequest::for_ip("192.0.2.10"))
        .await
        .expect_err("loopback must be blocked by default");
    assert_eq!(err, LocationError::SsrfBlocked);

    // 2. With allow_private_targets, valid response succeeds.
    let ok_driver = IpApiDriver::new(
        HttpDriverConfig::new()
            .with_base_url(format!("http://{addr}"))
            .with_http(HttpConfig::default().with_allow_private_targets(true)),
    );
    let pos = ok_driver
        .lookup(&LookupContext::new(), &LocationRequest::for_ip("192.0.2.10"))
        .await
        .expect("ok lookup")
        .expect("position");
    assert_eq!(pos.country_code.as_deref(), Some("EX"));

    // 3. Lookups refuse redirects (302 is returned as non-2xx HTTP error, never followed).
    let redirect_driver = IpApiDriver::new(
        HttpDriverConfig::new()
            .with_base_url(format!("http://{addr}/redirect"))
            .with_http(HttpConfig::default().with_allow_private_targets(true)),
    );
    let err = redirect_driver
        .lookup(&LookupContext::new(), &LocationRequest::for_ip("192.0.2.10"))
        .await
        .expect_err("redirect must not be followed");
    assert!(matches!(
        err,
        LocationError::Http {
            status: Some(302),
            ..
        }
    ));

    // 4. Oversized body returns ResponseTooLarge.
    let large_driver = IpApiDriver::new(
        HttpDriverConfig::new()
            .with_base_url(format!("http://{addr}/large"))
            .with_http(
                HttpConfig::default()
                    .with_allow_private_targets(true)
                    .with_max_response_bytes(512),
            ),
    );
    let err = large_driver
        .lookup(&LookupContext::new(), &LocationRequest::for_ip("192.0.2.10"))
        .await
        .expect_err("oversized body must fail");
    assert_eq!(err, LocationError::ResponseTooLarge { limit: 512 });

    // 5. Streamed chunked response without Content-Length exceeding cap returns ResponseTooLarge.
    let chunked_driver = IpApiDriver::new(
        HttpDriverConfig::new()
            .with_base_url(format!("http://{addr}/chunked"))
            .with_http(
                HttpConfig::default()
                    .with_allow_private_targets(true)
                    .with_max_response_bytes(512),
            ),
    );
    let err = chunked_driver
        .lookup(&LookupContext::new(), &LocationRequest::for_ip("192.0.2.10"))
        .await
        .expect_err("chunked overflow must fail");
    assert_eq!(err, LocationError::ResponseTooLarge { limit: 512 });

    // 6. Slow upstream hits timeout promptly.
    let slow_driver = IpApiDriver::new(
        HttpDriverConfig::new()
            .with_base_url(format!("http://{addr}/slow"))
            .with_http(
                HttpConfig::default()
                    .with_allow_private_targets(true)
                    .with_timeout(Duration::from_millis(120)),
            ),
    );
    let err = slow_driver
        .lookup(&LookupContext::new(), &LocationRequest::for_ip("192.0.2.10"))
        .await
        .expect_err("slow server must time out");
    assert!(matches!(err, LocationError::Timeout { .. }));

    // 7. Stalled TLS handshake times out promptly and does not hang.
    let tls_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tls");
    let tls_addr = tls_listener.local_addr().expect("tls addr");
    let tls_server = tokio::spawn(async move {
        if let Ok((_sock, _)) = tls_listener.accept().await {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
    let tls_driver = IpInfoDriver::new(
        HttpDriverConfig::new()
            .with_base_url(format!("https://{tls_addr}"))
            .with_http(
                HttpConfig::default()
                    .with_allow_private_targets(true)
                    .with_connect_timeout(Duration::from_millis(120))
                    .with_timeout(Duration::from_millis(150)),
            ),
    );
    let err = tls_driver
        .lookup(&LookupContext::new(), &LocationRequest::for_ip("192.0.2.10"))
        .await
        .expect_err("stalled TLS handshake must time out");
    assert!(matches!(err, LocationError::Timeout { .. }));

    tls_server.abort();
    server.abort();
}

#[tokio::test]
async fn maxmind_web_auth_redaction_and_local_type_validation() {
    let seen_auth = Arc::new(Mutex::new(None::<(String, String)>));
    let seen_url = Arc::new(Mutex::new(None::<String>));
    let seen_auth_clone = Arc::clone(&seen_auth);
    let seen_url_clone = Arc::clone(&seen_url);
    let transport = Arc::new(FnTransport(move |req: HttpRequest| {
        *seen_url_clone.lock().expect("lock url") = Some(req.url.to_string());
        if let Some((u, p)) = req.basic_auth {
            *seen_auth_clone.lock().expect("lock auth") =
                Some((u.expose().to_owned(), p.expose().to_owned()));
        }
        Ok(HttpResponse::new(
            200,
            r#"{"country":{"iso_code":"GB","names":{"de":"Vereinigtes Koenigreich","en":"United Kingdom"}},"city":{"names":{"en":"Webville"}}}"#,
        ))
    }));

    let driver = MaxMindDriver::new(
        MaxMindConfig::new()
            .with_web_enabled(true)
            .with_web_host("custom-geoip.example.test:8443")
            .with_locales(vec!["de".to_owned()])
            .with_web_user_id("acct-42")
            .with_license_key("mm-secret-key")
            .with_http(HttpConfig::default().with_transport(transport)),
    );
    let pos = driver
        .lookup(&LookupContext::new(), &LocationRequest::for_ip("192.0.2.10"))
        .await
        .expect("web lookup")
        .expect("pos");
    assert_eq!(pos.country_name.as_deref(), Some("Vereinigtes Koenigreich"));
    assert_eq!(pos.city_name.as_deref(), Some("Webville"));
    assert_eq!(
        *seen_url.lock().expect("lock url"),
        Some("https://custom-geoip.example.test:8443/geoip/v2.1/city/192.0.2.10".to_owned())
    );
    assert_eq!(
        *seen_auth.lock().expect("lock"),
        Some(("acct-42".to_owned(), "mm-secret-key".to_owned()))
    );

    // Missing MaxMind web credentials must fail before contacting the transport.
    let called = Arc::new(AtomicUsize::new(0));
    let called_clone = Arc::clone(&called);
    let no_call_transport = Arc::new(FnTransport(move |_req: HttpRequest| {
        called_clone.fetch_add(1, Ordering::SeqCst);
        Ok(HttpResponse::new(200, "{}"))
    }));
    let missing_creds = MaxMindDriver::new(
        MaxMindConfig::new()
            .with_web_enabled(true)
            .with_http(HttpConfig::default().with_transport(no_call_transport)),
    );
    let err = missing_creds
        .lookup(&LookupContext::new(), &LocationRequest::for_ip("192.0.2.10"))
        .await
        .expect_err("missing web credentials must fail");
    assert!(matches!(err, LocationError::InvalidConfig { .. }));
    assert_eq!(called.load(Ordering::SeqCst), 0);

    // Local type validation: opening a Country database with LocalType::City must fail.
    let dir = tempfile::tempdir().expect("tempdir");
    let country_path = dir.path().join("GeoLite2-Country.mmdb");
    fs::write(&country_path, synthetic_country_mmdb()).expect("write country db");

    let mismatched = MaxMindDriver::new(
        MaxMindConfig::new()
            .with_local_type(MaxMindLocalType::City)
            .with_local_path(&country_path),
    );
    let err = mismatched
        .lookup(&LookupContext::new(), &LocationRequest::for_ip("192.0.2.10"))
        .await
        .expect_err("type mismatch must fail");
    assert!(matches!(err, LocationError::DatabaseInvalid { .. }));

    // Installing a Country DB into a City-configured cache must also fail before replacement.
    let cache = LocalMaxMindDatabase::from_config(
        &MaxMindConfig::new()
            .with_local_type(MaxMindLocalType::City)
            .with_local_path(dir.path().join("GeoLite2-City.mmdb")),
    );
    let err = cache
        .install_bytes(Bytes::from(synthetic_country_mmdb()))
        .await
        .expect_err("install type mismatch must fail");
    assert!(matches!(err, LocationError::DatabaseInvalid { .. }));
    assert!(!dir.path().join("GeoLite2-City.mmdb").exists());
}

#[tokio::test]
async fn maxmind_storage_refresh_atomic_install_and_update_redirects() {
    let dir = tempfile::tempdir().expect("tempdir");
    let local_path = dir.path().join("GeoLite2-City.mmdb");
    let disk = Arc::new(MemoryDisk::default());
    let city_bytes = Bytes::from(synthetic_city_mmdb());

    let cfg = MaxMindConfig::new()
        .with_local_path(&local_path)
        .with_storage_disk(Arc::clone(&disk) as Arc<dyn StorageDisk>)
        .with_storage_ttl(Duration::from_secs(60));
    let cache = LocalMaxMindDatabase::from_config(&cfg);

    // Initial publish from remote disk on first path() call.
    disk.put_now(
        "maxmind/GeoLite2-City.mmdb",
        city_bytes.clone(),
        SystemTime::now(),
    );
    let resolved = cache.path().await;
    assert_eq!(resolved, local_path);
    assert!(local_path.exists());
    assert_eq!(disk.reads(), 1);

    // Second path() within TTL does not hit disk again.
    let _ = cache.path().await;
    assert_eq!(disk.reads(), 1);

    // Single-hop HTTPS redirect handoff in MaxMindDriver::update.
    let archive_bytes = Bytes::from(common::build_tar_gz(&[(
        "GeoLite2-City_20261214/GeoLite2-City.mmdb",
        &city_bytes,
    )]));
    let archive_clone = archive_bytes.clone();
    let calls = Arc::new(Mutex::new(Vec::<String>::new()));
    let calls_clone = Arc::clone(&calls);

    let redirect_transport = Arc::new(FnTransport(move |req: HttpRequest| {
        calls_clone.lock().expect("lock").push(req.url.to_string());
        if req.url.host_str() == Some("download.maxmind.com") {
            Ok(HttpResponse::redirect(
                302,
                "https://cdn.example.test/presigned/city.tar.gz?sig=ok",
            ))
        } else {
            Ok(HttpResponse::new(200, archive_clone.clone()))
        }
    }));

    let update_path = dir.path().join("updated/GeoLite2-City.mmdb");
    let updater = MaxMindDriver::new(
        MaxMindConfig::new()
            .with_local_path(&update_path)
            .with_license_key("secret-dl-key")
            .with_http(HttpConfig::default().with_transport(redirect_transport)),
    );
    updater.update().await.expect("update with redirect");
    assert!(update_path.exists());
    assert_eq!(calls.lock().expect("lock").len(), 2);

    // Redirect reflecting the license key must be rejected.
    let reflect_transport = Arc::new(FnTransport(|_req: HttpRequest| {
        Ok(HttpResponse::redirect(
            302,
            "https://cdn.example.test/presigned?leaked=secret-dl-key",
        ))
    }));
    let reflect_driver = MaxMindDriver::new(
        MaxMindConfig::new()
            .with_local_path(dir.path().join("reflected.mmdb"))
            .with_license_key("secret-dl-key")
            .with_http(HttpConfig::default().with_transport(reflect_transport)),
    );
    let err = reflect_driver
        .update()
        .await
        .expect_err("reflected license key in redirect must fail");
    assert!(matches!(err, LocationError::UnsafeUrl { .. }));
}

#[test]
fn archive_extraction_rejects_unsafe_tar_archives() {
    let valid_mmdb = synthetic_city_mmdb();

    // 1. Multiple .mmdb entries rejected.
    let multi = common::build_tar_gz(&[("dir/one.mmdb", &valid_mmdb), ("dir/two.mmdb", &valid_mmdb)]);
    assert!(matches!(
        extract_mmdb_archive(&multi, 10 << 20),
        Err(LocationError::ArchiveInvalid { .. })
    ));

    // 2. Zero .mmdb entries rejected.
    let empty = common::build_tar_gz(&[("dir/README.txt", b"hello")]);
    assert!(matches!(
        extract_mmdb_archive(&empty, 10 << 20),
        Err(LocationError::ArchiveInvalid { .. })
    ));

    // 3. Symlink entry rejected.
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        header.set_cksum();
        builder
            .append_link(&mut header, "dir/evil.mmdb", "/etc/passwd")
            .expect("append symlink");
        builder.finish().expect("finish tar");
    }
    let sym_gz = common::gzip_bytes(&tar_buf);
    assert!(matches!(
        extract_mmdb_archive(&sym_gz, 10 << 20),
        Err(LocationError::ArchiveInvalid { .. })
    ));

    // 4. Non-zero trailing bytes after tar EOF rejected.
    let mut tar_trailing = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_trailing);
        let mut header = tar::Header::new_gnu();
        header.set_size(valid_mmdb.len() as u64);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_cksum();
        builder
            .append_data(&mut header, "dir/city.mmdb", valid_mmdb.as_slice())
            .expect("append data");
        builder.finish().expect("finish tar");
    }
    tar_trailing.extend_from_slice(b"trailing-garbage");
    let trailing_gz = common::gzip_bytes(&tar_trailing);
    assert!(matches!(
        extract_mmdb_archive(&trailing_gz, 10 << 20),
        Err(LocationError::ArchiveInvalid { .. })
    ));

    // 5. Concatenated second gzip member rejected.
    let valid_gz = common::build_tar_gz(&[("dir/city.mmdb", &valid_mmdb)]);
    let mut multi_member = valid_gz.clone();
    multi_member.extend_from_slice(&common::gzip_bytes(b"extra-member-payload"));
    assert!(matches!(
        extract_mmdb_archive(&multi_member, 10 << 20),
        Err(LocationError::ArchiveInvalid { .. })
    ));

    // 6. Arbitrary trailing suffix after gzip trailer rejected.
    let mut suffix_gz = valid_gz;
    suffix_gz.extend_from_slice(b"trailing-compressed-suffix");
    assert!(matches!(
        extract_mmdb_archive(&suffix_gz, 10 << 20),
        Err(LocationError::ArchiveInvalid { .. })
    ));

    // 7. Absolute root directory entry `/` rejected.
    let mut tar_abs_dir = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_abs_dir);
        let mut dir_hdr = tar::Header::new_gnu();
        dir_hdr.set_entry_type(tar::EntryType::Directory);
        dir_hdr.set_size(0);
        dir_hdr.set_mode(0o755);
        dir_hdr.as_gnu_mut().expect("gnu").name[0] = b'/';
        dir_hdr.set_cksum();
        builder
            .append(&dir_hdr, std::io::empty())
            .expect("append root dir");
        let mut file_hdr = tar::Header::new_gnu();
        file_hdr.set_size(valid_mmdb.len() as u64);
        file_hdr.set_mode(0o644);
        file_hdr.set_entry_type(tar::EntryType::Regular);
        file_hdr.set_cksum();
        builder
            .append_data(&mut file_hdr, "dir/city.mmdb", valid_mmdb.as_slice())
            .expect("append mmdb");
        builder.finish().expect("finish tar");
    }
    let abs_dir_gz = common::gzip_bytes(&tar_abs_dir);
    assert!(matches!(
        extract_mmdb_archive(&abs_dir_gz, 10 << 20),
        Err(LocationError::ArchiveInvalid { .. })
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn maxmind_sidecar_symlinks_rejected_on_unix() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("GeoLite2-City.mmdb");
    let target = dir.path().join("victim.txt");
    fs::write(&target, b"victim").expect("write victim");
    symlink(&target, dir.path().join("GeoLite2-City.mmdb.lock")).expect("symlink lock");

    let cache = LocalMaxMindDatabase::from_config(&MaxMindConfig::new().with_local_path(&db_path));
    let err = cache
        .install_bytes(Bytes::from(synthetic_city_mmdb()))
        .await
        .expect_err("symlink .lock must be rejected");
    assert!(matches!(err, LocationError::DatabaseInvalid { .. }));
    assert_eq!(fs::read(&target).expect("read victim"), b"victim");
}

#[tokio::test]
async fn manager_set_driver_update_and_fake_forwarding() {
    let primary = CloudflareDriver::new(CloudflareConfig::new());
    let fallback = IpApiDriver::default();
    let manager = LocationManager::builder()
        .driver(primary)
        .fallback(fallback)
        .build()
        .expect("build manager");
    assert_eq!(manager.driver_names(), vec!["cloudflare", "ip_api"]);

    // set_driver swaps primary while keeping fallbacks and updating drivers().
    manager.set_driver(Arc::new(IpInfoDriver::default()));
    assert_eq!(manager.driver_names(), vec!["ip_info", "ip_api"]);

    // Ordered fake forwards drivers() to the attached manager.
    let fake = LocationFake::ordered(vec![
        FakeRule::new("192.0.2.*", Position::new().with_country_code("FIRST")),
        FakeRule::new("192.0.2.10", Position::new().with_country_code("SECOND")),
    ])
    .with_manager(manager.clone());
    assert_eq!(fake.drivers().len(), 2);
    assert_eq!(fake.drivers()[0].name(), "ip_info");
    let hit = fake.get(Some("192.0.2.10")).expect("fake hit");
    assert_eq!(hit.country_code.as_deref(), Some("FIRST"));
    assert_eq!(fake.lookups(), vec!["192.0.2.10"]);
    fake.reset();
    assert!(fake.lookups().is_empty());
    assert!(fake.as_driver().is_fake());

    // Manager::update runs updatable drivers in order and stops on first failure.
    let dir = tempfile::tempdir().expect("tempdir");
    let city_bytes = Bytes::from(synthetic_city_mmdb());
    let archive = Bytes::from(common::build_tar_gz(&[("city.mmdb", &city_bytes)]));
    let ok_transport = Arc::new(FnTransport(move |_| Ok(HttpResponse::new(200, archive.clone()))));
    let fail_transport = Arc::new(FnTransport(|_| Ok(HttpResponse::new(500, "err"))));

    let mm_ok = MaxMindDriver::new(
        MaxMindConfig::new()
            .with_local_path(dir.path().join("first.mmdb"))
            .with_license_key("k")
            .with_http(HttpConfig::default().with_transport(ok_transport)),
    );
    let mm_fail = MaxMindDriver::new(
        MaxMindConfig::new()
            .with_local_path(dir.path().join("second.mmdb"))
            .with_license_key("k")
            .with_http(HttpConfig::default().with_transport(fail_transport)),
    );
    let update_mgr = LocationManager::builder()
        .driver(mm_ok)
        .fallback(mm_fail)
        .build()
        .expect("build update manager");
    let mut events = Vec::new();
    let res = update_mgr
        .update(|name, status| events.push((name.to_owned(), status)))
        .await;
    assert!(res.is_err());
    assert_eq!(
        events,
        vec![
            ("maxmind".to_owned(), UpdateStatus::Updating),
            ("maxmind".to_owned(), UpdateStatus::Updated),
            ("maxmind".to_owned(), UpdateStatus::Updating),
            ("maxmind".to_owned(), UpdateStatus::Failed),
        ]
    );

    // Position::make smoke check with empty/null attributes.
    let mut attrs = Map::new();
    attrs.insert("ip".to_owned(), Value::String("192.0.2.1".to_owned()));
    assert!(Position::make(&attrs).is_empty());
}

struct DelayedDisk {
    data: Bytes,
    delay: Duration,
    reads: AtomicUsize,
}

impl StorageDisk for DelayedDisk {
    fn last_modified<'a>(
        &'a self,
        _path: &'a str,
    ) -> BoxFuture<'a, Result<Option<SystemTime>, LocationError>> {
        let delay = self.delay;
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            Ok(Some(SystemTime::now()))
        })
    }

    fn read<'a>(&'a self, _path: &'a str, _max_bytes: u64) -> BoxFuture<'a, Result<Bytes, LocationError>> {
        let delay = self.delay;
        let data = self.data.clone();
        self.reads.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            Ok(data)
        })
    }

    fn write<'a>(&'a self, _path: &'a str, _contents: Bytes) -> BoxFuture<'a, Result<(), LocationError>> {
        Box::pin(async move { Ok(()) })
    }
}

struct StalledDisk;

impl StorageDisk for StalledDisk {
    fn last_modified<'a>(
        &'a self,
        _path: &'a str,
    ) -> BoxFuture<'a, Result<Option<SystemTime>, LocationError>> {
        Box::pin(async move { std::future::pending().await })
    }

    fn read<'a>(&'a self, _path: &'a str, _max_bytes: u64) -> BoxFuture<'a, Result<Bytes, LocationError>> {
        Box::pin(async move { std::future::pending().await })
    }

    fn write<'a>(&'a self, _path: &'a str, _contents: Bytes) -> BoxFuture<'a, Result<(), LocationError>> {
        Box::pin(async move { std::future::pending().await })
    }
}

#[tokio::test(flavor = "current_thread")]
async fn maxmind_concurrent_cold_cache_single_thread_and_stalled_storage() {
    let dir = tempfile::tempdir().expect("tempdir");
    let local_path = dir.path().join("GeoLite2-City.mmdb");
    let disk = Arc::new(DelayedDisk {
        data: Bytes::from(synthetic_city_mmdb()),
        delay: Duration::from_millis(25),
        reads: AtomicUsize::new(0),
    });

    let driver = MaxMindDriver::new(
        MaxMindConfig::new()
            .with_local_path(&local_path)
            .with_storage_disk(Arc::clone(&disk) as Arc<dyn StorageDisk>)
            .with_storage_ttl(Duration::from_secs(60)),
    );
    let mgr = LocationManager::builder()
        .driver(driver)
        .total_timeout(Duration::from_secs(2))
        .build()
        .expect("build manager");

    // Two overlapping cold-cache lookups on a single-worker executor must not deadlock.
    let (res_a, res_b) = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(mgr.get(Some("192.0.2.10")), mgr.get(Some("192.0.2.20")))
    })
    .await
    .expect("concurrent cold-cache lookups must not deadlock");
    assert_eq!(res_a.expect("pos a").city_name.as_deref(), Some("Exampleford"));
    assert_eq!(res_b.expect("pos b").city_name.as_deref(), Some("Exampleford"));
    assert_eq!(disk.reads.load(Ordering::SeqCst), 1);

    // Cold-cache lookup against stalled storage must respect total_timeout.
    let cold_path = dir.path().join("cold/GeoLite2-City.mmdb");
    let stalled_cold = LocationManager::builder()
        .driver(MaxMindDriver::new(
            MaxMindConfig::new()
                .with_local_path(&cold_path)
                .with_storage_disk(Arc::new(StalledDisk))
                .with_storage_ttl(Duration::from_millis(1)),
        ))
        .total_timeout(Duration::from_millis(80))
        .build()
        .expect("build cold manager");
    let start = std::time::Instant::now();
    assert!(stalled_cold.get(Some("192.0.2.10")).await.is_none());
    assert!(
        start.elapsed() < Duration::from_millis(400),
        "cold stalled storage exceeded total_timeout: {:?}",
        start.elapsed()
    );

    // Warm stale local DB against stalled storage must time out refresh early and serve stale DB.
    let warm_path = dir.path().join("warm/GeoLite2-City.mmdb");
    fs::create_dir_all(warm_path.parent().expect("parent")).expect("mkdir");
    fs::write(&warm_path, synthetic_city_mmdb()).expect("seed warm db");
    let stalled_warm = LocationManager::builder()
        .driver(MaxMindDriver::new(
            MaxMindConfig::new()
                .with_local_path(&warm_path)
                .with_storage_disk(Arc::new(StalledDisk))
                .with_storage_ttl(Duration::from_millis(1)),
        ))
        .total_timeout(Duration::from_millis(120))
        .build()
        .expect("build warm manager");
    let start = std::time::Instant::now();
    let pos = stalled_warm
        .get(Some("192.0.2.10"))
        .await
        .expect("stale warm DB must still be served when shared storage stalls");
    assert_eq!(pos.city_name.as_deref(), Some("Exampleford"));
    assert!(
        start.elapsed() < Duration::from_millis(400),
        "warm stalled storage exceeded total_timeout: {:?}",
        start.elapsed()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn maxmind_preserves_existing_parent_permissions_and_basename_path() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let shared_parent = dir.path().join("shared_parent");
    fs::create_dir(&shared_parent).expect("mkdir");
    fs::set_permissions(&shared_parent, fs::Permissions::from_mode(0o755)).expect("chmod 755");

    // 1. Installing directly into an existing 0755 directory preserves 0755.
    let db_in_existing = shared_parent.join("GeoLite2-City.mmdb");
    let cache = LocalMaxMindDatabase::from_config(&MaxMindConfig::new().with_local_path(&db_in_existing));
    cache
        .install_bytes(Bytes::from(synthetic_city_mmdb()))
        .await
        .expect("install into existing dir");
    let mode_after = fs::metadata(&shared_parent).expect("meta").permissions().mode() & 0o777;
    assert_eq!(
        mode_after, 0o755,
        "existing parent directory permissions must not be changed"
    );

    // 2. Installing into a new nested child sets private permissions on the new child only.
    let nested_dir = shared_parent.join("owned_child");
    let db_in_nested = nested_dir.join("GeoLite2-City.mmdb");
    let nested_cache =
        LocalMaxMindDatabase::from_config(&MaxMindConfig::new().with_local_path(&db_in_nested));
    nested_cache
        .install_bytes(Bytes::from(synthetic_city_mmdb()))
        .await
        .expect("install into new nested dir");
    let parent_mode = fs::metadata(&shared_parent).expect("meta").permissions().mode() & 0o777;
    let child_mode = fs::metadata(&nested_dir).expect("meta").permissions().mode() & 0o777;
    assert_eq!(
        parent_mode, 0o755,
        "existing ancestor permissions must stay intact"
    );
    assert_eq!(
        child_mode & 0o077,
        0,
        "newly created child directory must be private (0700)"
    );

    // 3. Basename-only path resolves directory() to "." and preserves an existing "." parent's mode.
    let basename_cache =
        LocalMaxMindDatabase::from_config(&MaxMindConfig::new().with_local_path("GeoLite2-City.mmdb"));
    assert_eq!(basename_cache.directory(), std::path::Path::new("."));
    let dot_path = shared_parent.join(".").join("dot-db.mmdb");
    let dot_cache = LocalMaxMindDatabase::from_config(&MaxMindConfig::new().with_local_path(&dot_path));
    dot_cache
        .install_bytes(Bytes::from(synthetic_city_mmdb()))
        .await
        .expect("install with dot parent");
    let dot_mode = fs::metadata(&shared_parent).expect("meta").permissions().mode() & 0o777;
    assert_eq!(dot_mode, 0o755, "dot parent permissions must remain untouched");
}

#[tokio::test]
async fn maxmind_redirect_non_utf8_and_key_in_authority_rejected_before_transport() {
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. Redirect carrying non-UTF-8 octets and a percent-encoded license key is rejected before follow-up.
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let transport = Arc::new(FnTransport(move |_req: HttpRequest| {
        calls_clone.fetch_add(1, Ordering::SeqCst);
        Ok(HttpResponse::redirect(
            302,
            "https://cdn.example.test/%ff/%73%65%63%72%65%74-dl-key/archive.tar.gz",
        ))
    }));
    let driver = MaxMindDriver::new(
        MaxMindConfig::new()
            .with_local_path(dir.path().join("nonutf8.mmdb"))
            .with_license_key("secret-dl-key")
            .with_http(HttpConfig::default().with_transport(transport)),
    );
    let err = driver
        .update()
        .await
        .expect_err("non-UTF-8 redirect carrying percent-encoded key must fail");
    assert!(matches!(err, LocationError::UnsafeUrl { .. }));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "follow-up request must never be sent"
    );

    // 2. `{key}` in host, userinfo, or fragment is rejected before the transport receives any request.
    for bad_template in [
        "https://{key}.example.test/archive.tar.gz",
        "https://user:{key}@example.test/archive.tar.gz",
        "https://download.example.test/archive.tar.gz#{key}",
    ] {
        let authority_calls = Arc::new(AtomicUsize::new(0));
        let authority_calls_clone = Arc::clone(&authority_calls);
        let noop_transport = Arc::new(FnTransport(move |_req: HttpRequest| {
            authority_calls_clone.fetch_add(1, Ordering::SeqCst);
            Ok(HttpResponse::new(200, ""))
        }));
        let bad_driver = MaxMindDriver::new(
            MaxMindConfig::new()
                .with_local_path(dir.path().join("bad-authority.mmdb"))
                .with_download_url(bad_template)
                .with_license_key("secret-dl-key")
                .with_http(HttpConfig::default().with_transport(noop_transport)),
        );
        let err = bad_driver
            .update()
            .await
            .expect_err("key in authority must be rejected");
        assert!(
            matches!(err, LocationError::UnsafeUrl { .. }),
            "template={bad_template}"
        );
        assert_eq!(
            authority_calls.load(Ordering::SeqCst),
            0,
            "transport must not receive authority-template request"
        );
    }

    // 3. Country mode without explicit download_url fails fast before contacting the transport.
    let country_calls = Arc::new(AtomicUsize::new(0));
    let country_calls_clone = Arc::clone(&country_calls);
    let country_transport = Arc::new(FnTransport(move |_req: HttpRequest| {
        country_calls_clone.fetch_add(1, Ordering::SeqCst);
        Ok(HttpResponse::new(200, ""))
    }));
    let country_driver = MaxMindDriver::new(
        MaxMindConfig::new()
            .with_local_type(MaxMindLocalType::Country)
            .with_local_path(dir.path().join("GeoLite2-Country.mmdb"))
            .with_license_key("secret-dl-key")
            .with_http(HttpConfig::default().with_transport(country_transport)),
    );
    let err = country_driver
        .update()
        .await
        .expect_err("country mode without download_url must fail");
    assert!(matches!(err, LocationError::InvalidConfig { .. }));
    assert_eq!(country_calls.load(Ordering::SeqCst), 0);

    // 4. Stalled shared-storage publication during update() times out promptly and releases the lock.
    let city_bytes = synthetic_city_mmdb();
    let archive_bytes = Bytes::from(common::build_tar_gz(&[("city.mmdb", &city_bytes)]));
    let dl_transport = Arc::new(FnTransport(move |_req: HttpRequest| {
        Ok(HttpResponse::new(200, archive_bytes.clone()))
    }));
    let stalled_path = dir.path().join("stalled-pub/GeoLite2-City.mmdb");
    let stalled_updater = MaxMindDriver::new(
        MaxMindConfig::new()
            .with_local_path(&stalled_path)
            .with_publish_timeout(Duration::from_millis(80))
            .with_license_key("secret-dl-key")
            .with_storage_disk(Arc::new(StalledDisk))
            .with_http(
                HttpConfig::default()
                    .with_timeout(Duration::from_secs(3))
                    .with_transport(dl_transport),
            ),
    );
    let start = std::time::Instant::now();
    let err = stalled_updater
        .update()
        .await
        .expect_err("stalled shared-storage publication must time out");
    assert!(
        matches!(err, LocationError::Timeout { .. }),
        "unexpected err: {err:?}"
    );
    assert!(
        start.elapsed() < Duration::from_millis(400),
        "stalled publication exceeded timeout: {:?}",
        start.elapsed()
    );
    // Lock must be released after timeout so a subsequent local install succeeds immediately.
    let follow_cache =
        LocalMaxMindDatabase::from_config(&MaxMindConfig::new().with_local_path(&stalled_path));
    follow_cache
        .install_bytes(Bytes::from(city_bytes))
        .await
        .expect("lock must be released after timed-out publish");

    // 5. Timed-out install_bytes_with_context never overwrites an existing DB or .version after timeout.
    let existing_path = dir.path().join("protected/GeoLite2-City.mmdb");
    let existing_cache =
        LocalMaxMindDatabase::from_config(&MaxMindConfig::new().with_local_path(&existing_path));
    existing_cache
        .install_bytes(Bytes::from(synthetic_city_mmdb()))
        .await
        .expect("seed existing db");
    let orig_bytes = fs::read(&existing_path).expect("read orig db");
    let orig_ver = fs::read(dir.path().join("protected/GeoLite2-City.mmdb.version")).expect("read orig ver");
    let expired_ctx = LookupContext::with_timeout(Duration::ZERO);
    let err = existing_cache
        .install_bytes_with_context(&expired_ctx, Bytes::from(synthetic_city_mmdb()))
        .await
        .expect_err("expired context must time out");
    assert!(matches!(err, LocationError::Timeout { .. }));
    assert_eq!(fs::read(&existing_path).expect("read db"), orig_bytes);
    assert_eq!(
        fs::read(dir.path().join("protected/GeoLite2-City.mmdb.version")).expect("read ver"),
        orig_ver
    );
}

struct SlowCustomDriver(Duration);

impl Driver for SlowCustomDriver {
    fn name(&self) -> &str {
        "slow_custom"
    }

    fn lookup<'a>(
        &'a self,
        _ctx: &'a LookupContext,
        _req: &'a LocationRequest,
    ) -> BoxFuture<'a, Result<Option<Position>, LocationError>> {
        let sleep_dur = self.0;
        Box::pin(async move {
            tokio::time::sleep(sleep_dur).await;
            Ok(Some(Position::new().with_country_code("GB")))
        })
    }
}

#[tokio::test]
async fn total_timeout_enforced_on_slow_custom_driver_and_custom_transport_caps() {
    // 1. Slow custom driver ignoring LookupContext is aborted at total_timeout.
    let mgr = LocationManager::builder()
        .driver(SlowCustomDriver(Duration::from_millis(200)))
        .total_timeout(Duration::from_millis(20))
        .build()
        .expect("build manager");
    let start = std::time::Instant::now();
    assert!(mgr.get(Some("192.0.2.10")).await.is_none());
    assert!(
        start.elapsed() < Duration::from_millis(120),
        "slow driver was not aborted at total_timeout: {:?}",
        start.elapsed()
    );

    // 2. Zero HTTP timeout with total_timeout > 3s passes the full remaining budget (> 3s).
    let seen_timeout = Arc::new(Mutex::new(None::<Duration>));
    let seen_timeout_clone = Arc::clone(&seen_timeout);
    let capture_transport = Arc::new(FnTransport(move |req: HttpRequest| {
        *seen_timeout_clone.lock().expect("lock") = Some(req.timeout);
        Ok(HttpResponse::new(500, ""))
    }));
    let http_zero = HttpConfig::default()
        .with_timeout(Duration::ZERO)
        .with_connect_timeout(Duration::ZERO)
        .with_transport(capture_transport);
    let budget_mgr = LocationManager::builder()
        .driver(IpApiDriver::new(HttpDriverConfig::new().with_http(http_zero)))
        .total_timeout(Duration::from_secs(5))
        .build()
        .expect("build budget manager");
    let _ = budget_mgr.get(Some("192.0.2.10")).await;
    let observed = seen_timeout.lock().expect("lock").expect("observed timeout");
    assert!(
        observed > Duration::from_secs(3) && observed <= Duration::from_secs(5),
        "expected timeout in (3s, 5s], got {observed:?}"
    );

    // 3. Custom HttpTransport returning oversized bytes is rejected for both JSON lookup and archive download.
    let big_json = Arc::new(FnTransport(|_req: HttpRequest| {
        Ok(HttpResponse::new(
            200,
            format!(r#"{{"country":"{}"}}"#, "x".repeat(2048)),
        ))
    }));
    let json_driver = IpApiDriver::new(
        HttpDriverConfig::new().with_http(
            HttpConfig::default()
                .with_max_response_bytes(128)
                .with_transport(big_json),
        ),
    );
    let err = json_driver
        .lookup(&LookupContext::new(), &LocationRequest::for_ip("192.0.2.10"))
        .await
        .expect_err("oversized custom-transport JSON must be rejected");
    assert_eq!(err, LocationError::ResponseTooLarge { limit: 128 });

    let dir = tempfile::tempdir().expect("tempdir");
    let big_archive = Arc::new(FnTransport(|_req: HttpRequest| {
        Ok(HttpResponse::new(200, vec![0u8; 2048]))
    }));
    let mm_driver = MaxMindDriver::new(
        MaxMindConfig::new()
            .with_local_path(dir.path().join("oversized.mmdb"))
            .with_license_key("k")
            .with_max_archive_bytes(128)
            .with_http(HttpConfig::default().with_transport(big_archive)),
    );
    let err = mm_driver
        .update()
        .await
        .expect_err("oversized custom-transport archive must be rejected");
    assert_eq!(err, LocationError::ResponseTooLarge { limit: 128 });
}

#[test]
fn position_and_fake_php_parity_boundaries() {
    // 1. Position::make lets later aliases overwrite earlier ones in insertion order.
    let mut camel_then_snake = Map::new();
    camel_then_snake.insert("countryCode".to_owned(), Value::String("US".to_owned()));
    camel_then_snake.insert("country_code".to_owned(), Value::String("GB".to_owned()));
    assert_eq!(
        Position::make(&camel_then_snake).country_code.as_deref(),
        Some("GB")
    );

    let mut snake_then_camel = Map::new();
    snake_then_camel.insert("country_code".to_owned(), Value::String("GB".to_owned()));
    snake_then_camel.insert("countryCode".to_owned(), Value::String("US".to_owned()));
    assert_eq!(
        Position::make(&snake_then_camel).country_code.as_deref(),
        Some("US")
    );

    // 2. Position::is_empty treats "0" as empty, matching PHP's array_filter.
    let zero_only = Position::new().with_city_name("0");
    assert!(zero_only.is_empty());
    let zero_and_real = Position::new().with_city_name("0").with_country_code("GB");
    assert!(!zero_and_real.is_empty());

    // 3. Position::to_php_map omits uninitialized ip and driver while keeping nullable fields.
    let empty_map = Position::new().to_php_map();
    assert!(!empty_map.contains_key("ip"));
    assert!(!empty_map.contains_key("driver"));
    assert_eq!(empty_map.get("countryCode"), Some(&Value::Null));
    assert_eq!(empty_map.len(), 14);

    // 4. LocationFake::new preserves insertion order (earlier wildcard beats later exact match).
    let fake = LocationFake::new([
        ("192.0.2.*", Position::new().with_country_code("WC")),
        ("192.0.2.10", Position::new().with_country_code("EX")),
    ]);
    let hit = fake.get(Some("192.0.2.10")).expect("fake match");
    assert_eq!(hit.country_code.as_deref(), Some("WC"));

    // 5. LocationFake::get(None) defaults to 127.0.0.1 while Some("") stays "".
    let localhost_fake = LocationFake::new([
        ("127.0.0.1", Position::new().with_country_code("LO")),
        ("", Position::new().with_country_code("EM")),
    ]);
    assert_eq!(
        localhost_fake
            .get(None)
            .expect("none -> localhost")
            .country_code
            .as_deref(),
        Some("LO")
    );
    let empty_hit = localhost_fake.get(Some("")).expect("empty string");
    assert_eq!(empty_hit.country_code.as_deref(), Some("EM"));
    assert_eq!(empty_hit.ip.as_deref(), Some(""));
    assert_eq!(
        empty_hit.to_php_map().get("ip"),
        Some(&Value::String(String::new())),
        "explicit empty IP must be preserved in to_php_map()"
    );
}

#[tokio::test]
async fn shared_content_changes_within_one_timestamp() {
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("city.mmdb");
    let disk = Arc::new(MemoryDisk::default());
    let driver = MaxMindDriver::new(
        MaxMindConfig::new()
            .with_local_path(&path)
            .with_storage_disk(disk.clone())
            .with_storage_ttl(Duration::from_nanos(1)),
    );
    let stamp = SystemTime::now();
    let mut city = synthetic_city_mmdb();
    let request = LocationRequest::for_ip("192.0.2.10");
    for name in ["Exampleford", "Exampletown"] {
        let start = city.windows(11).position(|w| w == b"Exampleford").unwrap();
        city[start..start + 11].copy_from_slice(name.as_bytes());
        disk.put_now("maxmind/GeoLite2-City.mmdb", Bytes::from(city.clone()), stamp);
        let _ = fs::remove_file(dir.path().join("city.mmdb.checked"));
        let pos = driver
            .lookup(&LookupContext::new(), &request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pos.city_name.as_deref(), Some(name));
        assert_eq!(
            fs::read_to_string(dir.path().join("city.mmdb.version")).unwrap(),
            format!("{:x}", Bytes::copy_from_slice(&Sha256::digest(&city)))
        );
    }
    let previous = fs::read(&path).unwrap();
    disk.put_now(
        "maxmind/GeoLite2-City.mmdb",
        Bytes::from_static(b"invalid"),
        stamp,
    );
    fs::remove_file(dir.path().join("city.mmdb.checked")).unwrap();
    let pos = driver
        .lookup(&LookupContext::new(), &request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pos.city_name.as_deref(), Some("Exampletown"));
    assert_eq!(fs::read(path).unwrap(), previous);
}

#[test]
fn exact_database_editions() {
    let entries = BTreeMap::new();
    for (name, kind) in [
        ("Custom-City", MaxMindLocalType::City),
        ("Custom-Country", MaxMindLocalType::Country),
    ] {
        let bytes = common::build_synthetic_mmdb(name, &["en".to_owned()], &entries);
        assert!(laravel_rust_location_core::verify_mmdb_bytes(&bytes, kind).is_err());
    }
}
