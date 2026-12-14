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

    let driver_cfg = HttpDriverConfig::new().with_token(secret);
    assert!(!format!("{driver_cfg:?}").contains(secret));
    assert!(!serde_json::to_string(&driver_cfg).expect("json").contains(secret));

    let driver = IpApiProDriver::new(driver_cfg);
    assert!(!format!("{driver:?}").contains(secret));

    let mm_cfg = MaxMindConfig::new()
        .with_license_key(secret)
        .with_web_user_id("acct-secret-id");
    assert!(!format!("{mm_cfg:?}").contains(secret));
    assert!(!format!("{mm_cfg:?}").contains("acct-secret-id"));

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
}

#[tokio::test]
async fn reqwest_transport_blocks_loopback_redirects_oversized_and_timeouts() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");

    let server = tokio::spawn(async move {
        for _ in 0..4 {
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

    // 5. Slow upstream hits timeout promptly.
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

    server.abort();
}

#[tokio::test]
async fn maxmind_web_auth_redaction_and_local_type_validation() {
    let seen_auth = Arc::new(Mutex::new(None::<(String, String)>));
    let seen_auth_clone = Arc::clone(&seen_auth);
    let transport = Arc::new(FnTransport(move |req: HttpRequest| {
        if let Some((u, p)) = req.basic_auth {
            *seen_auth_clone.lock().expect("lock auth") =
                Some((u.expose().to_owned(), p.expose().to_owned()));
        }
        Ok(HttpResponse::new(
            200,
            r#"{"country":{"iso_code":"GB","names":{"en":"United Kingdom"}},"city":{"names":{"en":"Webville"}}}"#,
        ))
    }));

    let driver = MaxMindDriver::new(
        MaxMindConfig::new()
            .with_web_enabled(true)
            .with_web_user_id("acct-42")
            .with_license_key("mm-secret-key")
            .with_http(HttpConfig::default().with_transport(transport)),
    );
    let pos = driver
        .lookup(&LookupContext::new(), &LocationRequest::for_ip("192.0.2.10"))
        .await
        .expect("web lookup")
        .expect("pos");
    assert_eq!(pos.city_name.as_deref(), Some("Webville"));
    assert_eq!(
        *seen_auth.lock().expect("lock"),
        Some(("acct-42".to_owned(), "mm-secret-key".to_owned()))
    );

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
