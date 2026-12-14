//! Integration tests for `laravel-rust-location`: config, service provider, trusted proxies,
//! Cloudflare peer verification, testing fake guards, `location:update`, and Laravel storage disk.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use futures_util::future::BoxFuture;
use ipnet::IpNet;
use laravel::Application;
use laravel::config::Env;
use laravel::config::filesystems::LocalDisk;
use laravel::http::Request;
use laravel::testing::{MakesConsoleRequests, MakesHttpRequests};
use serde_json::{Map, Value, json};

use laravel_rust_location::{
    HttpRequest, HttpResponse, HttpTransport, Location, LocationConfig, LocationError, LocationFake,
    LocationServiceProvider, MaxMindSettings, Position, SecretString, drivers, get, get_for_request,
    get_for_request_ip, testing,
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

fn synthetic_city_mmdb() -> Vec<u8> {
    const MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
    let mut entries = BTreeMap::new();
    entries.insert(
        "192.0.2.0/24".to_owned(),
        json!({
            "city": { "names": { "en": "Storageville" } },
            "country": { "iso_code": "GB", "names": { "en": "United Kingdom" } }
        }),
    );

    let mut nodes: Vec<[i64; 2]> = vec![[0, 0]];
    let mut data: Vec<u8> = Vec::new();
    for (cidr, record) in &entries {
        let net = IpNet::from_str(cidr).expect("cidr");
        let (ip_bytes, bits): ([u8; 16], usize) = match net.addr() {
            IpAddr::V4(v4) => {
                let mut bytes = [0u8; 16];
                bytes[12..16].copy_from_slice(&v4.octets());
                (bytes, usize::from(net.prefix_len()) + 96)
            }
            IpAddr::V6(v6) => (v6.octets(), usize::from(net.prefix_len())),
        };
        let mut node = 0usize;
        for i in 0..bits {
            let bit = usize::from((ip_bytes[i / 8] >> (7 - (i % 8))) & 1);
            let child = nodes[node][bit];
            if i == bits - 1 {
                nodes[node][bit] = -(data.len() as i64) - 1;
                append_mmdb_val(&mut data, record);
                break;
            }
            if child == 0 {
                let next_idx = nodes.len() as i64;
                nodes[node][bit] = next_idx;
                nodes.push([0, 0]);
                node = next_idx as usize;
            } else {
                node = child as usize;
            }
        }
    }

    let node_count = nodes.len() as u64;
    let mut db = Vec::new();
    for pair in &nodes {
        for &raw in pair {
            let enc: u64 = if raw < 0 {
                node_count + 16 + ((-raw - 1) as u64)
            } else if raw == 0 {
                node_count
            } else {
                raw as u64
            };
            db.push(((enc >> 16) & 0xff) as u8);
            db.push(((enc >> 8) & 0xff) as u8);
            db.push((enc & 0xff) as u8);
        }
    }
    db.extend_from_slice(&[0u8; 16]);
    db.extend_from_slice(&data);
    db.extend_from_slice(MARKER);

    let typed = |k: &str, v: u64| json!({"__type": k, "value": v});
    let mut meta = Map::new();
    meta.insert("binary_format_major_version".to_owned(), typed("uint16", 2));
    meta.insert("binary_format_minor_version".to_owned(), typed("uint16", 0));
    meta.insert("build_epoch".to_owned(), typed("uint64", 1_700_000_000));
    meta.insert(
        "database_type".to_owned(),
        Value::String("GeoLite2-City".to_owned()),
    );
    meta.insert(
        "description".to_owned(),
        json!({"en": "Synthetic adapter test database"}),
    );
    meta.insert("ip_version".to_owned(), typed("uint16", 6));
    meta.insert("languages".to_owned(), json!(["en"]));
    meta.insert("node_count".to_owned(), typed("uint32", node_count));
    meta.insert("record_size".to_owned(), typed("uint16", 24));
    append_mmdb_val(&mut db, &Value::Object(meta));
    db
}

fn append_mmdb_val(dst: &mut Vec<u8>, value: &Value) {
    match value {
        Value::String(s) => {
            append_ctrl(dst, 2, s.len());
            dst.extend_from_slice(s.as_bytes());
        }
        Value::Array(items) => {
            append_ctrl(dst, 11, items.len());
            for item in items {
                append_mmdb_val(dst, item);
            }
        }
        Value::Object(map) => {
            if let Some(Value::String(kind)) = map.get("__type") {
                let n = map["value"].as_u64().expect("uint");
                let k = match kind.as_str() {
                    "uint16" => 5,
                    "uint32" => 6,
                    "uint64" => 9,
                    _ => unreachable!(),
                };
                let bytes = n.to_be_bytes();
                let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
                append_ctrl(dst, k, bytes.len() - start);
                dst.extend_from_slice(&bytes[start..]);
                return;
            }
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            append_ctrl(dst, 7, sorted.len());
            for (k, v) in sorted {
                append_mmdb_val(dst, &Value::String(k.clone()));
                append_mmdb_val(dst, v);
            }
        }
        _ => unreachable!(),
    }
}

fn append_ctrl(dst: &mut Vec<u8>, kind: u8, size: usize) {
    let first = if kind > 7 { 0 } else { kind << 5 };
    let size_byte = if size >= 285 { 30 } else { size.min(29) as u8 };
    dst.push(first | size_byte);
    if kind > 7 {
        dst.push(kind - 7);
    }
    if size >= 285 {
        dst.extend_from_slice(&((size - 285) as u16).to_be_bytes());
    } else if size >= 29 {
        dst.push((size - 29) as u8);
    }
}

fn build_tar_gz(name: &str, contents: &[u8]) -> Vec<u8> {
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        let mut header = tar::Header::new_gnu();
        header.set_size(contents.len() as u64);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_cksum();
        builder
            .append_data(&mut header, name, contents)
            .expect("append data");
        builder.finish().expect("finish tar");
    }
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&tar_buf).expect("write gz");
    gz.finish().expect("finish gz")
}

#[test]
fn config_defaults_environment_validation_and_redaction() {
    let defaults = LocationConfig::default();
    assert_eq!(defaults.driver, "ip_api");
    assert_eq!(
        defaults.fallbacks,
        vec!["ip2locationio", "ip_info", "geo_plugin", "maxmind"]
    );
    assert!(!defaults.testing_enabled);
    assert!(defaults.testing_ip.is_none());
    assert!(defaults.cloudflare_trusted_proxies.is_empty());
    assert!(defaults.total_timeout.is_none());
    assert!(defaults.validate().is_ok());

    let env = Env::from_iter([
        ("LOCATION_DRIVER", "ip_info"),
        ("LOCATION_FALLBACKS", "none"),
        ("LOCATION_HTTP_TIMEOUT", "5s"),
        ("LOCATION_HTTP_CONNECT_TIMEOUT", "2"),
        ("LOCATION_HTTP_MAX_RESPONSE_BYTES", "2097152"),
        ("LOCATION_TOTAL_TIMEOUT", "0"),
        ("LOCATION_TESTING", "true"),
        ("LOCATION_TESTING_IP", "192.0.2.55"),
        (
            "LOCATION_CLOUDFLARE_TRUSTED_PROXIES",
            "192.0.2.0/24, 2001:db8::/32",
        ),
        ("IPINFO_TOKEN", "secret-ipinfo-tok"),
        ("MAXMIND_LICENSE_KEY", "secret-mm-license"),
        ("MAXMIND_WEB_USER_ID", "secret-mm-uid"),
        ("MAXMIND_LOCAL_TYPE", "country"),
        ("MAXMIND_STORAGE_TTL", "30m"),
    ]);
    let cfg = LocationConfig::from_env(&env, None);
    assert_eq!(cfg.driver, "ip_info");
    assert!(cfg.fallbacks.is_empty());
    assert_eq!(cfg.http_timeout, Duration::from_secs(5));
    assert_eq!(cfg.http_connect_timeout, Duration::from_secs(2));
    assert_eq!(cfg.http_max_response_bytes, 2_097_152);
    assert_eq!(cfg.total_timeout, Some(Duration::ZERO));
    assert!(cfg.testing_enabled);
    assert_eq!(cfg.testing_ip.as_deref(), Some("192.0.2.55"));
    assert_eq!(
        cfg.cloudflare_trusted_proxies,
        vec!["192.0.2.0/24", "2001:db8::/32"]
    );
    assert_eq!(cfg.maxmind.local_type, "country");
    assert_eq!(cfg.maxmind.storage_ttl, Duration::from_secs(1800));
    assert!(cfg.validate().is_ok());

    // Redaction across Debug and JSON serialization, including custom URLs and unvalidated web_host
    // on both direct MaxMindSettings and nested LocationConfig.
    let mut cfg_with_urls = cfg.clone();
    cfg_with_urls.maxmind.web_host = r"geoip.example.test\host-backslash-111".to_owned();
    cfg_with_urls.maxmind.web_base_url =
        Some("https://geoip.example.test/web-path-333?sig=web-query-444".to_owned());
    cfg_with_urls.maxmind.download_url =
        Some("https://download.example.test/dl-path-555?sig=dl-query-666&license_key={key}".to_owned());

    let dbg = format!("{cfg_with_urls:?}");
    let json_str = serde_json::to_string(&cfg_with_urls).expect("serialize config");
    let mm_direct: &MaxMindSettings = &cfg_with_urls.maxmind;
    let mm_dbg = format!("{mm_direct:?}");
    let mm_json = serde_json::to_string(mm_direct).expect("serialize maxmind settings");
    for secret in [
        "secret-ipinfo-tok",
        "secret-mm-license",
        "secret-mm-uid",
        "host-backslash-111",
        "geoip.example.test",
        "web-path-333",
        "web-query-444",
        "dl-path-555",
        "dl-query-666",
    ] {
        assert!(!dbg.contains(secret), "LocationConfig Debug leaked {secret}");
        assert!(
            !json_str.contains(secret),
            "LocationConfig Serialize leaked {secret}"
        );
        if !secret.starts_with("secret-ipinfo") {
            assert!(!mm_dbg.contains(secret), "MaxMindSettings Debug leaked {secret}");
            assert!(
                !mm_json.contains(secret),
                "MaxMindSettings Serialize leaked {secret}"
            );
        }
    }

    // PHP env alias MAXMIND_USER_ID is honored when MAXMIND_WEB_USER_ID is unset.
    let alias_env = Env::from_iter([
        ("LOCATION_DRIVER", "maxmind"),
        ("LOCATION_FALLBACKS", "none"),
        ("MAXMIND_WEB_ENABLED", "true"),
        ("MAXMIND_USER_ID", "php-alias-uid"),
        ("MAXMIND_LICENSE_KEY", "php-alias-key"),
    ]);
    let alias_cfg = LocationConfig::from_env(&alias_env, None);
    assert_eq!(
        alias_cfg.maxmind.web_user_id.as_ref().map(SecretString::expose),
        Some("php-alias-uid")
    );
    assert!(alias_cfg.validate().is_ok());

    // MaxMind web mode without credentials fails validation when maxmind is in the driver chain.
    let mut missing_web_creds = LocationConfig::default();
    missing_web_creds.driver = "maxmind".to_owned();
    missing_web_creds.fallbacks.clear();
    missing_web_creds.maxmind.web_enabled = true;
    assert!(matches!(
        missing_web_creds.validate(),
        Err(LocationError::InvalidConfig { .. })
    ));

    // Unrepresentable total timeout env duration fails validation.
    let huge_env = Env::from_iter([("LOCATION_TOTAL_TIMEOUT", "999999999999999999s")]);
    let huge_cfg = LocationConfig::from_env(&huge_env, None);
    assert!(matches!(
        huge_cfg.validate(),
        Err(LocationError::InvalidConfig { .. })
    ));

    // Invalid configs fail validation with the exact rejected driver name.
    let mut bad = LocationConfig::default();
    bad.driver = "nonexistent".to_owned();
    assert_eq!(
        bad.validate(),
        Err(LocationError::DriverNotFound {
            driver: "nonexistent".to_owned(),
        })
    );

    let mut bad_testing = LocationConfig::default();
    bad_testing.testing_enabled = true;
    bad_testing.testing_ip = Some("not-an-ip".to_owned());
    assert!(matches!(bad_testing.validate(), Err(LocationError::InvalidIp)));

    let mut bad_url = LocationConfig::default();
    bad_url.maxmind.download_url = Some("http://insecure.example.test/db.tar.gz".to_owned());
    assert!(matches!(bad_url.validate(), Err(LocationError::UnsafeUrl { .. })));
}

#[tokio::test]
async fn trusted_proxies_and_cloudflare_direct_peer_verification() {
    let seen_urls = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_urls_clone = Arc::clone(&seen_urls);
    let transport = Arc::new(FnTransport(move |req: HttpRequest| {
        seen_urls_clone.lock().expect("lock").push(req.url.to_string());
        Ok(HttpResponse::new(
            200,
            r#"{"country":"Fallbackland","countryCode":"FB","city":"Fallback City"}"#,
        ))
    }));

    let app = Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            ("APP_KEY", "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            ("LOCATION_DRIVER", "cloudflare"),
            ("LOCATION_FALLBACKS", "ip_api"),
            ("LOCATION_CLOUDFLARE_TRUSTED_PROXIES", "192.0.2.0/24"),
        ]))
        .with_providers(|providers| {
            providers.add(LocationServiceProvider::new());
        })
        .with_config(move |config, _| {
            config.section_mut::<LocationConfig>().transport =
                Some(Arc::clone(&transport) as Arc<dyn HttpTransport>);
        })
        .with_middleware(|middleware, _| {
            middleware.trust_proxies(["192.0.2.0/24"]);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/locate", |req: Request| async move {
                    let pos = get_for_request(&req).await?.expect("position");
                    Ok::<_, laravel::Error>(format!(
                        "{}|{}|{}",
                        pos.driver.unwrap_or_default(),
                        pos.country_code.unwrap_or_default(),
                        pos.ip.unwrap_or_default()
                    ))
                });
                route.get("/explicit", |req: Request| async move {
                    let pos = get_for_request_ip(&req, Some("203.0.113.77"))
                        .await?
                        .expect("position");
                    Ok::<_, laravel::Error>(format!(
                        "{}|{}",
                        pos.driver.unwrap_or_default(),
                        pos.ip.unwrap_or_default()
                    ))
                });
            });
        })
        .create();

    // 1. Direct peer in trusted proxy CIDR: X-Forwarded-For resolves client IP AND Cloudflare headers are trusted.
    app.get("/locate")
        .with_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5)))
        .header("X-Forwarded-For", "198.51.100.42")
        .header("CF-IPCountry", "GB")
        .header("CF-IPCity", "Exampleford")
        .await
        .assert_ok()
        .assert_see("cloudflare|GB|198.51.100.42");

    // 2. Untrusted direct peer spoofing both X-Forwarded-For and CF-IPCountry:
    //    - Framework strips X-Forwarded-For -> client IP stays direct peer 203.0.113.9
    //    - Cloudflare driver rejects untrusted peer -> falls back to ip_api with IP 203.0.113.9
    app.get("/locate")
        .with_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)))
        .header("X-Forwarded-For", "198.51.100.99")
        .header("CF-IPCountry", "US")
        .await
        .assert_ok()
        .assert_see("ip_api|FB|203.0.113.9");

    // 3. Explicit IP override via get_for_request_ip on untrusted peer calls fallback with explicit IP.
    app.get("/explicit")
        .with_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)))
        .await
        .assert_ok()
        .assert_see("ip_api|203.0.113.77");

    let urls = seen_urls.lock().expect("lock").clone();
    assert!(urls.iter().any(|u| u.contains("/json/203.0.113.9")));
    assert!(urls.iter().any(|u| u.contains("/json/203.0.113.77")));
}

#[tokio::test]
async fn testing_fake_works_in_testing_and_is_rejected_in_production() {
    // 1. APP_ENV=testing allows testing::fake, forwards drivers(), records lookups, and restores.
    let app = Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            ("LOCATION_DRIVER", "ip_api"),
            ("LOCATION_FALLBACKS", "ip_info"),
        ]))
        .with_providers(|providers| {
            providers.add(LocationServiceProvider::new());
        })
        .create();

    app.scope(|| async {
        let handle = testing::fake([(
            "192.0.2.*",
            Position::new().with_country_code("GB").with_city_name("Fakeford"),
        )])
        .await
        .expect("install fake in testing");

        let pos = get(Some("192.0.2.10")).await.expect("get ok").expect("fake hit");
        assert_eq!(pos.country_code.as_deref(), Some("GB"));
        assert_eq!(pos.city_name.as_deref(), Some("Fakeford"));
        assert_eq!(pos.ip.as_deref(), Some("192.0.2.10"));
        handle.assert_looked_up("192.0.2.10").assert_lookup_count(1);

        let driver_list = drivers().await.expect("drivers ok");
        assert_eq!(driver_list.len(), 2);
        assert_eq!(driver_list[0].name(), "ip_api");

        testing::restore().await.expect("restore ok");
        assert!(handle.lookups().is_empty());

        // Forward original None vs Some("") verbatim to installed fake.
        let empty_handle = testing::fake([
            ("127.0.0.1", Position::new().with_country_code("LO")),
            ("", Position::new().with_country_code("EM")),
        ])
        .await
        .expect("install empty/localhost fake");
        assert_eq!(
            get(None)
                .await
                .expect("get none")
                .expect("localhost")
                .country_code
                .as_deref(),
            Some("LO")
        );
        let empty_pos = get(Some("")).await.expect("get empty").expect("empty ip");
        assert_eq!(empty_pos.country_code.as_deref(), Some("EM"));
        assert_eq!(empty_pos.ip.as_deref(), Some(""));
        empty_handle.assert_looked_up("127.0.0.1").assert_looked_up("");
        testing::restore().await.expect("restore empty fake");
    })
    .await;

    // 2. APP_ENV=production rejects testing::fake().
    let prod_app = Application::configure()
        .replace_env(Env::from_iter([("APP_ENV", "production")]))
        .with_providers(|providers| {
            providers.add(LocationServiceProvider::new());
        })
        .create();

    prod_app
        .scope(|| async {
            let err = testing::fake([("192.0.2.1", Position::new().with_country_code("GB"))])
                .await
                .expect_err("fake must fail outside APP_ENV=testing");
            assert!(err.to_string().contains("APP_ENV=testing"));
        })
        .await;

    // 3. APP_ENV=production also rejects custom_drivers containing LocationFake::as_driver() at boot.
    let fake_driver = LocationFake::new([("192.0.2.1", Position::new().with_country_code("GB"))]).as_driver();
    let prod_fake_driver = Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "production"),
            ("LOCATION_DRIVER", "my_fake"),
            ("LOCATION_FALLBACKS", "none"),
        ]))
        .with_providers(|providers| {
            providers.add(LocationServiceProvider::new());
        })
        .with_config(move |config, _| {
            config
                .section_mut::<LocationConfig>()
                .register_driver("my_fake", Arc::clone(&fake_driver));
        })
        .create();

    let boot_err = prod_fake_driver
        .boot()
        .await
        .expect_err("fake driver in production must fail boot");
    assert!(boot_err.to_string().contains("APP_ENV=testing"));
}

#[tokio::test]
async fn update_command_with_default_url_and_shared_laravel_storage_disk() {
    let dir = tempfile::tempdir().expect("tempdir");
    let local_mmdb = dir.path().join("cache/GeoLite2-City.mmdb");
    let storage_root = dir.path().join("shared_disk");
    let mmdb_bytes = synthetic_city_mmdb();
    let archive_bytes = Bytes::from(build_tar_gz(
        "GeoLite2-City_20261214/GeoLite2-City.mmdb",
        &mmdb_bytes,
    ));

    let requested_urls = Arc::new(Mutex::new(Vec::<String>::new()));
    let requested_urls_clone = Arc::clone(&requested_urls);
    let archive_clone = archive_bytes.clone();

    let transport = Arc::new(FnTransport(move |req: HttpRequest| {
        requested_urls_clone
            .lock()
            .expect("lock")
            .push(req.url.to_string());
        Ok(HttpResponse::new(200, archive_clone.clone()))
    }));

    let local_mmdb_str = local_mmdb.to_str().expect("utf8 path").to_owned();
    let app = Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            ("LOCATION_DRIVER", "maxmind"),
            ("LOCATION_FALLBACKS", "none"),
            ("MAXMIND_LICENSE_KEY", "test-update-license"),
            ("MAXMIND_LOCAL_PATH", local_mmdb_str.as_str()),
            ("MAXMIND_STORAGE_DISK", "geo_shared"),
            ("MAXMIND_STORAGE_PATH", "maxmind/GeoLite2-City.mmdb"),
        ]))
        .with_providers(|providers| {
            providers.add(LocationServiceProvider::new());
        })
        .with_config(move |config, _| {
            config
                .filesystems
                .add_disk("geo_shared", LocalDisk::new(&storage_root));
            // Leave download_url unset so location:update exercises the built-in MaxMind URL template.
            let loc = config.section_mut::<LocationConfig>();
            loc.maxmind.license_key = Some(SecretString::new("test-update-license"));
            loc.transport = Some(Arc::clone(&transport) as Arc<dyn HttpTransport>);
        })
        .create();

    app.command("location:update")
        .await
        .assert_successful()
        .assert_output_contains("Updating driver [maxmind]...")
        .assert_output_contains("Successfully updated driver [maxmind].")
        .assert_output_contains("All configured drivers have been updated.");

    // Verify default MaxMind download URL template was used with escaped key.
    let urls = requested_urls.lock().expect("lock").clone();
    assert_eq!(urls.len(), 1);
    assert!(
        urls[0].starts_with("https://download.maxmind.com/app/geoip_download_by_token?edition_id=GeoLite2-City&license_key=test-update-license&suffix=tar.gz"),
        "unexpected download URL: {}",
        urls[0]
    );

    // Verify database was installed locally AND published to the Laravel storage disk.
    assert!(local_mmdb.exists());
    app.scope(|| async {
        let disk = laravel::storage::disk("geo_shared").expect("disk");
        assert!(disk.exists("maxmind/GeoLite2-City.mmdb").await.expect("exists"));

        // Remove local copy and verify Location lookup refreshes it automatically from shared disk.
        std::fs::remove_file(&local_mmdb).expect("remove local");
        let svc = laravel::resolve::<Location>().await.expect("resolve");
        let pos = svc
            .get(Some("192.0.2.10"))
            .await
            .expect("lookup refreshed from shared disk");
        assert_eq!(pos.city_name.as_deref(), Some("Storageville"));
        assert_eq!(pos.country_code.as_deref(), Some("GB"));
        assert!(local_mmdb.exists());
    })
    .await;
}

fn synthetic_country_mmdb() -> Vec<u8> {
    const MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
    let mut entries = BTreeMap::new();
    entries.insert(
        "192.0.2.0/24".to_owned(),
        json!({
            "country": { "iso_code": "GB", "names": { "en": "United Kingdom" } }
        }),
    );

    let mut nodes: Vec<[i64; 2]> = vec![[0, 0]];
    let mut data: Vec<u8> = Vec::new();
    for (cidr, record) in &entries {
        let net = IpNet::from_str(cidr).expect("cidr");
        let (ip_bytes, bits): ([u8; 16], usize) = match net.addr() {
            IpAddr::V4(v4) => {
                let mut bytes = [0u8; 16];
                bytes[12..16].copy_from_slice(&v4.octets());
                (bytes, usize::from(net.prefix_len()) + 96)
            }
            IpAddr::V6(v6) => (v6.octets(), usize::from(net.prefix_len())),
        };
        let mut node = 0usize;
        for i in 0..bits {
            let bit = usize::from((ip_bytes[i / 8] >> (7 - (i % 8))) & 1);
            let child = nodes[node][bit];
            if i == bits - 1 {
                nodes[node][bit] = -(data.len() as i64) - 1;
                append_mmdb_val(&mut data, record);
                break;
            }
            if child == 0 {
                let next_idx = nodes.len() as i64;
                nodes[node][bit] = next_idx;
                nodes.push([0, 0]);
                node = next_idx as usize;
            } else {
                node = child as usize;
            }
        }
    }

    let node_count = nodes.len() as u64;
    let mut db = Vec::new();
    for pair in &nodes {
        for &raw in pair {
            let enc: u64 = if raw < 0 {
                node_count + 16 + ((-raw - 1) as u64)
            } else if raw == 0 {
                node_count
            } else {
                raw as u64
            };
            db.push(((enc >> 16) & 0xff) as u8);
            db.push(((enc >> 8) & 0xff) as u8);
            db.push((enc & 0xff) as u8);
        }
    }
    db.extend_from_slice(&[0u8; 16]);
    db.extend_from_slice(&data);
    db.extend_from_slice(MARKER);

    let typed = |k: &str, v: u64| json!({"__type": k, "value": v});
    let mut meta = Map::new();
    meta.insert("binary_format_major_version".to_owned(), typed("uint16", 2));
    meta.insert("binary_format_minor_version".to_owned(), typed("uint16", 0));
    meta.insert("build_epoch".to_owned(), typed("uint64", 1_700_000_000));
    meta.insert(
        "database_type".to_owned(),
        Value::String("GeoLite2-Country".to_owned()),
    );
    meta.insert(
        "description".to_owned(),
        json!({"en": "Synthetic country adapter test database"}),
    );
    meta.insert("ip_version".to_owned(), typed("uint16", 6));
    meta.insert("languages".to_owned(), json!(["en"]));
    meta.insert("node_count".to_owned(), typed("uint32", node_count));
    meta.insert("record_size".to_owned(), typed("uint16", 24));
    append_mmdb_val(&mut db, &Value::Object(meta));
    db
}

#[tokio::test]
async fn update_command_country_mode_requires_explicit_url_and_installs_country_db() {
    let dir = tempfile::tempdir().expect("tempdir");
    let local_mmdb = dir.path().join("country/GeoLite2-Country.mmdb");
    let local_mmdb_str = local_mmdb.to_str().expect("utf8 path").to_owned();

    // 1. Country mode without MAXMIND_LOCAL_URL fails before downloading.
    let calls_missing = Arc::new(Mutex::new(Vec::<String>::new()));
    let calls_missing_clone = Arc::clone(&calls_missing);
    let noop_transport = Arc::new(FnTransport(move |req: HttpRequest| {
        calls_missing_clone
            .lock()
            .expect("lock")
            .push(req.url.to_string());
        Ok(HttpResponse::new(200, ""))
    }));
    let app_missing = Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            ("LOCATION_DRIVER", "maxmind"),
            ("LOCATION_FALLBACKS", "none"),
            ("MAXMIND_LOCAL_TYPE", "country"),
            ("MAXMIND_LOCAL_PATH", local_mmdb_str.as_str()),
            ("MAXMIND_LICENSE_KEY", "test-country-key"),
        ]))
        .with_providers(|providers| {
            providers.add(LocationServiceProvider::new());
        })
        .with_config(move |config, _| {
            config.section_mut::<LocationConfig>().transport =
                Some(Arc::clone(&noop_transport) as Arc<dyn HttpTransport>);
        })
        .create();

    app_missing.command("location:update").await.assert_failed();
    assert!(
        calls_missing.lock().expect("lock").is_empty(),
        "country mode without MAXMIND_LOCAL_URL must not contact transport"
    );

    // 2. Country mode with an explicit Country download URL succeeds and serves lookups.
    let country_bytes = synthetic_country_mmdb();
    let archive_bytes = Bytes::from(build_tar_gz(
        "GeoLite2-Country_20261214/GeoLite2-Country.mmdb",
        &country_bytes,
    ));
    let archive_clone = archive_bytes.clone();
    let seen_urls = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_urls_clone = Arc::clone(&seen_urls);
    let country_transport = Arc::new(FnTransport(move |req: HttpRequest| {
        seen_urls_clone.lock().expect("lock").push(req.url.to_string());
        Ok(HttpResponse::new(200, archive_clone.clone()))
    }));
    let app_ok = Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            ("LOCATION_DRIVER", "maxmind"),
            ("LOCATION_FALLBACKS", "none"),
            ("MAXMIND_LOCAL_TYPE", "country"),
            ("MAXMIND_LOCAL_PATH", local_mmdb_str.as_str()),
            (
                "MAXMIND_LOCAL_URL",
                "https://download.maxmind.com/app/geoip_download_by_token?edition_id=GeoLite2-Country&license_key={key}&suffix=tar.gz",
            ),
            ("MAXMIND_LICENSE_KEY", "test-country-key"),
        ]))
        .with_providers(|providers| {
            providers.add(LocationServiceProvider::new());
        })
        .with_config(move |config, _| {
            config.section_mut::<LocationConfig>().transport =
                Some(Arc::clone(&country_transport) as Arc<dyn HttpTransport>);
        })
        .create();

    app_ok
        .command("location:update")
        .await
        .assert_successful()
        .assert_output_contains("Successfully updated driver [maxmind].");
    let urls = seen_urls.lock().expect("lock").clone();
    assert_eq!(urls.len(), 1);
    assert!(urls[0].contains("edition_id=GeoLite2-Country"));
    assert!(local_mmdb.exists());

    app_ok
        .scope(|| async {
            let pos = get(Some("192.0.2.10"))
                .await
                .expect("get ok")
                .expect("country pos");
            assert_eq!(pos.country_code.as_deref(), Some("GB"));
            assert!(pos.city_name.is_none());
        })
        .await;
}
