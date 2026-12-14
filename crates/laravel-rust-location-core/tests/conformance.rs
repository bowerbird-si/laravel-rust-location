//! Runs all 66 synced PHP parity fixtures against `laravel-rust-location-core`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::future::BoxFuture;
use http::header::{HeaderName, HeaderValue};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use laravel_rust_location_core::{
    CloudflareConfig, CloudflareDriver, Driver, GeoPluginDriver, HttpConfig, HttpDriverConfig, HttpRequest,
    HttpResponse, HttpTransport, Ip2LocationIoDriver, IpApiDriver, IpApiProDriver, IpDataDriver,
    IpInfoDriver, IpInfoLiteDriver, KloudendDriver, LocationError, LocationFake, LocationManager,
    LocationRequest, MaxMindConfig, MaxMindDriver, MaxMindLocalType, Position, normalize_locales, redact_url,
};

#[derive(Debug, Deserialize)]
struct CaseFile {
    cases: Vec<CoreCase>,
}

#[derive(Debug, Deserialize)]
struct FixtureFile {
    cases: Vec<FixtureEntry>,
}

#[derive(Debug, Deserialize)]
struct FixtureEntry {
    id: String,
    out: Map<String, Value>,
}

#[derive(Debug, Deserialize)]
struct HttpMock {
    status: u16,
    body: Value,
}

#[derive(Debug, Deserialize)]
struct CoreCase {
    id: String,
    #[serde(rename = "fn")]
    func: String,
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    driver: Option<String>,
    #[serde(default)]
    fallbacks: Vec<String>,
    #[serde(default)]
    attributes: Map<String, Value>,
    #[serde(default)]
    config: Map<String, Value>,
    #[serde(default)]
    headers: HashMap<String, String>,
    #[serde(default)]
    remote_addr: Option<String>,
    #[serde(default)]
    custom_ip: Option<String>,
    #[serde(default)]
    custom_headers: HashMap<String, String>,
    #[serde(default)]
    responses: HashMap<String, Map<String, Value>>,
    #[serde(default)]
    http_responses: HashMap<String, HttpMock>,
    #[serde(default)]
    http: HashMap<String, f64>,
    #[serde(default)]
    total_timeout: Option<f64>,
    #[serde(default)]
    local_type: Option<String>,
    #[serde(default)]
    database_type: Option<String>,
    #[serde(default)]
    db_languages: Vec<String>,
    #[serde(default)]
    locales: Vec<String>,
    #[serde(default)]
    entries: BTreeMap<String, Value>,
}

struct MockTransport {
    responses: HashMap<String, HttpMock>,
}

impl HttpTransport for MockTransport {
    fn get<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, LocationError>> {
        Box::pin(async move {
            assert_eq!(
                req.accept,
                Some("application/json"),
                "expected application/json Accept header"
            );
            let url = req.url.as_str();
            for (pattern, response) in &self.responses {
                let effective = if pattern == "http://ipinfo.io/*" {
                    "https://ipinfo.io/*"
                } else {
                    pattern.as_str()
                };
                let prefix = effective.trim_end_matches('*');
                if url.starts_with(prefix) {
                    let body = match &response.body {
                        Value::String(s) => s.clone(),
                        other => serde_json::to_string(other).expect("serialize mock body"),
                    };
                    return Ok(HttpResponse::new(response.status, body));
                }
            }
            panic!("unexpected HTTP request in conformance test: {}", redact_url(url));
        })
    }
}

struct RecordingTimeoutTransport {
    observed_timeouts: Arc<Mutex<Vec<(Duration, Duration)>>>,
}

impl HttpTransport for RecordingTimeoutTransport {
    fn get<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, LocationError>> {
        Box::pin(async move {
            self.observed_timeouts
                .lock()
                .expect("lock observed timeouts")
                .push((req.timeout, req.connect_timeout));
            Ok(HttpResponse::new(500, ""))
        })
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn cases_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("conformance_cases")
}

#[tokio::test]
async fn core_conformance_matches_php_fixtures() {
    let fixtures_dir = repo_root().join("conformance").join("fixtures");
    let mut fixture_files: Vec<PathBuf> = fs::read_dir(&fixtures_dir)
        .expect("read conformance/fixtures")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    fixture_files.sort();
    assert!(!fixture_files.is_empty(), "no fixture files found");

    let mut total_count = 0usize;
    let mut seen = HashSet::new();

    for fixture_file in fixture_files {
        let filename = fixture_file
            .file_name()
            .and_then(|s| s.to_str())
            .expect("fixture filename");
        let case_path = cases_dir().join(filename);
        let case_file: CaseFile =
            serde_json::from_str(&fs::read_to_string(&case_path).expect("read case file"))
                .unwrap_or_else(|e| panic!("parse {}: {e}", case_path.display()));
        let mut cases: HashMap<String, CoreCase> =
            case_file.cases.into_iter().map(|c| (c.id.clone(), c)).collect();

        let fixture_data: FixtureFile =
            serde_json::from_str(&fs::read_to_string(&fixture_file).expect("read fixture file"))
                .unwrap_or_else(|e| panic!("parse {}: {e}", fixture_file.display()));

        for entry in fixture_data.cases {
            total_count += 1;
            let case = cases
                .remove(&entry.id)
                .unwrap_or_else(|| panic!("case {} missing input in {filename}", entry.id));
            assert!(seen.insert(entry.id.clone()), "duplicate fixture id {}", entry.id);

            let got = run_core_case(&case).await;
            let want = normalize_php_fixture(&case, entry.out);
            assert_eq!(
                Value::Object(got),
                Value::Object(want),
                "conformance mismatch for case `{}`",
                case.id
            );
        }

        assert!(
            cases.is_empty(),
            "{filename} has unmatched input cases: {:?}",
            cases.keys().collect::<Vec<_>>()
        );
    }

    assert_eq!(total_count, 66, "expected 66 synced PHP conformance fixtures");
}

async fn run_core_case(case: &CoreCase) -> Map<String, Value> {
    let transport: Arc<dyn HttpTransport> = Arc::new(MockTransport {
        responses: case
            .http_responses
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    HttpMock {
                        status: v.status,
                        body: v.body.clone(),
                    },
                )
            })
            .collect(),
    });
    let http_cfg = HttpConfig::default().with_transport(transport);

    match case.func.as_str() {
        "position.make" | "position.is_empty" => {
            let pos = Position::make(&case.attributes);
            let mut out = Map::new();
            out.insert("is_empty".to_owned(), Value::Bool(pos.is_empty()));
            if case.func == "position.make" {
                out.insert("array".to_owned(), Value::Object(pos.to_php_map()));
            }
            out
        }
        "driver.url" => {
            let name = case.driver.as_deref().expect("driver name");
            let ip = case.ip.as_deref().expect("ip");
            let url = driver_url(name, &case.config, http_cfg, ip)
                .unwrap_or_else(|e| panic!("case `{}` url failed: {e}", case.id));
            let mut out = Map::new();
            out.insert("url".to_owned(), Value::String(url));
            out
        }
        "manager.driver_not_found" => {
            let name = case.driver.as_deref().expect("driver name");
            assert!(
                build_driver(name, &case.config, &http_cfg).is_none(),
                "case `{}` expected unknown driver",
                case.id
            );
            let err = LocationManager::builder()
                .build()
                .expect_err("empty manager must fail");
            assert!(
                matches!(err, LocationError::DriverNotFound { .. }),
                "case `{}` unexpected error: {err:?}",
                case.id
            );
            let mut out = Map::new();
            out.insert(
                "error_class".to_owned(),
                Value::String("Stevebauman\\Location\\Exceptions\\DriverDoesNotExistException".to_owned()),
            );
            out
        }
        "manager.drivers" => {
            let primary_name = case.driver.as_deref().expect("driver name");
            let manager = build_manager(primary_name, &case.fallbacks, &case.config, &http_cfg);
            let names: Vec<Value> = manager.driver_names().into_iter().map(Value::String).collect();
            let mut out = Map::new();
            out.insert("drivers".to_owned(), Value::Array(names));
            out
        }
        "manager.resolve_request_using" => {
            let manager = build_manager("cloudflare", &[], &case.config, &http_cfg);
            let custom_ip = case.custom_ip.clone().unwrap_or_default();
            let custom_headers = case.custom_headers.clone();
            manager.resolve_request_using(move || make_request(&custom_ip, &custom_headers));
            let pos = manager.get(None).await;
            fixture_position(pos)
        }
        "manager.total_timeout" => run_timeout_case(case).await,
        "http.lookup" | "cloudflare.lookup" => {
            let (primary, fallbacks): (String, Vec<String>) = if case.func == "cloudflare.lookup" {
                ("cloudflare".to_owned(), case.fallbacks.clone())
            } else {
                let primary = case
                    .config
                    .get("location.driver")
                    .and_then(Value::as_str)
                    .expect("location.driver")
                    .to_owned();
                let fallbacks = case
                    .config
                    .get("location.fallbacks")
                    .and_then(Value::as_array)
                    .map(|arr| arr.iter().filter_map(Value::as_str).map(str::to_owned).collect())
                    .unwrap_or_default();
                (primary, fallbacks)
            };

            let testing_enabled = case
                .config
                .get("location.testing.enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let testing_ip = case
                .config
                .get("location.testing.ip")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();

            let mut builder = LocationManager::builder()
                .driver_arc(
                    build_driver(&primary, &case.config, &http_cfg)
                        .unwrap_or_else(|| panic!("unknown driver {primary}")),
                )
                .fallbacks(
                    fallbacks
                        .iter()
                        .map(|n| {
                            build_driver(n, &case.config, &http_cfg)
                                .unwrap_or_else(|| panic!("unknown fallback {n}"))
                        })
                        .collect(),
                )
                .testing(testing_enabled, testing_ip);

            let remote = case.remote_addr.clone().unwrap_or_default();
            let headers = case.headers.clone();
            builder = builder.resolve_request_using(move || make_request(&remote, &headers));
            let manager = builder.build().expect("build manager");

            let pos = manager.get(case.ip.as_deref()).await;
            fixture_position(pos)
        }
        "fake.lookup" => {
            let responses: Vec<(String, Position)> = case
                .responses
                .iter()
                .map(|(pattern, attrs)| (pattern.clone(), Position::make(attrs)))
                .collect();
            let fake = LocationFake::new(responses);
            let pos = fake.get(case.ip.as_deref());
            fixture_position(pos)
        }
        "maxmind.local" => {
            let db_type = case.database_type.as_deref().unwrap_or("GeoLite2-City");
            let local_type = MaxMindLocalType::parse(case.local_type.as_deref().unwrap_or("city"))
                .expect("valid local_type");
            let bytes = common::build_synthetic_mmdb(db_type, &case.db_languages, &case.entries);
            let dir = tempfile::tempdir().expect("tempdir");
            let db_path = dir.path().join("synthetic.mmdb");
            fs::write(&db_path, bytes).expect("write synthetic mmdb");

            let cfg = MaxMindConfig::new()
                .with_local_type(local_type)
                .with_locales(case.locales.clone())
                .with_local_path(db_path);
            let manager = LocationManager::builder()
                .driver(MaxMindDriver::new(cfg))
                .build()
                .expect("build maxmind manager");
            let pos = manager.get(case.ip.as_deref()).await;
            fixture_position(pos)
        }
        "maxmind.locales" => {
            let normalized = normalize_locales(&case.locales);
            let mut out = Map::new();
            out.insert(
                "locales".to_owned(),
                Value::Array(normalized.into_iter().map(Value::String).collect()),
            );
            out
        }
        other => panic!("unknown conformance case fn `{other}` in case `{}`", case.id),
    }
}

async fn run_timeout_case(case: &CoreCase) -> Map<String, Value> {
    let observed = Arc::new(Mutex::new(Vec::new()));
    let transport = Arc::new(RecordingTimeoutTransport {
        observed_timeouts: Arc::clone(&observed),
    });
    let mut http_cfg = HttpConfig::default().with_transport(transport);
    if let Some(&secs) = case.http.get("timeout") {
        http_cfg = http_cfg.with_timeout(Duration::from_secs_f64(secs));
    }
    if let Some(&secs) = case.http.get("connect_timeout") {
        http_cfg = http_cfg.with_connect_timeout(Duration::from_secs_f64(secs));
    }

    let mut builder = LocationManager::builder()
        .driver(IpApiDriver::new(
            HttpDriverConfig::new().with_http(http_cfg.clone()),
        ))
        .fallback(IpInfoDriver::new(
            HttpDriverConfig::new().with_http(http_cfg.clone()),
        ))
        .fallback(GeoPluginDriver::new(HttpDriverConfig::new().with_http(http_cfg)));
    if let Some(total) = case.total_timeout {
        builder = builder.total_timeout(Duration::from_secs_f64(total));
    }
    let manager = builder.build().expect("build timeout manager");
    let pos = manager.get(case.ip.as_deref()).await;
    let calls = observed.lock().expect("lock timeouts").clone();

    let mut out = fixture_position(pos);
    out.insert("calls".to_owned(), json!(calls.len()));
    let mut first_le = Value::Null;
    if let Some(total) = case.total_timeout {
        let budget = Duration::from_secs_f64(total);
        if let Some(&(first_timeout, first_connect)) = calls.first() {
            first_le = Value::Bool(
                !first_timeout.is_zero()
                    && first_timeout <= budget
                    && !first_connect.is_zero()
                    && first_connect <= budget,
            );
        }
    } else {
        let expected_timeout = Duration::from_secs_f64(case.http["timeout"]);
        let expected_connect = Duration::from_secs_f64(case.http["connect_timeout"]);
        for &(t, c) in &calls {
            assert_eq!(t, expected_timeout, "case `{}` timeout mismatch", case.id);
            assert_eq!(c, expected_connect, "case `{}` connect_timeout mismatch", case.id);
        }
    }
    out.insert("first_timeout_le_budget".to_owned(), first_le);
    out
}

fn build_manager(
    primary: &str,
    fallbacks: &[String],
    config: &Map<String, Value>,
    http_cfg: &HttpConfig,
) -> LocationManager {
    let p = build_driver(primary, config, http_cfg).unwrap_or_else(|| panic!("unknown driver {primary}"));
    let fb: Vec<Arc<dyn Driver>> = fallbacks
        .iter()
        .map(|name| build_driver(name, config, http_cfg).unwrap_or_else(|| panic!("unknown fallback {name}")))
        .collect();
    LocationManager::builder()
        .driver_arc(p)
        .fallbacks(fb)
        .build()
        .expect("build manager")
}

fn http_driver_cfg(name: &str, config: &Map<String, Value>, http_cfg: &HttpConfig) -> HttpDriverConfig {
    let token_section = match name {
        "ip_api_pro" => Some("ip_api"),
        "ip_info" | "ip_info_lite" => Some("ipinfo"),
        "ip_data" => Some("ipdata"),
        "ip2locationio" => Some("ip2locationio"),
        "kloudend" => Some("kloudend"),
        _ => None,
    };
    let mut cfg = HttpDriverConfig::new().with_http(http_cfg.clone());
    if let Some(sec) = token_section
        && let Some(token) = config
            .get(&format!("location.{sec}.token"))
            .and_then(Value::as_str)
    {
        cfg = cfg.with_token(token);
    }
    cfg
}

fn build_driver(name: &str, config: &Map<String, Value>, http_cfg: &HttpConfig) -> Option<Arc<dyn Driver>> {
    let cfg = http_driver_cfg(name, config, http_cfg);
    match name {
        "ip_api" => Some(Arc::new(IpApiDriver::new(cfg))),
        "ip_api_pro" => Some(Arc::new(IpApiProDriver::new(cfg))),
        "ip_info" => Some(Arc::new(IpInfoDriver::new(cfg))),
        "ip_info_lite" => Some(Arc::new(IpInfoLiteDriver::new(cfg))),
        "ip_data" => Some(Arc::new(IpDataDriver::new(cfg))),
        "ip2locationio" => Some(Arc::new(Ip2LocationIoDriver::new(cfg))),
        "geo_plugin" => Some(Arc::new(GeoPluginDriver::new(cfg))),
        "kloudend" => Some(Arc::new(KloudendDriver::new(cfg))),
        "cloudflare" => Some(Arc::new(CloudflareDriver::new(
            CloudflareConfig::new().with_trust_all_proxies(true),
        ))),
        "maxmind" => Some(Arc::new(MaxMindDriver::default())),
        _ => None,
    }
}

fn driver_url(
    name: &str,
    config: &Map<String, Value>,
    http_cfg: HttpConfig,
    ip: &str,
) -> Result<String, LocationError> {
    let cfg = http_driver_cfg(name, config, &http_cfg);
    match name {
        "ip_api" => IpApiDriver::new(cfg).url(ip),
        "ip_api_pro" => IpApiProDriver::new(cfg).url(ip),
        "ip_info" => IpInfoDriver::new(cfg).url(ip),
        "ip_info_lite" => IpInfoLiteDriver::new(cfg).url(ip),
        "ip_data" => IpDataDriver::new(cfg).url(ip),
        "ip2locationio" => Ip2LocationIoDriver::new(cfg).url(ip),
        "geo_plugin" => GeoPluginDriver::new(cfg).url(ip),
        "kloudend" => KloudendDriver::new(cfg).url(ip),
        other => panic!("unexpected driver.url target {other}"),
    }
}

fn make_request(ip: &str, headers: &HashMap<String, String>) -> LocationRequest {
    let mut req = LocationRequest::new().with_peer_addr(ip);
    for (k, v) in headers {
        let name = HeaderName::from_bytes(k.as_bytes()).expect("valid header name");
        let value = HeaderValue::from_str(v).expect("valid header value");
        req = req.with_header(name, value);
    }
    req
}

fn fixture_position(pos: Option<Position>) -> Map<String, Value> {
    let mut out = Map::new();
    let Some(p) = pos else {
        out.insert("position".to_owned(), Value::Bool(false));
        return out;
    };
    let mut map = p.to_php_map();
    match p.driver.as_deref() {
        None | Some("") => {
            // PHP fake fixtures omit the unset `driver` property.
            map.remove("driver");
        }
        Some(driver) => {
            let class = match driver {
                "ip_api" => "IpApi",
                "ip_api_pro" => "IpApiPro",
                "ip_info" => "IpInfo",
                "ip_info_lite" => "IpInfoLite",
                "ip_data" => "IpData",
                "ip2locationio" => "Ip2locationio",
                "geo_plugin" => "GeoPlugin",
                "kloudend" => "Kloudend",
                "cloudflare" => "Cloudflare",
                "maxmind" => "MaxMind",
                other => panic!("unknown driver class for {other}"),
            };
            map.insert(
                "driver_class".to_owned(),
                Value::String(format!("Stevebauman\\Location\\Drivers\\{class}")),
            );
        }
    }
    out.insert("position".to_owned(), Value::Object(map));
    out
}

fn normalize_php_fixture(case: &CoreCase, mut out: Map<String, Value>) -> Map<String, Value> {
    if matches!(case.id.as_str(), "ipinfo-url-no-token" | "ipinfo-url-with-token")
        && let Some(Value::String(url)) = out.get_mut("url")
    {
        // Deliberate divergence (`driver.ip_info`): default to HTTPS to protect tokens.
        *url = url.replacen("http://ipinfo.io/", "https://ipinfo.io/", 1);
    }
    match case.func.as_str() {
        "manager.driver_not_found" => {
            out.remove("message");
        }
        "manager.total_timeout" => {
            out.remove("first_connect_le_budget");
            out.remove("exact_options");
        }
        _ => {}
    }
    out
}
