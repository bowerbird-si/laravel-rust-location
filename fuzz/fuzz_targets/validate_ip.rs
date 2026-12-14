#![no_main]

use laravel_rust_location_core::{HttpDriverConfig, IpApiProDriver, redact_url, validate_ip};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (raw_ip, token) = text.split_once('\0').unwrap_or((text, "test-token"));
    let driver = IpApiProDriver::new(HttpDriverConfig::new().with_token(token));

    match (validate_ip(raw_ip), driver.url(raw_ip)) {
        (Err(_), Err(_)) => {}
        (Ok(ip), Ok(endpoint)) => {
            let parsed = url::Url::parse(&endpoint).expect("driver produced valid URL");
            assert_eq!(parsed.scheme(), "https");
            assert_eq!(parsed.host_str(), Some("pro.ip-api.com"));
            assert_eq!(parsed.path(), format!("/json/{ip}"));
            let redacted = redact_url(&endpoint);
            if !token.is_empty() && token != "REDACTED" {
                let parsed_redacted = url::Url::parse(&redacted).expect("redacted URL valid");
                for (k, v) in parsed_redacted.query_pairs() {
                    if k == "key" {
                        assert_eq!(v, "REDACTED");
                    }
                }
            }
        }
        (ip_res, url_res) => panic!("IP validation mismatch: ip={ip_res:?}, url={url_res:?}"),
    }
});
