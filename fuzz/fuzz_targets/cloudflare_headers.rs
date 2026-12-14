#![no_main]

use http::header::{HeaderName, HeaderValue};
use laravel_rust_location_core::{
    CloudflareConfig, CloudflareDriver, LocationError, LocationRequest, parse_trusted_proxies,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut parts = text.split('\0');
    let cidr = parts.next().unwrap_or("");
    let peer = parts.next().unwrap_or("");
    let country = parts.next().unwrap_or("");
    let city = parts.next().unwrap_or("");
    let extra = parts.next();

    let Ok((prefixes, trust_all)) = parse_trusted_proxies([cidr]) else {
        return;
    };
    let driver = CloudflareDriver::new(
        CloudflareConfig::new()
            .with_trusted_proxies(prefixes)
            .with_trust_all_proxies(trust_all),
    );
    let mut req = LocationRequest::for_ip("192.0.2.10").with_peer_addr(peer);
    let mut country_count = 0usize;
    if let Ok(val) = HeaderValue::from_str(country) {
        req = req.with_header(HeaderName::from_static("cf-ipcountry"), val);
        country_count += 1;
    }
    if let Ok(val) = HeaderValue::from_str(city) {
        req = req.with_header(HeaderName::from_static("cf-ipcity"), val);
    }
    if let Some(dup) = extra
        && !dup.is_empty()
        && let Ok(val) = HeaderValue::from_str(dup)
    {
        req = req.with_header(HeaderName::from_static("cf-ipcountry"), val);
        country_count += 1;
    }
    let has_dup = country_count > 1;

    // An untrusted (default fail-closed) driver must never accept headers for any input.
    let closed_driver = CloudflareDriver::new(CloudflareConfig::new());
    assert!(
        matches!(
            closed_driver.lookup_sync(&req),
            Err(LocationError::UntrustedProxy { driver: "cloudflare" })
        ),
        "fail-closed CloudflareDriver accepted headers without trusted proxy"
    );

    if let Ok(Some(pos)) = driver.lookup_sync(&req) {
        assert!(!has_dup, "accepted duplicate CF-IPCountry header");
        assert_eq!(pos.country_code, pos.iso_code);
        let code = pos.country_code.as_deref().unwrap_or("");
        assert_eq!(code.len(), 2);
        assert!(!code.eq_ignore_ascii_case("XX"));
        assert!(code.bytes().all(|b| b.is_ascii_alphabetic()));
    }
});
