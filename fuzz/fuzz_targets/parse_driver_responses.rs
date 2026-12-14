#![no_main]

use laravel_rust_location_core::parse_driver_response;
use libfuzzer_sys::fuzz_target;

const DRIVERS: &[&str] = &[
    "ip_api",
    "ip_api_pro",
    "ip_info",
    "ip_info_lite",
    "ip_data",
    "ip2locationio",
    "geo_plugin",
    "kloudend",
];

fuzz_target!(|data: &[u8]| {
    for &driver in DRIVERS {
        if let Ok(Some(pos)) = parse_driver_response(driver, data) {
            assert!(!pos.is_empty(), "{driver} returned empty position as Some");
            assert_eq!(pos.zip_code, pos.postal_code, "{driver} zip/postal mismatch");
        }
    }
});
