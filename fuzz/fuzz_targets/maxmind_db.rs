#![no_main]

use std::net::{IpAddr, Ipv4Addr};

use laravel_rust_location_core::{MaxMindLocalType, lookup_mmdb_bytes, verify_mmdb_bytes};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    let locales = vec!["en".to_owned()];
    let _ = verify_mmdb_bytes(data, MaxMindLocalType::City);
    let _ = verify_mmdb_bytes(data, MaxMindLocalType::Country);
    let _ = lookup_mmdb_bytes(data, ip, &locales, MaxMindLocalType::City);
    let _ = lookup_mmdb_bytes(data, ip, &locales, MaxMindLocalType::Country);
});
