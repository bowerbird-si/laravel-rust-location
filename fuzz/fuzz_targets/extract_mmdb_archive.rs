#![no_main]

use laravel_rust_location_core::extract_mmdb_archive;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    const CAP: u64 = 1 << 20;
    if let Ok(mmdb) = extract_mmdb_archive(data, CAP) {
        assert!((mmdb.len() as u64) <= CAP);
    }
});
