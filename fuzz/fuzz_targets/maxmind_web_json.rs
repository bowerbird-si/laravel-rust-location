#![no_main]

use laravel_rust_location_core::parse_maxmind_web_json;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let locales = vec!["de".to_owned(), "en".to_owned()];
    if let Ok(Some(pos)) = parse_maxmind_web_json(data, &locales) {
        assert!(!pos.is_empty());
        assert_eq!(pos.country_code, pos.iso_code);
        assert_eq!(pos.zip_code, pos.postal_code);
    }
});
