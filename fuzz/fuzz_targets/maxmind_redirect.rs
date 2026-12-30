#![no_main]

use laravel_rust_location_core::drivers::maxmind::download_redirect;
use libfuzzer_sys::fuzz_target;
use url::Url;

fuzz_target!(|location: &str| {
    let endpoint = Url::parse("https://example.test/sample-key/archive").unwrap();
    if let Ok(url) = download_redirect(
        &endpoint,
        "https://example.test/{key}/archive",
        location,
        "sample-key",
    ) {
        assert_eq!(url.scheme(), "https");
        assert!(url.username().is_empty() && url.password().is_none());
    }
});
