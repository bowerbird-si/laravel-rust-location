//! Rust port of stevebauman/location: IP address geolocation with pluggable drivers, fallbacks, MaxMind DB, and testing fakes.
//!
//! Upstream: <https://github.com/stevebauman/location>
//!
//! ```
//! assert_eq!(laravel_rust_location::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_location::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
