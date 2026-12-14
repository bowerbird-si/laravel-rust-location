//! Geolocation position record.
//!
//! Corresponds to PHP's `Stevebauman\Location\Position`.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The geolocation record returned by a driver lookup (PHP: `Stevebauman\Location\Position`).
///
/// Construct with [`Position::default`] and builder methods (such as [`Position::with_country_code`]),
/// or hydrate from a camelCase/snake_case attribute map via [`Position::make`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Position {
    /// The IP address that was looked up.
    pub ip: Option<String>,
    /// The name of the driver that produced this position (for example `"ip_api"` or `"maxmind"`).
    pub driver: Option<String>,
    /// Full country name (for example `"United Kingdom"`).
    pub country_name: Option<String>,
    /// ISO 4217 currency code (for example `"GBP"`).
    pub currency_code: Option<String>,
    /// Two-letter ISO 3166-1 alpha-2 country code (for example `"GB"`).
    pub country_code: Option<String>,
    /// Region or subdivision code (for example `"WBK"`).
    pub region_code: Option<String>,
    /// Region or subdivision name (for example `"West Berkshire"`).
    pub region_name: Option<String>,
    /// City name (for example `"Exampleford"`).
    pub city_name: Option<String>,
    /// Mirrors [`Self::postal_code`] when populated by a driver. Prefer `postal_code`, as in PHP's `Position`.
    pub zip_code: Option<String>,
    /// ISO country code (populated by drivers such as MaxMind and Cloudflare).
    pub iso_code: Option<String>,
    /// Postal or ZIP code.
    pub postal_code: Option<String>,
    /// Latitude formatted as a decimal string.
    pub latitude: Option<String>,
    /// Longitude formatted as a decimal string.
    pub longitude: Option<String>,
    /// Metropolitan area code.
    pub metro_code: Option<String>,
    /// Telephone area code.
    pub area_code: Option<String>,
    /// IANA timezone name or UTC offset string.
    pub timezone: Option<String>,
}

impl Position {
    /// Creates a new empty [`Position`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Hydrates a [`Position`] from a JSON attribute map (PHP: `Position::make(array $attributes = [])`).
    ///
    /// Both `camelCase` (`countryCode`) and `snake_case` (`country_code`) keys are accepted;
    /// entries are applied in insertion order so later aliases overwrite earlier ones, matching
    /// PHP. Unknown keys are ignored, and empty strings or nulls remain unset (`None`).
    #[must_use]
    pub fn make(attrs: &Map<String, Value>) -> Self {
        let mut pos = Self::new();
        for (key, value) in attrs {
            let parsed = value_to_position_string(Some(value));
            match to_camel_ascii(key).as_str() {
                "ip" => pos.ip = parsed,
                "driver" => pos.driver = parsed,
                "countryName" => pos.country_name = parsed,
                "currencyCode" => pos.currency_code = parsed,
                "countryCode" => pos.country_code = parsed,
                "regionCode" => pos.region_code = parsed,
                "regionName" => pos.region_name = parsed,
                "cityName" => pos.city_name = parsed,
                "zipCode" => pos.zip_code = parsed,
                "isoCode" => pos.iso_code = parsed,
                "postalCode" => pos.postal_code = parsed,
                "latitude" => pos.latitude = parsed,
                "longitude" => pos.longitude = parsed,
                "metroCode" => pos.metro_code = parsed,
                "areaCode" => pos.area_code = parsed,
                "timezone" => pos.timezone = parsed,
                _ => {}
            }
        }
        pos
    }

    /// Returns `true` when every location field is unset, empty, or `"0"`, ignoring `ip` and
    /// `driver` (PHP: `Position::isEmpty()`, which uses PHP's `array_filter`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        [
            self.country_name.as_deref(),
            self.currency_code.as_deref(),
            self.country_code.as_deref(),
            self.region_code.as_deref(),
            self.region_name.as_deref(),
            self.city_name.as_deref(),
            self.zip_code.as_deref(),
            self.iso_code.as_deref(),
            self.postal_code.as_deref(),
            self.latitude.as_deref(),
            self.longitude.as_deref(),
            self.metro_code.as_deref(),
            self.area_code.as_deref(),
            self.timezone.as_deref(),
        ]
        .into_iter()
        .all(|field| matches!(field, None | Some("" | "0")))
    }

    /// Serializes this position to a PHP-compatible camelCase map (PHP: `Position::toArray()`).
    ///
    /// Nullable location fields emit JSON `null` when unset; `ip` and `driver` are omitted when
    /// unset, matching PHP's uninitialized typed properties in `get_object_vars($this)`.
    #[must_use]
    pub fn to_php_map(&self) -> Map<String, Value> {
        let mut map = Map::with_capacity(16);
        let pairs: [(&str, Option<&str>, bool); 16] = [
            ("areaCode", self.area_code.as_deref(), false),
            ("cityName", self.city_name.as_deref(), false),
            ("countryCode", self.country_code.as_deref(), false),
            ("countryName", self.country_name.as_deref(), false),
            ("currencyCode", self.currency_code.as_deref(), false),
            ("driver", self.driver.as_deref(), true),
            ("ip", self.ip.as_deref(), true),
            ("isoCode", self.iso_code.as_deref(), false),
            ("latitude", self.latitude.as_deref(), false),
            ("longitude", self.longitude.as_deref(), false),
            ("metroCode", self.metro_code.as_deref(), false),
            ("postalCode", self.postal_code.as_deref(), false),
            ("regionCode", self.region_code.as_deref(), false),
            ("regionName", self.region_name.as_deref(), false),
            ("timezone", self.timezone.as_deref(), false),
            ("zipCode", self.zip_code.as_deref(), false),
        ];
        for (key, value, omit_when_unset) in pairs {
            match value {
                Some(s) if !s.is_empty() => {
                    map.insert(key.to_owned(), Value::String(s.to_owned()));
                }
                _ if omit_when_unset => {}
                _ => {
                    map.insert(key.to_owned(), Value::Null);
                }
            }
        }
        map
    }

    /// Sets `ip`.
    #[must_use]
    pub fn with_ip(mut self, value: impl Into<String>) -> Self {
        self.ip = non_empty(value.into());
        self
    }

    /// Sets `driver`.
    #[must_use]
    pub fn with_driver(mut self, value: impl Into<String>) -> Self {
        self.driver = non_empty(value.into());
        self
    }

    /// Sets `country_name`.
    #[must_use]
    pub fn with_country_name(mut self, value: impl Into<String>) -> Self {
        self.country_name = non_empty(value.into());
        self
    }

    /// Sets `currency_code`.
    #[must_use]
    pub fn with_currency_code(mut self, value: impl Into<String>) -> Self {
        self.currency_code = non_empty(value.into());
        self
    }

    /// Sets `country_code`.
    #[must_use]
    pub fn with_country_code(mut self, value: impl Into<String>) -> Self {
        self.country_code = non_empty(value.into());
        self
    }

    /// Sets `region_code`.
    #[must_use]
    pub fn with_region_code(mut self, value: impl Into<String>) -> Self {
        self.region_code = non_empty(value.into());
        self
    }

    /// Sets `region_name`.
    #[must_use]
    pub fn with_region_name(mut self, value: impl Into<String>) -> Self {
        self.region_name = non_empty(value.into());
        self
    }

    /// Sets `city_name`.
    #[must_use]
    pub fn with_city_name(mut self, value: impl Into<String>) -> Self {
        self.city_name = non_empty(value.into());
        self
    }

    /// Sets `iso_code`.
    #[must_use]
    pub fn with_iso_code(mut self, value: impl Into<String>) -> Self {
        self.iso_code = non_empty(value.into());
        self
    }

    /// Sets `postal_code` and mirrors it to `zip_code`.
    #[must_use]
    pub fn with_postal_code(mut self, value: impl Into<String>) -> Self {
        let v = non_empty(value.into());
        self.zip_code = v.clone();
        self.postal_code = v;
        self
    }

    /// Sets `zip_code`.
    #[must_use]
    pub fn with_zip_code(mut self, value: impl Into<String>) -> Self {
        self.zip_code = non_empty(value.into());
        self
    }

    /// Sets `latitude`.
    #[must_use]
    pub fn with_latitude(mut self, value: impl Into<String>) -> Self {
        self.latitude = non_empty(value.into());
        self
    }

    /// Sets `longitude`.
    #[must_use]
    pub fn with_longitude(mut self, value: impl Into<String>) -> Self {
        self.longitude = non_empty(value.into());
        self
    }

    /// Sets `metro_code`.
    #[must_use]
    pub fn with_metro_code(mut self, value: impl Into<String>) -> Self {
        self.metro_code = non_empty(value.into());
        self
    }

    /// Sets `area_code`.
    #[must_use]
    pub fn with_area_code(mut self, value: impl Into<String>) -> Self {
        self.area_code = non_empty(value.into());
        self
    }

    /// Sets `timezone`.
    #[must_use]
    pub fn with_timezone(mut self, value: impl Into<String>) -> Self {
        self.timezone = non_empty(value.into());
        self
    }
}

pub(crate) fn non_empty(value: String) -> Option<String> {
    if value.is_empty() { None } else { Some(value) }
}

pub(crate) fn value_to_position_string(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::Null => None,
        Value::String(s) => non_empty(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(true) => Some("1".to_owned()),
        Value::Bool(false) | Value::Array(_) | Value::Object(_) => None,
    }
}

pub(crate) fn format_f64(value: f64) -> Option<String> {
    if !value.is_finite() {
        return None;
    }
    let s = value.to_string();
    non_empty(s)
}

fn to_camel_ascii(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut upper_next = false;
    for ch in raw.chars() {
        if ch == '_' || ch == '-' || ch == ' ' {
            if !out.is_empty() {
                upper_next = true;
            }
            continue;
        }
        if out.is_empty() {
            out.push(ch.to_ascii_lowercase());
            upper_next = false;
        } else if upper_next {
            out.push(ch.to_ascii_uppercase());
            upper_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}
