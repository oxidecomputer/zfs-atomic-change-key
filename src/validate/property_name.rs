// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Validated ZFS user property name.

use std::fmt;

use crate::error::{InvalidProperty, MAX_PROPERTY_NAME_LEN};

/// A validated ZFS user property name.
///
/// User property names must be in the format `namespace:property` where:
/// - Both namespace and property contain only alphanumeric characters, `_`, `-`, `.`
/// - The colon `:` separates namespace from property name
///
/// This prevents Lua injection attacks when the property name is embedded
/// in channel program scripts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Property(&'static str);

impl Property {
    /// Validate a property name string.
    ///
    /// Property names must be in `namespace:property` format with exactly one
    /// colon, using only alphanumeric characters, `_`, `-`, and `.`.
    pub fn validate(s: &str) -> Result<(), InvalidProperty> {
        if s.is_empty() {
            return Err(InvalidProperty::empty());
        }

        if s.len() > MAX_PROPERTY_NAME_LEN {
            return Err(InvalidProperty::too_long(s.len(), MAX_PROPERTY_NAME_LEN));
        }

        // Must contain exactly one colon (namespace:property format)
        let colon_count = s.chars().filter(|c| *c == ':').count();
        if colon_count != 1 {
            return Err(InvalidProperty::missing_or_multiple_colons(s));
        }

        // Check for valid characters only (alphanumeric, '_', '-', '.', ':')
        for c in s.chars() {
            if !c.is_ascii_alphanumeric() && !"-_.:".contains(c) {
                return Err(InvalidProperty::invalid_char(s, c));
            }
        }

        // Ensure neither part is empty
        let parts: Vec<&str> = s.split(':').collect();
        if parts[0].is_empty() || parts[1].is_empty() {
            return Err(InvalidProperty::empty_namespace_or_property(s));
        }

        Ok(())
    }
}

impl fmt::Display for Property {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl AsRef<str> for Property {
    fn as_ref(&self) -> &str {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::MAX_PROPERTY_NAME_LEN;

    #[test]
    fn test_valid_property_names() {
        assert!(Property::validate("oxide:epoch").is_ok());
        assert!(Property::validate("user:custom").is_ok());
        assert!(Property::validate("my-namespace:my-property").is_ok());
        assert!(Property::validate("ns_1:prop_2").is_ok());
        assert!(Property::validate("com.example:setting").is_ok());
    }

    #[test]
    fn test_invalid_property_names() {
        // Empty
        assert!(Property::validate("").is_err());

        // No colon
        assert!(Property::validate("nocolon").is_err());

        // Multiple colons
        assert!(Property::validate("a:b:c").is_err());

        // Empty namespace
        assert!(Property::validate(":property").is_err());

        // Empty property
        assert!(Property::validate("namespace:").is_err());

        // Quotes (Lua injection risk)
        assert!(Property::validate("ns:\"bad\"").is_err());

        // Backslash
        assert!(Property::validate("ns:bad\\prop").is_err());

        // Spaces
        assert!(Property::validate("ns:bad prop").is_err());
    }

    #[test]
    fn test_property_name_length_limit() {
        // Just under the limit should work (with colon for valid format)
        let long_ns = "a".repeat(MAX_PROPERTY_NAME_LEN - 2);
        let long_name = format!("{}:b", long_ns);
        assert!(Property::validate(&long_name).is_ok());

        // Over the limit should fail
        let too_long_ns = "a".repeat(MAX_PROPERTY_NAME_LEN);
        let too_long = format!("{}:b", too_long_ns);
        let err = Property::validate(&too_long).unwrap_err();
        assert!(matches!(err, InvalidProperty::TooLong { .. }));
    }
}
