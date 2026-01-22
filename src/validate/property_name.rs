// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Validated ZFS user property name.

use std::fmt;

use crate::error::{InvalidPropertyName, MAX_PROPERTY_NAME_LEN};

/// A validated ZFS user property name.
///
/// User property names must be in the format `namespace:property` where:
/// - Both namespace and property contain only alphanumeric characters, `_`, `-`, `.`
/// - The colon `:` separates namespace from property name
///
/// This prevents Lua injection attacks when the property name is embedded
/// in channel program scripts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PropertyName(&'static str);

impl PropertyName {
    /// Create a new validated property name from a static string.
    ///
    /// # Panics
    ///
    /// Panics if the name:
    /// - Is empty
    /// - Exceeds the maximum length
    /// - Does not contain exactly one colon (must be `namespace:property` format)
    /// - Contains invalid characters
    ///
    /// Since property names are always static strings known at compile time,
    /// invalid names are programmer errors and should fail fast.
    pub fn new(s: &'static str) -> Self {
        match Self::try_new(s) {
            Ok(name) => name,
            Err(e) => panic!("invalid property name: {e}"),
        }
    }

    /// Try to create a validated property name, returning an error on invalid input.
    ///
    /// Use this when you need to handle validation errors gracefully, such as
    /// when validating user input or in tests.
    pub fn try_new(s: &'static str) -> Result<Self, InvalidPropertyName> {
        Self::validate(s)?;
        Ok(Self(s))
    }

    /// Validate a property name string without creating a `PropertyName`.
    ///
    /// This is useful for testing validation logic with arbitrary strings.
    pub fn validate(s: &str) -> Result<(), InvalidPropertyName> {
        if s.is_empty() {
            return Err(InvalidPropertyName::empty());
        }

        if s.len() > MAX_PROPERTY_NAME_LEN {
            return Err(InvalidPropertyName::too_long(
                s.len(),
                MAX_PROPERTY_NAME_LEN,
            ));
        }

        // Must contain exactly one colon (namespace:property format)
        let colon_count = s.chars().filter(|c| *c == ':').count();
        if colon_count != 1 {
            return Err(InvalidPropertyName::missing_or_multiple_colons(s));
        }

        // Check for valid characters only (alphanumeric, '_', '-', '.', ':')
        for c in s.chars() {
            if !c.is_ascii_alphanumeric() && !"-_.:".contains(c) {
                return Err(InvalidPropertyName::invalid_char(s, c));
            }
        }

        // Ensure neither part is empty
        let parts: Vec<&str> = s.split(':').collect();
        if parts[0].is_empty() || parts[1].is_empty() {
            return Err(InvalidPropertyName::empty_namespace_or_property(s));
        }

        Ok(())
    }

    /// Get the property name as a string slice.
    pub const fn as_str(&self) -> &'static str {
        self.0
    }
}

impl fmt::Display for PropertyName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl AsRef<str> for PropertyName {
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
        // These should not panic
        let _ = PropertyName::new("oxide:epoch");
        let _ = PropertyName::new("user:custom");
        let _ = PropertyName::new("my-namespace:my-property");
        let _ = PropertyName::new("ns_1:prop_2");
        let _ = PropertyName::new("com.example:setting");
    }

    #[test]
    fn test_invalid_property_names() {
        // Empty
        assert!(PropertyName::validate("").is_err());

        // No colon
        assert!(PropertyName::validate("nocolon").is_err());

        // Multiple colons
        assert!(PropertyName::validate("a:b:c").is_err());

        // Empty namespace
        assert!(PropertyName::validate(":property").is_err());

        // Empty property
        assert!(PropertyName::validate("namespace:").is_err());

        // Quotes (Lua injection risk)
        assert!(PropertyName::validate("ns:\"bad\"").is_err());

        // Backslash
        assert!(PropertyName::validate("ns:bad\\prop").is_err());

        // Spaces
        assert!(PropertyName::validate("ns:bad prop").is_err());
    }

    #[test]
    fn test_property_name_length_limit() {
        // Just under the limit should work (with colon for valid format)
        let long_ns = "a".repeat(MAX_PROPERTY_NAME_LEN - 2);
        let long_name = format!("{}:b", long_ns);
        assert!(PropertyName::validate(&long_name).is_ok());

        // Over the limit should fail
        let too_long_ns = "a".repeat(MAX_PROPERTY_NAME_LEN);
        let too_long = format!("{}:b", too_long_ns);
        let err = PropertyName::validate(&too_long).unwrap_err();
        assert!(matches!(err, InvalidPropertyName::TooLong { .. }));
    }
}
