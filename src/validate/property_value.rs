// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Validated ZFS property value.

use std::fmt;

use crate::error::{InvalidPropertyValue, MAX_PROPERTY_VALUE_LEN};

/// A validated ZFS property value.
///
/// Property values must not contain characters that could cause Lua injection:
/// - No quotes (single or double)
/// - No backslashes
/// - No square brackets (Lua long string delimiters)
/// - No control characters (including null bytes)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertyValue(String);

impl PropertyValue {
    /// Create a new validated property value.
    ///
    /// # Errors
    ///
    /// Returns an error if the value contains unsafe characters.
    pub fn new(s: &str) -> Result<Self, InvalidPropertyValue> {
        if s.len() > MAX_PROPERTY_VALUE_LEN {
            return Err(InvalidPropertyValue::too_long(
                s.len(),
                MAX_PROPERTY_VALUE_LEN,
            ));
        }

        // Check for unsafe characters
        // Quotes, backslashes, brackets, and control characters can enable Lua injection
        for c in s.chars() {
            if c == '"' || c == '\'' || c == '\\' || c == '[' || c == ']' || c.is_control() {
                return Err(InvalidPropertyValue::invalid_char(s, c));
            }
        }

        Ok(Self(s.to_string()))
    }

    /// Get the property value as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PropertyValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl AsRef<str> for PropertyValue {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for PropertyValue {
    type Error = InvalidPropertyValue;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        Self::new(s)
    }
}

impl TryFrom<String> for PropertyValue {
    type Error = InvalidPropertyValue;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::new(&s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::MAX_PROPERTY_VALUE_LEN;

    #[test]
    fn test_valid_property_values() {
        assert!(PropertyValue::new("123").is_ok());
        assert!(PropertyValue::new("hello").is_ok());
        assert!(PropertyValue::new("hello world").is_ok()); // Spaces OK in values
        assert!(PropertyValue::new("2024-01-15T12:00:00Z").is_ok());
        assert!(PropertyValue::new("").is_ok()); // Empty value is OK
    }

    #[test]
    fn test_invalid_property_values() {
        // Double quotes
        assert!(PropertyValue::new("bad\"value").is_err());

        // Single quotes
        assert!(PropertyValue::new("bad'value").is_err());

        // Backslash
        assert!(PropertyValue::new("bad\\value").is_err());

        // Square brackets (Lua long string delimiters)
        assert!(PropertyValue::new("bad[value").is_err());
        assert!(PropertyValue::new("bad]value").is_err());
        assert!(PropertyValue::new("[[long string]]").is_err());

        // Control characters
        assert!(PropertyValue::new("bad\nvalue").is_err());
        assert!(PropertyValue::new("bad\0value").is_err());
    }

    #[test]
    fn test_property_value_length_limit() {
        // Just at the limit should work
        let long_value = "a".repeat(MAX_PROPERTY_VALUE_LEN);
        assert!(PropertyValue::new(&long_value).is_ok());

        // Over the limit should fail
        let too_long = "a".repeat(MAX_PROPERTY_VALUE_LEN + 1);
        let err = PropertyValue::new(&too_long).unwrap_err();
        assert!(matches!(err, InvalidPropertyValue::TooLong { .. }));
    }

    #[test]
    fn test_try_from_implementations() {
        // PropertyValue
        let pv: Result<PropertyValue, _> = "valid value".try_into();
        assert!(pv.is_ok());
        let pv: Result<PropertyValue, _> = "bad\"value".try_into();
        assert!(pv.is_err());
    }
}
