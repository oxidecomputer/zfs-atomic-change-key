// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Validated types for ZFS names to prevent injection attacks.
//!
//! ZFS dataset and pool names are embedded in Lua scripts for channel programs.
//! Without validation, specially crafted names could inject arbitrary Lua code.
//! These newtypes ensure names contain only safe characters.

use std::fmt;

use crate::error::{
    InvalidDatasetName, InvalidPropertyName, InvalidPropertyValue, MAX_DATASET_NAME_LEN,
    MAX_PROPERTY_NAME_LEN, MAX_PROPERTY_VALUE_LEN,
};

/// A validated ZFS dataset name.
///
/// Dataset names can only contain:
/// - Alphanumeric characters (a-z, A-Z, 0-9)
/// - Forward slash `/` (for path components)
/// - Underscore `_`
/// - Hyphen `-`
/// - Period `.`
/// - At sign `@` (for snapshot names like `pool/dataset@snap`) - at most one
/// - Colon `:` (rarely used) - at most one, mutually exclusive with `@`
///
/// Additional rules:
/// - Cannot start or end with `/`, `@`, or `:`
/// - Cannot contain consecutive slashes
/// - Cannot contain both `@` and `:` (mutually exclusive)
///
/// This prevents Lua injection attacks when the name is embedded in
/// channel program scripts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatasetName(String);

impl DatasetName {
    /// Create a new validated dataset name.
    ///
    /// # Errors
    ///
    /// Returns an error if the name:
    /// - Is empty
    /// - Contains invalid characters (quotes, backslashes, control chars, etc.)
    pub fn new(s: &str) -> Result<Self, InvalidDatasetName> {
        if s.is_empty() {
            return Err(InvalidDatasetName::empty());
        }

        if s.len() > MAX_DATASET_NAME_LEN {
            return Err(InvalidDatasetName::too_long(s.len(), MAX_DATASET_NAME_LEN));
        }

        // Check for valid characters only
        // ZFS allows: alphanumeric, '/', '_', '-', '.', ':', '@'
        // We explicitly reject: quotes, backslashes, control characters, spaces
        for c in s.chars() {
            if !c.is_ascii_alphanumeric() && !"/-_.:@".contains(c) {
                return Err(InvalidDatasetName::invalid_char(s, c));
            }
        }

        // Additional sanity checks
        if s.starts_with('/') || s.ends_with('/') {
            return Err(InvalidDatasetName::invalid_format(
                s,
                "cannot start or end with '/'",
            ));
        }

        if s.contains("//") {
            return Err(InvalidDatasetName::invalid_format(
                s,
                "cannot contain consecutive slashes",
            ));
        }

        // Validate @ usage (for snapshots): at most once, not at start/end
        let at_count = s.chars().filter(|c| *c == '@').count();
        if at_count > 1 {
            return Err(InvalidDatasetName::invalid_format(
                s,
                "cannot contain more than one '@' (snapshot delimiter)",
            ));
        }
        if s.starts_with('@') || s.ends_with('@') {
            return Err(InvalidDatasetName::invalid_format(
                s,
                "cannot start or end with '@'",
            ));
        }

        // Validate : usage (for bookmarks): at most once, not at start/end
        let colon_count = s.chars().filter(|c| *c == ':').count();
        if colon_count > 1 {
            return Err(InvalidDatasetName::invalid_format(
                s,
                "cannot contain more than one ':'",
            ));
        }
        if s.starts_with(':') || s.ends_with(':') {
            return Err(InvalidDatasetName::invalid_format(
                s,
                "cannot start or end with ':'",
            ));
        }

        // Cannot have both @ and : (snapshot and bookmark are mutually exclusive)
        if at_count > 0 && colon_count > 0 {
            return Err(InvalidDatasetName::invalid_format(
                s,
                "cannot contain both '@' (snapshot) and ':' (bookmark)",
            ));
        }

        Ok(Self(s.to_string()))
    }

    /// Get the dataset name as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Extract the pool name from this dataset path.
    ///
    /// For "pool/dataset/child", returns "pool".
    pub fn pool(&self) -> PoolName {
        let pool = self.0.split('/').next().unwrap_or(&self.0);
        // Safe: pool component of a valid dataset name is always valid
        PoolName(pool.to_string())
    }
}

impl fmt::Display for DatasetName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl AsRef<str> for DatasetName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for DatasetName {
    type Error = InvalidDatasetName;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        Self::new(s)
    }
}

impl TryFrom<String> for DatasetName {
    type Error = InvalidDatasetName;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::new(&s)
    }
}

/// A validated ZFS pool name.
///
/// Pool names are extracted from dataset names and used for ZFS channel program
/// execution. This type provides access to the pool name string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolName(pub(crate) String);

impl PoolName {
    /// Get the pool name as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PoolName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl AsRef<str> for PoolName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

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
            return Err(InvalidPropertyName::too_long(s.len(), MAX_PROPERTY_NAME_LEN));
        }

        // Must contain exactly one colon (namespace:property format)
        let colon_count = s.chars().filter(|c| *c == ':').count();
        if colon_count != 1 {
            return Err(InvalidPropertyName::invalid_format(
                s,
                "must be in 'namespace:property' format with exactly one colon",
            ));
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
            return Err(InvalidPropertyName::invalid_format(
                s,
                "namespace and property name cannot be empty",
            ));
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
            return Err(InvalidPropertyValue::too_long(s.len(), MAX_PROPERTY_VALUE_LEN));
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

/// A user property to set on a ZFS dataset.
#[derive(Debug, Clone)]
pub struct UserProperty {
    /// The property name (e.g., "oxide:epoch").
    pub name: PropertyName,
    /// The property value.
    pub value: PropertyValue,
}

impl UserProperty {
    /// Create a new user property.
    pub fn new(name: PropertyName, value: PropertyValue) -> Self {
        Self { name, value }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{
        InvalidDatasetName, InvalidPropertyName, InvalidPropertyValue, MAX_DATASET_NAME_LEN,
        MAX_PROPERTY_NAME_LEN, MAX_PROPERTY_VALUE_LEN,
    };

    #[test]
    fn test_valid_dataset_names() {
        assert!(DatasetName::new("tank").is_ok());
        assert!(DatasetName::new("tank/dataset").is_ok());
        assert!(DatasetName::new("tank/dataset/child").is_ok());
        assert!(DatasetName::new("tank/data-set").is_ok());
        assert!(DatasetName::new("tank/data_set").is_ok());
        assert!(DatasetName::new("tank/data.set").is_ok());
        assert!(DatasetName::new("tank/dataset@snap").is_ok());
        assert!(DatasetName::new("rpool/ROOT/ubuntu").is_ok());
    }

    #[test]
    fn test_invalid_dataset_names() {
        // Empty
        assert!(DatasetName::new("").is_err());

        // Quotes (Lua injection risk)
        assert!(DatasetName::new("tank/\"bad\"").is_err());
        assert!(DatasetName::new("tank/'bad'").is_err());

        // Backslash (Lua escape risk)
        assert!(DatasetName::new("tank/bad\\dataset").is_err());

        // Spaces
        assert!(DatasetName::new("tank/bad dataset").is_err());

        // Control characters
        assert!(DatasetName::new("tank/bad\x00dataset").is_err());
        assert!(DatasetName::new("tank/bad\ndataset").is_err());

        // Path issues
        assert!(DatasetName::new("/tank").is_err());
        assert!(DatasetName::new("tank/").is_err());
        assert!(DatasetName::new("tank//dataset").is_err());

        // Multiple @ (snapshot delimiter)
        assert!(DatasetName::new("tank/ds@snap1@snap2").is_err());
        assert!(DatasetName::new("@tank").is_err());
        assert!(DatasetName::new("tank@").is_err());

        // Multiple :
        assert!(DatasetName::new("tank:foo:bar").is_err());
        assert!(DatasetName::new(":tank").is_err());
        assert!(DatasetName::new("tank:").is_err());

        // Both @ and : (mutually exclusive)
        assert!(DatasetName::new("tank/ds@snap:bm").is_err());
    }

    #[test]
    fn test_dataset_name_pool_extraction() {
        let ds = DatasetName::new("tank/dataset/child").unwrap();
        assert_eq!(ds.pool().as_str(), "tank");

        let ds = DatasetName::new("mypool").unwrap();
        assert_eq!(ds.pool().as_str(), "mypool");
    }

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
    fn test_valid_property_values() {
        assert!(PropertyValue::new("123").is_ok());
        assert!(PropertyValue::new("hello").is_ok());
        assert!(PropertyValue::new("hello world").is_ok());  // Spaces OK in values
        assert!(PropertyValue::new("2024-01-15T12:00:00Z").is_ok());
        assert!(PropertyValue::new("").is_ok());  // Empty value is OK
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
    fn test_dataset_name_length_limit() {
        // Just under the limit should work
        let long_name = "a".repeat(MAX_DATASET_NAME_LEN);
        assert!(DatasetName::new(&long_name).is_ok());

        // Over the limit should fail
        let too_long = "a".repeat(MAX_DATASET_NAME_LEN + 1);
        let err = DatasetName::new(&too_long).unwrap_err();
        assert!(matches!(err, InvalidDatasetName::TooLong { .. }));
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
        // DatasetName
        let ds: Result<DatasetName, _> = "tank/test".try_into();
        assert!(ds.is_ok());
        let ds: Result<DatasetName, _> = "".try_into();
        assert!(ds.is_err());

        // From String
        let ds: Result<DatasetName, _> = String::from("tank/test").try_into();
        assert!(ds.is_ok());

        // PropertyName - uses new() directly since it takes &'static str
        let _ = PropertyName::new("oxide:epoch");
        assert!(PropertyName::validate("nocolon").is_err());

        // PropertyValue
        let pv: Result<PropertyValue, _> = "valid value".try_into();
        assert!(pv.is_ok());
        let pv: Result<PropertyValue, _> = "bad\"value".try_into();
        assert!(pv.is_err());
    }
}
