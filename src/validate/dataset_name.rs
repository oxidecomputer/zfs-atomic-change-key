// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Validated ZFS dataset name.

use std::fmt;

use crate::error::{InvalidDatasetName, MAX_DATASET_NAME_LEN};

use super::PoolName;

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
            return Err(InvalidDatasetName::starts_or_ends_with_slash(s));
        }

        if s.contains("//") {
            return Err(InvalidDatasetName::consecutive_slashes(s));
        }

        // Validate @ usage (for snapshots): at most once, not at start/end
        let at_count = s.chars().filter(|c| *c == '@').count();
        if at_count > 1 {
            return Err(InvalidDatasetName::multiple_snapshots(s));
        }
        if s.starts_with('@') || s.ends_with('@') {
            return Err(InvalidDatasetName::starts_or_ends_with_snapshot(s));
        }

        // Validate : usage (for bookmarks): at most once, not at start/end
        let colon_count = s.chars().filter(|c| *c == ':').count();
        if colon_count > 1 {
            return Err(InvalidDatasetName::multiple_colons(s));
        }
        if s.starts_with(':') || s.ends_with(':') {
            return Err(InvalidDatasetName::starts_or_ends_with_colon(s));
        }

        // Cannot have both @ and : (snapshot and bookmark are mutually exclusive)
        if at_count > 0 && colon_count > 0 {
            return Err(InvalidDatasetName::snapshot_and_bookmark(s));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::MAX_DATASET_NAME_LEN;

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
    fn test_try_from_implementations() {
        // DatasetName
        let ds: Result<DatasetName, _> = "tank/test".try_into();
        assert!(ds.is_ok());
        let ds: Result<DatasetName, _> = "".try_into();
        assert!(ds.is_err());

        // From String
        let ds: Result<DatasetName, _> = String::from("tank/test").try_into();
        assert!(ds.is_ok());
    }
}
