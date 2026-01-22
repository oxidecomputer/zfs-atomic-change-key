// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Validated ZFS dataset name.

use std::fmt;

use crate::error::{InvalidDataset, MAX_DATASET_NAME_LEN};

use super::Pool;

/// A validated ZFS dataset name for encryption key operations.
///
/// Dataset names can only contain:
/// - Alphanumeric characters (a-z, A-Z, 0-9)
/// - Forward slash `/` (for path components)
/// - Underscore `_`
/// - Hyphen `-`
/// - Period `.`
/// - Colon `:` (rarely used in dataset names)
///
/// Additional rules:
/// - Cannot start or end with `/`
/// - Cannot contain consecutive slashes
/// - Cannot contain `@` (snapshots cannot have their keys changed)
/// - Cannot contain `#` (bookmarks cannot have their keys changed)
///
/// This prevents Lua injection attacks when the name is embedded in
/// channel program scripts, and rejects dataset types that don't support
/// key changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dataset(String);

impl Dataset {
    /// Create a new validated dataset name.
    ///
    /// # Example
    ///
    /// ```
    /// use zfs_atomic_change_key::Dataset;
    ///
    /// let ds = Dataset::new("tank/encrypted")?;
    /// assert_eq!(ds.as_str(), "tank/encrypted");
    /// # Ok::<(), zfs_atomic_change_key::InvalidDataset>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`InvalidDataset`] if the name:
    /// - Is empty or exceeds 255 bytes
    /// - Contains characters outside `[a-zA-Z0-9/_-.:@#]`
    /// - Starts/ends with `/` or contains `//`
    /// - Contains `@` (snapshot) or `#` (bookmark)
    pub fn new(s: &str) -> Result<Self, InvalidDataset> {
        if s.is_empty() {
            return Err(InvalidDataset::empty());
        }

        if s.len() > MAX_DATASET_NAME_LEN {
            return Err(InvalidDataset::too_long(s.len(), MAX_DATASET_NAME_LEN));
        }

        // Reject snapshots (contain @) - cannot change encryption keys on snapshots
        if s.contains('@') {
            return Err(InvalidDataset::is_snapshot(s));
        }

        // Reject bookmarks (contain #) - cannot change encryption keys on bookmarks
        if s.contains('#') {
            return Err(InvalidDataset::is_bookmark(s));
        }

        // Check for valid characters only
        // ZFS allows: alphanumeric, '/', '_', '-', '.', ':'
        // We explicitly reject: quotes, backslashes, control characters, spaces
        // Note: '@' and '#' are already rejected above for snapshots/bookmarks
        for c in s.chars() {
            if !c.is_ascii_alphanumeric() && !"/-_.:".contains(c) {
                return Err(InvalidDataset::invalid_char(s, c));
            }
        }

        // Additional sanity checks
        if s.starts_with('/') || s.ends_with('/') {
            return Err(InvalidDataset::starts_or_ends_with_slash(s));
        }

        if s.contains("//") {
            return Err(InvalidDataset::consecutive_slashes(s));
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
    pub fn pool(&self) -> Pool {
        let pool = self.0.split('/').next().unwrap_or(&self.0);
        // Safe: pool component of a valid dataset name is always valid
        Pool(pool.to_string())
    }
}

impl fmt::Display for Dataset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl AsRef<str> for Dataset {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for Dataset {
    type Error = InvalidDataset;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        Self::new(s)
    }
}

impl TryFrom<String> for Dataset {
    type Error = InvalidDataset;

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
        assert!(Dataset::new("tank").is_ok());
        assert!(Dataset::new("tank/dataset").is_ok());
        assert!(Dataset::new("tank/dataset/child").is_ok());
        assert!(Dataset::new("tank/data-set").is_ok());
        assert!(Dataset::new("tank/data_set").is_ok());
        assert!(Dataset::new("tank/data.set").is_ok());
        assert!(Dataset::new("rpool/ROOT/ubuntu").is_ok());
        // Colons are allowed (rarely used but valid)
        assert!(Dataset::new("tank/data:set").is_ok());
    }

    #[test]
    fn test_invalid_dataset_names() {
        // Empty
        assert!(Dataset::new("").is_err());

        // Quotes (Lua injection risk)
        assert!(Dataset::new("tank/\"bad\"").is_err());
        assert!(Dataset::new("tank/'bad'").is_err());

        // Backslash (Lua escape risk)
        assert!(Dataset::new("tank/bad\\dataset").is_err());

        // Spaces
        assert!(Dataset::new("tank/bad dataset").is_err());

        // Control characters
        assert!(Dataset::new("tank/bad\x00dataset").is_err());
        assert!(Dataset::new("tank/bad\ndataset").is_err());

        // Path issues
        assert!(Dataset::new("/tank").is_err());
        assert!(Dataset::new("tank/").is_err());
        assert!(Dataset::new("tank//dataset").is_err());

        // Snapshots (cannot change keys on snapshots)
        let err = Dataset::new("tank/dataset@snap").unwrap_err();
        assert!(matches!(err, InvalidDataset::IsSnapshot { .. }));
        let err = Dataset::new("tank@snap").unwrap_err();
        assert!(matches!(err, InvalidDataset::IsSnapshot { .. }));

        // Bookmarks (cannot change keys on bookmarks)
        let err = Dataset::new("tank/dataset#bookmark").unwrap_err();
        assert!(matches!(err, InvalidDataset::IsBookmark { .. }));
        let err = Dataset::new("tank#bm").unwrap_err();
        assert!(matches!(err, InvalidDataset::IsBookmark { .. }));
    }

    #[test]
    fn test_dataset_name_pool_extraction() {
        let ds = Dataset::new("tank/dataset/child").unwrap();
        assert_eq!(ds.pool().as_str(), "tank");

        let ds = Dataset::new("mypool").unwrap();
        assert_eq!(ds.pool().as_str(), "mypool");
    }

    #[test]
    fn test_dataset_name_length_limit() {
        // Just under the limit should work
        let long_name = "a".repeat(MAX_DATASET_NAME_LEN);
        assert!(Dataset::new(&long_name).is_ok());

        // Over the limit should fail
        let too_long = "a".repeat(MAX_DATASET_NAME_LEN + 1);
        let err = Dataset::new(&too_long).unwrap_err();
        assert!(matches!(err, InvalidDataset::TooLong { .. }));
    }

    #[test]
    fn test_try_from_implementations() {
        // Dataset
        let ds: Result<Dataset, _> = "tank/test".try_into();
        assert!(ds.is_ok());
        let ds: Result<Dataset, _> = "".try_into();
        assert!(ds.is_err());

        // From String
        let ds: Result<Dataset, _> = String::from("tank/test").try_into();
        assert!(ds.is_ok());
    }
}
