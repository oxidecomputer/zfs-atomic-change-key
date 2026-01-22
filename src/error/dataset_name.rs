// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Error types for invalid dataset names.

/// Maximum length for ZFS dataset names.
///
/// ZFS rejects dataset names of 256 characters or more.
pub const MAX_DATASET_NAME_LEN: usize = 255;

/// Error for invalid dataset names.
///
/// Dataset names must contain only safe characters to prevent Lua injection
/// when embedded in channel program scripts.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum InvalidDataset {
    /// Dataset name is empty.
    #[error("dataset name cannot be empty")]
    Empty,

    /// Dataset name contains a character not in the allowed set.
    ///
    /// Allowed: alphanumeric, `/`, `_`, `-`, `.`, `:`.
    #[error("dataset name '{name}' contains invalid character '{c}'")]
    InvalidCharacter {
        /// The invalid dataset name.
        name: String,
        /// The first invalid character found.
        c: char,
    },

    /// Dataset name exceeds the maximum length.
    #[error("dataset name is too long ({len} bytes, max {max})")]
    TooLong {
        /// Actual length of the name.
        len: usize,
        /// Maximum allowed length ([`MAX_DATASET_NAME_LEN`]).
        max: usize,
    },

    /// Dataset name starts or ends with `/`.
    #[error("dataset name '{name}' cannot start or end with '/'")]
    StartsOrEndsWithSlash {
        /// The invalid dataset name.
        name: String,
    },

    /// Dataset name contains `//`.
    #[error("dataset name '{name}' cannot contain consecutive slashes")]
    ConsecutiveSlashes {
        /// The invalid dataset name.
        name: String,
    },

    /// Attempted to change key on a snapshot (contains `@`).
    ///
    /// Snapshots inherit encryption from their parent dataset.
    #[error("cannot change encryption key on snapshot '{name}' (snapshots inherit encryption from their parent dataset)")]
    IsSnapshot {
        /// The snapshot name.
        name: String,
    },

    /// Attempted to change key on a bookmark (contains `#`).
    ///
    /// Bookmarks are references to snapshots, not actual datasets.
    #[error("cannot change encryption key on bookmark '{name}' (bookmarks are references, not datasets)")]
    IsBookmark {
        /// The bookmark name.
        name: String,
    },
}

impl InvalidDataset {
    pub(crate) fn empty() -> Self {
        Self::Empty
    }

    pub(crate) fn invalid_char(name: &str, c: char) -> Self {
        Self::InvalidCharacter {
            name: name.to_string(),
            c,
        }
    }

    pub(crate) fn too_long(len: usize, max: usize) -> Self {
        Self::TooLong { len, max }
    }

    pub(crate) fn starts_or_ends_with_slash(name: &str) -> Self {
        Self::StartsOrEndsWithSlash {
            name: name.to_string(),
        }
    }

    pub(crate) fn consecutive_slashes(name: &str) -> Self {
        Self::ConsecutiveSlashes {
            name: name.to_string(),
        }
    }

    pub(crate) fn is_snapshot(name: &str) -> Self {
        Self::IsSnapshot {
            name: name.to_string(),
        }
    }

    pub(crate) fn is_bookmark(name: &str) -> Self {
        Self::IsBookmark {
            name: name.to_string(),
        }
    }
}
