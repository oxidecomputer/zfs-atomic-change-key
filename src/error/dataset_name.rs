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
pub enum InvalidDatasetName {
    #[error("dataset name cannot be empty")]
    Empty,

    #[error("dataset name '{name}' contains invalid character '{c}'")]
    InvalidCharacter { name: String, c: char },

    #[error("dataset name is too long ({len} bytes, max {max})")]
    TooLong { len: usize, max: usize },

    #[error("dataset name '{name}' cannot start or end with '/'")]
    StartsOrEndsWithSlash { name: String },

    #[error("dataset name '{name}' cannot contain consecutive slashes")]
    ConsecutiveSlashes { name: String },

    #[error("dataset name '{name}' cannot contain more than one '@' (snapshot delimiter)")]
    MultipleSnapshots { name: String },

    #[error("dataset name '{name}' cannot start or end with '@'")]
    StartsOrEndsWithSnapshot { name: String },

    #[error("dataset name '{name}' cannot contain more than one ':'")]
    MultipleColons { name: String },

    #[error("dataset name '{name}' cannot start or end with ':'")]
    StartsOrEndsWithColon { name: String },

    #[error("dataset name '{name}' cannot contain both '@' (snapshot) and ':' (bookmark)")]
    SnapshotAndBookmark { name: String },
}

impl InvalidDatasetName {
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

    pub(crate) fn multiple_snapshots(name: &str) -> Self {
        Self::MultipleSnapshots {
            name: name.to_string(),
        }
    }

    pub(crate) fn starts_or_ends_with_snapshot(name: &str) -> Self {
        Self::StartsOrEndsWithSnapshot {
            name: name.to_string(),
        }
    }

    pub(crate) fn multiple_colons(name: &str) -> Self {
        Self::MultipleColons {
            name: name.to_string(),
        }
    }

    pub(crate) fn starts_or_ends_with_colon(name: &str) -> Self {
        Self::StartsOrEndsWithColon {
            name: name.to_string(),
        }
    }

    pub(crate) fn snapshot_and_bookmark(name: &str) -> Self {
        Self::SnapshotAndBookmark {
            name: name.to_string(),
        }
    }
}
