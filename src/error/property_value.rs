// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Error types for invalid property values.

/// Maximum length for ZFS user property values.
///
/// ZFS rejects property values of 8192 characters or more.
pub const MAX_PROPERTY_VALUE_LEN: usize = 8191;

/// Error for invalid property values.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum InvalidPropertyValue {
    #[error("property value '{value}' contains invalid character '{c}'")]
    InvalidCharacter { value: String, c: char },

    #[error("property value is too long ({len} bytes, max {max})")]
    TooLong { len: usize, max: usize },
}

impl InvalidPropertyValue {
    pub(crate) fn invalid_char(value: &str, c: char) -> Self {
        Self::InvalidCharacter {
            value: value.to_string(),
            c,
        }
    }

    pub(crate) fn too_long(len: usize, max: usize) -> Self {
        Self::TooLong { len, max }
    }
}
