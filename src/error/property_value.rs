// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Error types for invalid property values.

/// Maximum length for ZFS user property values.
///
/// ZFS rejects property values of 8192 characters or more.
pub const MAX_PROPERTY_VALUE_LEN: usize = 8191;

/// Error for invalid property values.
///
/// Property values must not contain characters that could enable Lua injection
/// when embedded in channel program scripts.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum InvalidPropertyValue {
    /// Property value contains an unsafe character.
    ///
    /// Forbidden: quotes (`"`, `'`), backslash (`\`), brackets (`[`, `]`),
    /// and control characters.
    #[error("property value '{value}' contains invalid character '{c}'")]
    InvalidCharacter {
        /// The invalid property value (may be truncated in display).
        value: String,
        /// The first invalid character found.
        c: char,
    },

    /// Property value exceeds the maximum length.
    #[error("property value is too long ({len} bytes, max {max})")]
    TooLong {
        /// Actual length of the value.
        len: usize,
        /// Maximum allowed length ([`MAX_PROPERTY_VALUE_LEN`]).
        max: usize,
    },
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
