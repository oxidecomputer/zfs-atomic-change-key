// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Error types for invalid property names.

/// Maximum length for ZFS user property names.
///
/// ZFS rejects property names of 256 characters or more.
pub const MAX_PROPERTY_NAME_LEN: usize = 255;

/// Error for invalid property names.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum InvalidPropertyName {
    #[error("property name cannot be empty")]
    Empty,

    #[error("property name '{name}' contains invalid character '{c}'")]
    InvalidCharacter { name: String, c: char },

    #[error("property name is too long ({len} bytes, max {max})")]
    TooLong { len: usize, max: usize },

    #[error("property name '{name}' must be in 'namespace:property' format with exactly one colon")]
    MissingOrMultipleColons { name: String },

    #[error("property name '{name}' has empty namespace or property component")]
    EmptyNamespaceOrProperty { name: String },
}

impl InvalidPropertyName {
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

    pub(crate) fn missing_or_multiple_colons(name: &str) -> Self {
        Self::MissingOrMultipleColons {
            name: name.to_string(),
        }
    }

    pub(crate) fn empty_namespace_or_property(name: &str) -> Self {
        Self::EmptyNamespaceOrProperty {
            name: name.to_string(),
        }
    }
}
