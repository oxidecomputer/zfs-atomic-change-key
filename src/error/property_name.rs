// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Error types for invalid property names.

/// Maximum length for ZFS user property names.
///
/// ZFS stores property names in ZAP (ZFS Attribute Processor) objects with
/// `ZAP_MAXNAMELEN = 256` bytes (including null terminator). However, ZFS
/// internally appends suffixes to property names for inheritance tracking:
///
/// - `$inherit` (8 chars) - marks inherited property sources
/// - `$recvd` (6 chars) - marks received property values
/// - `$iuv` (4 chars) - marks initial-use values
///
/// When ZFS performs property lookups involving inheritance, it constructs
/// keys like `propname$inherit` for ZAP lookups. If this exceeds 255 bytes,
/// ENAMETOOLONG (error 78) is returned.
///
/// To ensure property operations work correctly across all datasets and
/// inheritance scenarios, we limit property names to 247 bytes:
/// `247 + 8 ($inherit) + 1 (null) = 256 = ZAP_MAXNAMELEN`
pub const MAX_PROPERTY_NAME_LEN: usize = 247;

/// Error for invalid property names.
///
/// ZFS user properties must follow the `namespace:property` format.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum InvalidProperty {
    /// Property name is empty.
    #[error("property name cannot be empty")]
    Empty,

    /// Property name contains a character not in the allowed set.
    ///
    /// Allowed: alphanumeric, `_`, `-`, `.`, `:` (exactly one colon required).
    #[error("property name '{name}' contains invalid character '{c}'")]
    InvalidCharacter {
        /// The invalid property name.
        name: String,
        /// The first invalid character found.
        c: char,
    },

    /// Property name exceeds the maximum length.
    #[error("property name is too long ({len} bytes, max {max})")]
    TooLong {
        /// Actual length of the name.
        len: usize,
        /// Maximum allowed length ([`MAX_PROPERTY_NAME_LEN`]).
        max: usize,
    },

    /// Property name doesn't have exactly one colon.
    ///
    /// User properties must be `namespace:property` format.
    #[error(
        "property name '{name}' must be in 'namespace:property' format with exactly one colon"
    )]
    MissingOrMultipleColons {
        /// The invalid property name.
        name: String,
    },

    /// Property name has empty namespace or property part.
    ///
    /// Neither side of the colon can be empty.
    #[error("property name '{name}' has empty namespace or property component")]
    EmptyNamespaceOrProperty {
        /// The invalid property name.
        name: String,
    },
}

impl InvalidProperty {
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
