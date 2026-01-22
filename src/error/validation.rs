// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Validation error types for property names and values.

use super::{InvalidPropertyName, InvalidPropertyValue};

/// Maximum number of properties that can be updated in a single operation.
///
/// ZFS channel programs have a 100MB memory limit. Empirical testing shows
/// that operations fail around 9,500 properties when using maximum-size
/// names (247 chars) and values (8191 chars), consuming approximately:
///
///   9500 × (247 + 8191) ≈ 80MB data + Lua overhead ≈ 100MB total
///
/// We set the limit to 4,096 properties to provide a ~50% safety margin,
/// guaranteeing that even worst-case inputs (all properties at max sizes)
/// stay well within channel program resource limits.
pub const MAX_PROPERTIES: usize = 4_096;

/// Validation error for property names or values.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    #[error("invalid property name '{name}': {source}")]
    PropertyName {
        name: String,
        source: InvalidPropertyName,
    },

    #[error("invalid property value '{value}': {source}")]
    PropertyValue {
        value: String,
        source: InvalidPropertyValue,
    },

    #[error("too many properties ({count}), maximum is {max}")]
    TooManyProperties { count: usize, max: usize },

    #[error("pbkdf2iters can only be set with passphrase key format")]
    Pbkdf2ItersRequiresPassphrase,

    #[error("passphrase must be 8-512 bytes, got {len} bytes")]
    PassphraseLengthInvalid { len: usize },

    #[error("invalid keylocation '{value}': must be 'prompt', 'file://...', or 'https://...'")]
    InvalidKeylocation { value: String },
}
