// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Validation error types for property names and values.

use super::{InvalidProperty, InvalidPropertyValue};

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

/// Validation error for [`ChangeKey`](crate::ChangeKey) builder inputs.
///
/// Returned when property names, values, or key options fail validation.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    /// Property name failed validation.
    #[error("invalid property name '{name}': {source}")]
    PropertyName {
        /// The invalid property name.
        name: String,
        /// Details about why validation failed.
        source: InvalidProperty,
    },

    /// Property value failed validation.
    #[error("invalid property value '{value}': {source}")]
    PropertyValue {
        /// The invalid property value.
        value: String,
        /// Details about why validation failed.
        source: InvalidPropertyValue,
    },

    /// Too many properties for a single channel program.
    ///
    /// ZFS channel programs have a 100MB memory limit.
    #[error("too many properties ({count}), maximum is {max}")]
    TooManyProperties {
        /// Number of properties provided.
        count: usize,
        /// Maximum allowed ([`MAX_PROPERTIES`]).
        max: usize,
    },

    /// `pbkdf2iters` was set but key format isn't passphrase.
    ///
    /// PBKDF2 iteration count only applies to passphrase keys.
    #[error("pbkdf2iters can only be set with passphrase key format")]
    Pbkdf2ItersRequiresPassphrase,

    /// Passphrase length is outside the 8-512 byte range.
    #[error("passphrase must be 8-512 bytes, got {len} bytes")]
    PassphraseLengthInvalid {
        /// Actual passphrase length.
        len: usize,
    },

    /// Invalid keylocation format.
    ///
    /// Must be `prompt`, `file://...`, or `https://...`.
    #[error("invalid keylocation '{value}': must be 'prompt', 'file://...', or 'https://...'")]
    InvalidKeylocation {
        /// The invalid keylocation value.
        value: String,
    },
}
