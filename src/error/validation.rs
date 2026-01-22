// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Validation error types for property names and values.

use super::{InvalidPropertyName, InvalidPropertyValue};

/// Maximum number of properties that can be updated in a single operation.
///
/// This limit ensures the ZFS channel program stays well within resource limits
/// (100M instructions, 100MB memory). With 10,000 properties at maximum sizes
/// (255-char names, 8191-char values), memory usage is ~90MB.
pub const MAX_PROPERTIES: usize = 10_000;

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
}
