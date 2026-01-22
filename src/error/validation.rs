// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Validation error types for property names and values.

use super::{InvalidPropertyName, InvalidPropertyValue};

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
}
