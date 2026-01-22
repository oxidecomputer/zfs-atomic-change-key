// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Validated types for ZFS names to prevent injection attacks.
//!
//! This module provides validated wrapper types for ZFS identifiers:
//!
//! - [`Dataset`] - validated dataset name (public, used in [`crate::ChangeKey`])
//! - [`Pool`] - pool name extracted from a dataset path
//! - [`Property`] - validated user property name (`namespace:property` format)
//! - [`PropertyValue`] - validated property value
//!
//! These types prevent Lua injection when names are embedded in channel program
//! scripts. Without validation, specially crafted names could inject arbitrary
//! Lua code that executes in kernel context.

mod dataset_name;
mod pool_name;
mod property_name;
mod property_value;

pub use dataset_name::Dataset;
pub use pool_name::Pool;
pub use property_name::Property;
pub use property_value::PropertyValue;

#[cfg(test)]
mod tests;
