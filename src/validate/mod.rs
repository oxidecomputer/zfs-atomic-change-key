// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Validated types for ZFS names to prevent injection attacks.
//!
//! ZFS dataset and pool names are embedded in Lua scripts for channel programs.
//! Without validation, specially crafted names could inject arbitrary Lua code.
//! These newtypes ensure names contain only safe characters.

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
