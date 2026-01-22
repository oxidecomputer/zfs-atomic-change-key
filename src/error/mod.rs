// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Error types for ZFS encryption operations.
//!
//! This module provides error types for all failure modes:
//!
//! - [`Error`] - top-level error returned by [`crate::ChangeKey`] operations
//! - [`ValidationError`] - invalid inputs (property names, values, options)
//! - [`InvalidDataset`] - invalid dataset name format
//! - [`InvalidProperty`] - invalid property name format
//! - [`InvalidPropertyValue`] - invalid property value
//! - [`CommandError`] - `zfs` command execution failures
//! - [`ChannelProgramError`] - Lua script execution failures
//!
//! All errors implement [`std::error::Error`] with appropriate source chaining.

mod change_key;
mod channel_program;
mod dataset_name;
mod execution;
mod property_name;
mod property_value;
mod validation;

pub use change_key::Error;
pub use channel_program::ChannelProgramError;
pub use dataset_name::{InvalidDataset, MAX_DATASET_NAME_LEN};
pub use execution::{CommandError, CommandFailureInfo};
pub use property_name::{InvalidProperty, MAX_PROPERTY_NAME_LEN};
pub use property_value::{InvalidPropertyValue, MAX_PROPERTY_VALUE_LEN};
pub use validation::{ValidationError, MAX_PROPERTIES};

#[cfg(test)]
mod tests;
