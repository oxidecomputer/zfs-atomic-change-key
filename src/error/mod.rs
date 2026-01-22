// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Error types for ZFS encryption operations.

mod change_key;
mod channel_program;
mod dataset_name;
mod execution;
mod property_name;
mod property_value;
mod validation;

pub use change_key::ChangeKeyError;
pub use channel_program::ChannelProgramError;
pub use dataset_name::{InvalidDatasetName, MAX_DATASET_NAME_LEN};
pub use execution::{CommandFailureInfo, ExecutionError};
pub use property_name::{InvalidPropertyName, MAX_PROPERTY_NAME_LEN};
pub use property_value::{InvalidPropertyValue, MAX_PROPERTY_VALUE_LEN};
pub use validation::{ValidationError, MAX_PROPERTIES};

#[cfg(test)]
mod tests;
