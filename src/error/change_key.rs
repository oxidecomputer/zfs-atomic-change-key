// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Error types for key change operations.

use super::{ChannelProgramError, ExecutionError, ValidationError};

/// Inner error variants for key change operations.
#[derive(thiserror::Error, Debug)]
pub(crate) enum ChangeKeyErrorRaw {
    #[error("{0}")]
    Validation(ValidationError),

    #[error("ZFS execution error")]
    Execution(#[from] ExecutionError),

    #[error("channel program failed: {0}")]
    ChannelProgramError(ChannelProgramError),
}

/// Error during atomic key change with epoch update.
#[derive(thiserror::Error, Debug)]
#[error("Failed to change key for dataset '{dataset}': {err}")]
pub struct ChangeKeyError {
    pub(crate) dataset: String,
    #[source]
    pub(crate) err: ChangeKeyErrorRaw,
}

impl ChangeKeyError {
    pub(crate) fn validation(err: ValidationError) -> Self {
        Self {
            dataset: String::new(),
            err: ChangeKeyErrorRaw::Validation(err),
        }
    }

    pub(crate) fn execution(dataset: impl Into<String>, err: ExecutionError) -> Self {
        Self {
            dataset: dataset.into(),
            err: ChangeKeyErrorRaw::Execution(err),
        }
    }

    pub(crate) fn channel_program(
        dataset: impl Into<String>,
        err: ChannelProgramError,
    ) -> Self {
        Self {
            dataset: dataset.into(),
            err: ChangeKeyErrorRaw::ChannelProgramError(err),
        }
    }

    /// Returns the name of the dataset for which the key change failed.
    pub fn dataset(&self) -> &str {
        &self.dataset
    }

    /// Returns `true` if this error was caused by command execution failure.
    pub fn is_execution_error(&self) -> bool {
        matches!(self.err, ChangeKeyErrorRaw::Execution(_))
    }

    /// Returns `true` if this error was caused by the channel program itself.
    pub fn is_channel_program_error(&self) -> bool {
        matches!(self.err, ChangeKeyErrorRaw::ChannelProgramError(_))
    }
}
