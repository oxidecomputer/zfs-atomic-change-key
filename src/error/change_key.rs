// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Error types for key change operations.

use super::{ChannelProgramError, CommandError, ValidationError};

/// Inner error variants for key change operations.
#[derive(thiserror::Error, Debug)]
pub(crate) enum ErrorKind {
    #[error("invalid arguments: {0}")]
    Validation(ValidationError),

    #[error("ZFS execution error: {0}")]
    Execution(#[from] CommandError),

    #[error("channel program failed: {0}")]
    ChannelProgram(ChannelProgramError),
}

/// Error during atomic key change with epoch update.
#[derive(thiserror::Error, Debug)]
#[error("Failed to change key for dataset '{dataset}': {err}")]
pub struct Error {
    pub(crate) dataset: String,
    #[source]
    pub(crate) err: ErrorKind,
}

impl Error {
    pub(crate) fn validation(err: ValidationError) -> Self {
        Self {
            dataset: String::new(),
            err: ErrorKind::Validation(err),
        }
    }

    pub(crate) fn execution(dataset: impl Into<String>, err: CommandError) -> Self {
        Self {
            dataset: dataset.into(),
            err: ErrorKind::Execution(err),
        }
    }

    pub(crate) fn channel_program(dataset: impl Into<String>, err: ChannelProgramError) -> Self {
        Self {
            dataset: dataset.into(),
            err: ErrorKind::ChannelProgram(err),
        }
    }

    /// Returns the name of the dataset for which the key change failed.
    pub fn dataset(&self) -> &str {
        &self.dataset
    }

    /// Returns `true` if this error was caused by command execution failure.
    pub fn is_execution_error(&self) -> bool {
        matches!(self.err, ErrorKind::Execution(_))
    }

    /// Returns `true` if this error was caused by the channel program itself.
    pub fn is_channel_program_error(&self) -> bool {
        matches!(self.err, ErrorKind::ChannelProgram(_))
    }
}
