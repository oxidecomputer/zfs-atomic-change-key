// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Error types for ZFS encryption operations.

use std::process::ExitStatus;

/// Information about a failed command execution.
#[derive(Debug)]
pub struct CommandFailureInfo {
    pub command: String,
    pub status: ExitStatus,
    pub stdout: String,
    pub stderr: String,
}

impl std::fmt::Display for CommandFailureInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Command [{command}] failed with status {status}\nstdout: {stdout}\nstderr: {stderr}",
            command = self.command,
            status = self.status,
            stdout = self.stdout,
            stderr = self.stderr,
        )
    }
}

/// Error during command execution.
#[derive(thiserror::Error, Debug)]
pub enum ExecutionError {
    #[error("Failed to start execution of [{command}]: {err}")]
    ExecutionStart {
        command: String,
        err: std::io::Error,
    },

    #[error("{0}")]
    CommandFailure(Box<CommandFailureInfo>),
}

/// Inner error variants for key change operations.
#[derive(thiserror::Error, Debug)]
pub(crate) enum ChangeKeyErrorRaw {
    #[error("{0}")]
    Validation(String),

    #[error("ZFS execution error")]
    Execution(#[from] ExecutionError),

    #[error("Channel program failed: {0}")]
    ChannelProgramError(String),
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
    pub(crate) fn validation(msg: impl Into<String>) -> Self {
        Self {
            dataset: String::new(),
            err: ChangeKeyErrorRaw::Validation(msg.into()),
        }
    }

    pub(crate) fn execution(dataset: impl Into<String>, err: ExecutionError) -> Self {
        Self {
            dataset: dataset.into(),
            err: ChangeKeyErrorRaw::Execution(err),
        }
    }

    pub(crate) fn channel_program(dataset: impl Into<String>, msg: impl Into<String>) -> Self {
        Self {
            dataset: dataset.into(),
            err: ChangeKeyErrorRaw::ChannelProgramError(msg.into()),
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

/// Maximum length for dataset names (ZFS limit is ~256 for component names).
pub const MAX_DATASET_NAME_LEN: usize = 256;

/// Error for invalid dataset names.
///
/// Dataset names must contain only safe characters to prevent Lua injection
/// when embedded in channel program scripts.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum InvalidDatasetName {
    #[error("dataset name cannot be empty")]
    Empty,

    #[error("dataset name '{name}' contains invalid character '{c}'")]
    InvalidCharacter { name: String, c: char },

    #[error("dataset name '{name}' has invalid format: {reason}")]
    InvalidFormat { name: String, reason: String },

    #[error("dataset name is too long ({len} bytes, max {max})")]
    TooLong { len: usize, max: usize },
}

impl InvalidDatasetName {
    pub(crate) fn empty() -> Self {
        Self::Empty
    }

    pub(crate) fn invalid_char(name: &str, c: char) -> Self {
        Self::InvalidCharacter {
            name: name.to_string(),
            c,
        }
    }

    pub(crate) fn invalid_format(name: &str, reason: &str) -> Self {
        Self::InvalidFormat {
            name: name.to_string(),
            reason: reason.to_string(),
        }
    }

    pub(crate) fn too_long(len: usize, max: usize) -> Self {
        Self::TooLong { len, max }
    }
}

/// Maximum length for property names.
pub const MAX_PROPERTY_NAME_LEN: usize = 256;

/// Error for invalid property names.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum InvalidPropertyName {
    #[error("property name cannot be empty")]
    Empty,

    #[error("property name '{name}' contains invalid character '{c}'")]
    InvalidCharacter { name: String, c: char },

    #[error("property name '{name}' has invalid format: {reason}")]
    InvalidFormat { name: String, reason: String },

    #[error("property name is too long ({len} bytes, max {max})")]
    TooLong { len: usize, max: usize },
}

impl InvalidPropertyName {
    pub(crate) fn empty() -> Self {
        Self::Empty
    }

    pub(crate) fn invalid_char(name: &str, c: char) -> Self {
        Self::InvalidCharacter {
            name: name.to_string(),
            c,
        }
    }

    pub(crate) fn invalid_format(name: &str, reason: &str) -> Self {
        Self::InvalidFormat {
            name: name.to_string(),
            reason: reason.to_string(),
        }
    }

    pub(crate) fn too_long(len: usize, max: usize) -> Self {
        Self::TooLong { len, max }
    }
}

/// Maximum length for property values.
pub const MAX_PROPERTY_VALUE_LEN: usize = 8192;

/// Error for invalid property values.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum InvalidPropertyValue {
    #[error("property value '{value}' contains invalid character '{c}'")]
    InvalidCharacter { value: String, c: char },

    #[error("property value is too long ({len} bytes, max {max})")]
    TooLong { len: usize, max: usize },
}

impl InvalidPropertyValue {
    pub(crate) fn invalid_char(value: &str, c: char) -> Self {
        Self::InvalidCharacter {
            value: value.to_string(),
            c,
        }
    }

    pub(crate) fn too_long(len: usize, max: usize) -> Self {
        Self::TooLong { len, max }
    }
}

#[cfg(test)]
mod tests;
