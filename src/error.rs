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
    ExecutionStart { command: String, err: std::io::Error },

    #[error("{0}")]
    CommandFailure(Box<CommandFailureInfo>),
}

/// Inner error variants for key change operations.
#[derive(thiserror::Error, Debug)]
pub(crate) enum ChangeKeyErrorRaw {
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
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    // =========================================================================
    // InvalidDatasetName Tests - Exact Message Matching
    // =========================================================================

    #[test]
    fn test_invalid_dataset_name_empty() {
        let err = InvalidDatasetName::empty();
        assert_eq!(err.to_string(), "dataset name cannot be empty");
        assert!(matches!(err, InvalidDatasetName::Empty));
    }

    #[test]
    fn test_invalid_dataset_name_invalid_char() {
        let err = InvalidDatasetName::invalid_char("test\"ds", '"');
        assert_eq!(
            err.to_string(),
            "dataset name 'test\"ds' contains invalid character '\"'"
        );
        assert!(matches!(
            err,
            InvalidDatasetName::InvalidCharacter { ref name, c }
            if name == "test\"ds" && c == '"'
        ));
    }

    #[test]
    fn test_invalid_dataset_name_invalid_format() {
        let err = InvalidDatasetName::invalid_format("/tank", "cannot start or end with '/'");
        assert_eq!(
            err.to_string(),
            "dataset name '/tank' has invalid format: cannot start or end with '/'"
        );
        assert!(matches!(
            err,
            InvalidDatasetName::InvalidFormat { ref name, ref reason }
            if name == "/tank" && reason == "cannot start or end with '/'"
        ));
    }

    // =========================================================================
    // InvalidPropertyName Tests - Exact Message Matching
    // =========================================================================

    #[test]
    fn test_invalid_property_name_empty() {
        let err = InvalidPropertyName::empty();
        assert_eq!(err.to_string(), "property name cannot be empty");
        assert!(matches!(err, InvalidPropertyName::Empty));
    }

    #[test]
    fn test_invalid_property_name_invalid_char() {
        let err = InvalidPropertyName::invalid_char("ns:bad\"prop", '"');
        assert_eq!(
            err.to_string(),
            "property name 'ns:bad\"prop' contains invalid character '\"'"
        );
        assert!(matches!(
            err,
            InvalidPropertyName::InvalidCharacter { ref name, c }
            if name == "ns:bad\"prop" && c == '"'
        ));
    }

    #[test]
    fn test_invalid_property_name_invalid_format() {
        let err =
            InvalidPropertyName::invalid_format("nocolon", "must be in 'namespace:property' format");
        assert_eq!(
            err.to_string(),
            "property name 'nocolon' has invalid format: must be in 'namespace:property' format"
        );
        assert!(matches!(
            err,
            InvalidPropertyName::InvalidFormat { ref name, ref reason }
            if name == "nocolon" && reason == "must be in 'namespace:property' format"
        ));
    }

    // =========================================================================
    // InvalidPropertyValue Tests - Exact Message Matching
    // =========================================================================

    #[test]
    fn test_invalid_property_value_invalid_char() {
        let err = InvalidPropertyValue::invalid_char("bad\nvalue", '\n');
        assert_eq!(
            err.to_string(),
            "property value 'bad\nvalue' contains invalid character '\n'"
        );
        assert!(matches!(
            err,
            InvalidPropertyValue::InvalidCharacter { ref value, c }
            if value == "bad\nvalue" && c == '\n'
        ));
    }

    // =========================================================================
    // ExecutionError Tests
    // =========================================================================

    #[test]
    fn test_execution_error_start() {
        let err = ExecutionError::ExecutionStart {
            command: "zfs list".to_string(),
            err: std::io::Error::new(std::io::ErrorKind::NotFound, "command not found"),
        };
        let display = err.to_string();
        assert!(
            display.starts_with("Failed to start execution of [zfs list]:"),
            "Expected message to start with 'Failed to start execution of [zfs list]:', got: {}",
            display
        );
        assert!(
            display.contains("command not found"),
            "Expected message to contain 'command not found', got: {}",
            display
        );
    }

    #[test]
    fn test_execution_error_command_failure() {
        let info = CommandFailureInfo {
            command: "zfs destroy tank/test".to_string(),
            status: std::process::ExitStatus::from_raw(256),
            stdout: "".to_string(),
            stderr: "dataset is busy".to_string(),
        };
        let err = ExecutionError::CommandFailure(Box::new(info));
        let display = err.to_string();
        assert!(
            display.contains("Command [zfs destroy tank/test] failed"),
            "Expected message to contain 'Command [zfs destroy tank/test] failed', got: {}",
            display
        );
        assert!(
            display.contains("stderr: dataset is busy"),
            "Expected message to contain 'stderr: dataset is busy', got: {}",
            display
        );
    }

    // =========================================================================
    // CommandFailureInfo Tests
    // =========================================================================

    #[test]
    fn test_command_failure_info_display() {
        let info = CommandFailureInfo {
            command: "zfs create tank/test".to_string(),
            status: std::process::ExitStatus::from_raw(256),
            stdout: "out".to_string(),
            stderr: "cannot create 'tank/test': dataset already exists".to_string(),
        };

        let display = info.to_string();
        assert!(
            display.starts_with("Command [zfs create tank/test] failed with status"),
            "Expected format 'Command [cmd] failed with status ...', got: {}",
            display
        );
        assert!(
            display.contains("stdout: out"),
            "Expected 'stdout: out' in message, got: {}",
            display
        );
        assert!(
            display.contains("stderr: cannot create 'tank/test': dataset already exists"),
            "Expected full stderr in message, got: {}",
            display
        );
    }

    // =========================================================================
    // ChangeKeyError Tests
    // =========================================================================

    #[test]
    fn test_change_key_error_channel_program() {
        let err = ChangeKeyError::channel_program("tank/test", "Dataset does not exist");
        let display = err.to_string();
        assert_eq!(
            display,
            "Failed to change key for dataset 'tank/test': Channel program failed: Dataset does not exist"
        );
    }

    // =========================================================================
    // Error Equality Tests
    // =========================================================================

    #[test]
    fn test_error_equality() {
        let err1 = InvalidDatasetName::empty();
        let err2 = InvalidDatasetName::empty();
        assert_eq!(err1, err2);

        let err3 = InvalidDatasetName::invalid_char("test", 'x');
        let err4 = InvalidDatasetName::invalid_char("test", 'x');
        assert_eq!(err3, err4);

        assert_ne!(err1, err3);

        let err5 = InvalidDatasetName::invalid_char("other", 'x');
        assert_ne!(err3, err5);

        let err6 = InvalidDatasetName::invalid_char("test", 'y');
        assert_ne!(err3, err6);
    }

    #[test]
    fn test_error_clone() {
        let err = InvalidDatasetName::invalid_char("test", '"');
        let cloned = err.clone();
        assert_eq!(err, cloned);
    }
}
