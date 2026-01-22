// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Unit tests for error types and their Display implementations.
//!
//! These tests verify:
//! - Exact error message format (important for user-facing output)
//! - Error variant discrimination via pattern matching
//! - Error equality and cloning
//!
//! Error messages are tested verbatim to catch unintentional changes
//! that could break error handling in dependent code.

use super::*;
use std::os::unix::process::ExitStatusExt;

// =========================================================================
// InvalidDataset Tests - Exact Message Matching
// =========================================================================

#[test]
fn test_invalid_dataset_name_empty() {
    let err = InvalidDataset::empty();
    assert_eq!(err.to_string(), "dataset name cannot be empty");
    assert!(matches!(err, InvalidDataset::Empty));
}

#[test]
fn test_invalid_dataset_name_invalid_char() {
    let err = InvalidDataset::invalid_char("test\"ds", '"');
    assert_eq!(
        err.to_string(),
        "dataset name 'test\"ds' contains invalid character '\"'"
    );
    assert!(matches!(
        err,
        InvalidDataset::InvalidCharacter { ref name, c }
        if name == "test\"ds" && c == '"'
    ));
}

#[test]
fn test_invalid_dataset_name_starts_or_ends_with_slash() {
    let err = InvalidDataset::starts_or_ends_with_slash("/tank");
    assert_eq!(
        err.to_string(),
        "dataset name '/tank' cannot start or end with '/'"
    );
    assert!(matches!(
        err,
        InvalidDataset::StartsOrEndsWithSlash { ref name }
        if name == "/tank"
    ));
}

#[test]
fn test_invalid_dataset_name_consecutive_slashes() {
    let err = InvalidDataset::consecutive_slashes("tank//data");
    assert_eq!(
        err.to_string(),
        "dataset name 'tank//data' cannot contain consecutive slashes"
    );
    assert!(matches!(
        err,
        InvalidDataset::ConsecutiveSlashes { ref name }
        if name == "tank//data"
    ));
}

#[test]
fn test_invalid_dataset_name_is_snapshot() {
    let err = InvalidDataset::is_snapshot("tank/data@snap");
    assert_eq!(
        err.to_string(),
        "cannot change encryption key on snapshot 'tank/data@snap' (snapshots inherit encryption from their parent dataset)"
    );
    assert!(matches!(
        err,
        InvalidDataset::IsSnapshot { ref name }
        if name == "tank/data@snap"
    ));
}

#[test]
fn test_invalid_dataset_name_is_bookmark() {
    let err = InvalidDataset::is_bookmark("tank/data#bookmark");
    assert_eq!(
        err.to_string(),
        "cannot change encryption key on bookmark 'tank/data#bookmark' (bookmarks are references, not datasets)"
    );
    assert!(matches!(
        err,
        InvalidDataset::IsBookmark { ref name }
        if name == "tank/data#bookmark"
    ));
}

// =========================================================================
// InvalidPropertyName Tests - Exact Message Matching
// =========================================================================

#[test]
fn test_invalid_property_name_empty() {
    let err = InvalidProperty::empty();
    assert_eq!(err.to_string(), "property name cannot be empty");
    assert!(matches!(err, InvalidProperty::Empty));
}

#[test]
fn test_invalid_property_name_invalid_char() {
    let err = InvalidProperty::invalid_char("ns:bad\"prop", '"');
    assert_eq!(
        err.to_string(),
        "property name 'ns:bad\"prop' contains invalid character '\"'"
    );
    assert!(matches!(
        err,
        InvalidProperty::InvalidCharacter { ref name, c }
        if name == "ns:bad\"prop" && c == '"'
    ));
}

#[test]
fn test_invalid_property_name_missing_or_multiple_colons() {
    let err = InvalidProperty::missing_or_multiple_colons("nocolon");
    assert_eq!(
        err.to_string(),
        "property name 'nocolon' must be in 'namespace:property' format with exactly one colon"
    );
    assert!(matches!(
        err,
        InvalidProperty::MissingOrMultipleColons { ref name }
        if name == "nocolon"
    ));
}

#[test]
fn test_invalid_property_name_empty_namespace_or_property() {
    let err = InvalidProperty::empty_namespace_or_property(":property");
    assert_eq!(
        err.to_string(),
        "property name ':property' has empty namespace or property component"
    );
    assert!(matches!(
        err,
        InvalidProperty::EmptyNamespaceOrProperty { ref name }
        if name == ":property"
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
    let err = CommandError::ExecutionStart {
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
    let err = CommandError::CommandFailure(Box::new(info));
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
    let err = Error::channel_program(
        "tank/test",
        ChannelProgramError::OperationFailed {
            message: "Dataset does not exist".to_string(),
        },
    );
    let display = err.to_string();
    assert_eq!(
        display,
        "Failed to change key for dataset 'tank/test': channel program failed: Dataset does not exist"
    );
}

#[test]
fn test_channel_program_error_no_output() {
    let err = ChannelProgramError::NoOutput;
    assert_eq!(
        err.to_string(),
        "channel program returned no output (expected success marker)"
    );
}

#[test]
fn test_channel_program_error_unexpected_output() {
    let err = ChannelProgramError::UnexpectedOutput {
        first_line: "some random output".to_string(),
    };
    assert_eq!(
        err.to_string(),
        "channel program returned unexpected output (no success marker): some random output"
    );
}

#[test]
fn test_channel_program_error_zfs_error() {
    let err = ChannelProgramError::ZfsError {
        stderr: "cannot open 'tank': no such pool".to_string(),
    };
    assert_eq!(err.to_string(), "cannot open 'tank': no such pool");
}

#[test]
fn test_validation_error_property_name() {
    let err = ValidationError::PropertyName {
        name: "badname".to_string(),
        source: InvalidProperty::missing_or_multiple_colons("badname"),
    };
    assert!(err.to_string().contains("invalid property name 'badname'"));
}

#[test]
fn test_validation_error_property_value() {
    let err = ValidationError::PropertyValue {
        value: "bad\nvalue".to_string(),
        source: InvalidPropertyValue::invalid_char("bad\nvalue", '\n'),
    };
    assert!(err.to_string().contains("invalid property value"));
}

#[test]
fn test_validation_error_too_many_properties() {
    let err = ValidationError::TooManyProperties {
        count: 15000,
        max: 10000,
    };
    assert_eq!(
        err.to_string(),
        "too many properties (15000), maximum is 10000"
    );
}

// =========================================================================
// Error Equality Tests
// =========================================================================

#[test]
fn test_error_equality() {
    let err1 = InvalidDataset::empty();
    let err2 = InvalidDataset::empty();
    assert_eq!(err1, err2);

    let err3 = InvalidDataset::invalid_char("test", 'x');
    let err4 = InvalidDataset::invalid_char("test", 'x');
    assert_eq!(err3, err4);

    assert_ne!(err1, err3);

    let err5 = InvalidDataset::invalid_char("other", 'x');
    assert_ne!(err3, err5);

    let err6 = InvalidDataset::invalid_char("test", 'y');
    assert_ne!(err3, err6);
}

#[test]
fn test_error_clone() {
    let err = InvalidDataset::invalid_char("test", '"');
    let cloned = err.clone();
    assert_eq!(err, cloned);
}
