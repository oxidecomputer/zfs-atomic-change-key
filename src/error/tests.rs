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
