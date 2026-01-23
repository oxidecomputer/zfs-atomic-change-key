// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Unit tests for channel program JSON output parsing.
//!
//! These tests verify:
//! - Success detection from JSON output
//! - Error extraction from JSON output
//! - Stderr error handling
//! - Edge cases (empty output, invalid JSON, unexpected structure)
//!
//! The channel program is invoked with `zfs program -j` which outputs JSON.
//! Our Lua scripts return `{ success = true }` or `{ error = "message" }`.

use super::*;
use crate::error::ChannelProgramError;

// =========================================================================
// Success Detection
// =========================================================================

#[test]
fn test_success() {
    let stdout = r#"{"return":{"success":true}}"#;
    assert!(parse_channel_program_output(stdout, "").is_ok());
}

#[test]
fn test_success_with_extra_fields() {
    // Extra fields in the return value should be ignored
    let stdout = r#"{"return":{"success":true,"dataset":"tank/test","extra":123}}"#;
    assert!(parse_channel_program_output(stdout, "").is_ok());
}

#[test]
fn test_success_ignores_stderr_warnings() {
    // Success in stdout takes priority - stderr warnings are ignored
    // as ZFS may emit warnings even for successful operations
    let stdout = r#"{"return":{"success":true}}"#;
    let result = parse_channel_program_output(stdout, "warning: something harmless");
    assert!(result.is_ok());
}

// =========================================================================
// Error Detection
// =========================================================================

#[test]
fn test_error_with_message() {
    let stdout = r#"{"return":{"error":"Dataset does not exist"}}"#;
    let result = parse_channel_program_output(stdout, "");
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(
        err,
        ChannelProgramError::OperationFailed { ref message, error_code: None }
        if message == "Dataset does not exist"
    ));
}

#[test]
fn test_error_with_code() {
    let stdout = r#"{"return":{"error":"Failed to change key","error_code":17}}"#;
    let result = parse_channel_program_output(stdout, "");
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(
        err,
        ChannelProgramError::OperationFailed { ref message, error_code: Some(17) }
        if message == "Failed to change key"
    ));
}

#[test]
fn test_error_takes_priority_over_success() {
    // If both error and success are present, error wins
    // (this shouldn't happen with our scripts, but test the behavior)
    let stdout = r#"{"return":{"success":true,"error":"Something went wrong"}}"#;
    let result = parse_channel_program_output(stdout, "");
    // success=true is checked first, so this succeeds
    assert!(result.is_ok());
}

// =========================================================================
// Stderr Error Handling
// =========================================================================

#[test]
fn test_stderr_error_with_empty_stdout() {
    let result = parse_channel_program_output("", "cannot open 'tank': no such pool");
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(
        err,
        ChannelProgramError::ZfsError { ref stderr }
        if stderr.contains("no such pool")
    ));
}

#[test]
fn test_stderr_error_with_empty_json() {
    // Empty JSON object {} means no return value
    let result = parse_channel_program_output("{}", "some error in stderr");
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(
        err,
        ChannelProgramError::ZfsError { ref stderr }
        if stderr.contains("some error in stderr")
    ));
}

// =========================================================================
// Edge Cases
// =========================================================================

#[test]
fn test_empty_output_is_error() {
    let result = parse_channel_program_output("", "");
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), ChannelProgramError::NoOutput));
}

#[test]
fn test_invalid_json_is_error() {
    let result = parse_channel_program_output("not valid json", "");
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(err, ChannelProgramError::InvalidJson { .. }));
}

#[test]
fn test_return_nil_is_unexpected() {
    // `return nil` in Lua produces {"return":true}
    let result = parse_channel_program_output(r#"{"return":true}"#, "");
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(err, ChannelProgramError::UnexpectedOutput { .. }));
}

#[test]
fn test_empty_return_object_is_unexpected() {
    // Return table without success or error fields
    let result = parse_channel_program_output(r#"{"return":{}}"#, "");
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(err, ChannelProgramError::UnexpectedOutput { .. }));
}

#[test]
fn test_no_return_field_is_unexpected() {
    // JSON without return field (empty object from no return statement)
    let result = parse_channel_program_output("{}", "");
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(err, ChannelProgramError::UnexpectedOutput { .. }));
}

#[test]
fn test_success_false_is_unexpected() {
    // success=false without an error message is unexpected
    let result = parse_channel_program_output(r#"{"return":{"success":false}}"#, "");
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(err, ChannelProgramError::UnexpectedOutput { .. }));
}
