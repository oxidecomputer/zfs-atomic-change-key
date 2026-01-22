// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Unit tests for channel program output parsing.
//!
//! These tests verify:
//! - Success marker detection in stdout
//! - Error marker detection and message extraction
//! - Stderr error handling
//! - Edge cases (empty output, unexpected output, datasets named "error")
//!
//! The channel program uses unique markers (`__ZFS_ATOMIC_REKEY_OK__` and
//! `__ZFS_ATOMIC_REKEY_ERR__`) to reliably detect success/failure, even when
//! ZFS emits warnings to stderr.

use super::*;
use crate::error::ChannelProgramError;

// =========================================================================
// Success Marker Detection
// =========================================================================

#[test]
fn test_success_marker() {
    let stdout = format!("{{ {}: true, dataset: \"tank/test\" }}", SUCCESS_MARKER);
    assert!(parse_channel_program_output(&stdout, "").is_ok());
}

// =========================================================================
// Error Marker Detection
// =========================================================================

#[test]
fn test_error_marker() {
    let stdout = format!("{}: Dataset does not exist", ERROR_MARKER);
    let result = parse_channel_program_output(&stdout, "");
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(
        err,
        ChannelProgramError::OperationFailed { ref message }
        if message.contains("Dataset does not exist")
    ));
}

#[test]
fn test_dataset_named_error() {
    // A dataset named "error" with success marker should succeed
    let stdout = format!("{{ {}: true, dataset: \"tank/error\" }}", SUCCESS_MARKER);
    assert!(parse_channel_program_output(&stdout, "").is_ok());
}

// =========================================================================
// Stderr Error Handling
// =========================================================================

#[test]
fn test_stderr_error() {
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
fn test_success_marker_ignores_stderr_warnings() {
    // Success marker in stdout takes priority - stderr warnings are ignored
    // as ZFS may emit warnings even for successful operations
    let stdout = format!("{{ {}: true }}", SUCCESS_MARKER);
    let result = parse_channel_program_output(&stdout, "warning: something harmless");
    assert!(result.is_ok());
}

#[test]
fn test_error_marker_with_stderr() {
    // Error marker takes priority over everything
    let stdout = format!("{{ {}: \"failed\" }}", ERROR_MARKER);
    let result = parse_channel_program_output(&stdout, "additional error info");
    assert!(result.is_err());
    // Error from stdout marker is returned, not stderr
    let err = result.unwrap_err();
    assert!(matches!(
        err,
        ChannelProgramError::OperationFailed { ref message }
        if message.contains("failed")
    ));
}

// =========================================================================
// Edge Cases
// =========================================================================

#[test]
fn test_empty_output_is_error() {
    // Empty output without success marker is an error
    let result = parse_channel_program_output("", "");
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), ChannelProgramError::NoOutput));
}

#[test]
fn test_unexpected_output_is_error() {
    // Output without success marker is an error
    let result = parse_channel_program_output("some random output", "");
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(
        err,
        ChannelProgramError::UnexpectedOutput { ref first_line }
        if first_line == "some random output"
    ));
}
