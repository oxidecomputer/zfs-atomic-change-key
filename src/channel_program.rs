// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Shared utilities for ZFS channel program execution.
//!
//! Channel programs are Lua scripts that execute atomically in ZFS kernel
//! context. This module provides common parsing utilities.

/// Unique markers used in channel program output to avoid confusion with
/// dataset names that might contain words like "error" or "success".
pub const SUCCESS_MARKER: &str = "__zfs_op_success__";
pub const ERROR_MARKER: &str = "__zfs_op_error__";

/// Parse the channel program output to check for errors.
///
/// Channel programs return Lua tables serialized as text. We look for
/// unique markers in the output to determine success or failure.
///
/// The success marker in stdout takes priority over stderr warnings, as ZFS
/// may emit warnings to stderr even for successful operations. However, if
/// the error marker is present, the operation is considered failed.
///
/// # Arguments
///
/// * `stdout` - The standard output from the channel program
/// * `stderr` - The standard error from the channel program
///
/// # Returns
///
/// * `Ok(())` if the operation succeeded (success marker present)
/// * `Err(String)` with an error message if the operation failed
pub fn parse_channel_program_output(stdout: &str, stderr: &str) -> Result<(), String> {
    // Check for our unique success marker first - this indicates the channel
    // program completed successfully, even if there are warnings in stderr
    if stdout.contains(SUCCESS_MARKER) {
        return Ok(());
    }

    // Check for our unique error marker
    if stdout.contains(ERROR_MARKER) {
        // Try to extract the error message
        if let Some(start) = stdout.find(ERROR_MARKER) {
            let relevant = &stdout[start..];
            // Look for the error message after the marker
            if let Some(msg_start) = relevant.find(':') {
                let msg = relevant[msg_start + 1..].trim();
                if let Some(end) = msg.find('\n') {
                    return Err(msg[..end].trim().to_string());
                }
                return Err(msg.to_string());
            }
            return Err(relevant.lines().next().unwrap_or(relevant).to_string());
        }
        return Err(stdout.to_string());
    }

    // No markers found - check stderr for ZFS-level errors
    if !stderr.is_empty() {
        return Err(stderr.to_string());
    }

    // No success marker found - this is an error
    // The channel program should always return our success marker on success
    if stdout.is_empty() {
        Err("Channel program returned no output (expected success marker)".to_string())
    } else {
        Err(format!(
            "Channel program returned unexpected output (no success marker): {}",
            stdout.lines().next().unwrap_or(stdout)
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_success_marker() {
        let stdout = format!("{{ {}: true, dataset: \"tank/test\" }}", SUCCESS_MARKER);
        assert!(parse_channel_program_output(&stdout, "").is_ok());
    }

    #[test]
    fn test_error_marker() {
        let stdout = format!("{}: Dataset does not exist", ERROR_MARKER);
        let result = parse_channel_program_output(&stdout, "");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Dataset does not exist"));
    }

    #[test]
    fn test_dataset_named_error() {
        // A dataset named "error" with success marker should succeed
        let stdout = format!(
            "{{ {}: true, dataset: \"tank/error\" }}",
            SUCCESS_MARKER
        );
        assert!(parse_channel_program_output(&stdout, "").is_ok());
    }

    #[test]
    fn test_stderr_error() {
        let result = parse_channel_program_output("", "cannot open 'tank': no such pool");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("no such pool"));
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
        assert!(result.unwrap_err().contains("failed"));
    }

    #[test]
    fn test_empty_output_is_error() {
        // Empty output without success marker is an error
        let result = parse_channel_program_output("", "");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("no output"));
    }

    #[test]
    fn test_unexpected_output_is_error() {
        // Output without success marker is an error
        let result = parse_channel_program_output("some random output", "");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("no success marker"));
    }
}
