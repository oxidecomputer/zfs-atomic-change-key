// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Shared utilities for ZFS channel program execution.
//!
//! Channel programs are Lua scripts that execute atomically in ZFS kernel
//! context. This module provides common parsing utilities.

use crate::error::ChannelProgramError;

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
/// * `Err(ChannelProgramError)` with error details if the operation failed
pub fn parse_channel_program_output(
    stdout: &str,
    stderr: &str,
) -> Result<(), ChannelProgramError> {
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
                let message = if let Some(end) = msg.find('\n') {
                    msg[..end].trim().to_string()
                } else {
                    msg.to_string()
                };
                return Err(ChannelProgramError::OperationFailed { message });
            }
            return Err(ChannelProgramError::OperationFailed {
                message: relevant.lines().next().unwrap_or(relevant).to_string(),
            });
        }
        return Err(ChannelProgramError::OperationFailed {
            message: stdout.to_string(),
        });
    }

    // No markers found - check stderr for ZFS-level errors
    if !stderr.is_empty() {
        return Err(ChannelProgramError::ZfsError {
            stderr: stderr.to_string(),
        });
    }

    // No success marker found - this is an error
    // The channel program should always return our success marker on success
    if stdout.is_empty() {
        Err(ChannelProgramError::NoOutput)
    } else {
        Err(ChannelProgramError::UnexpectedOutput {
            first_line: stdout.lines().next().unwrap_or(stdout).to_string(),
        })
    }
}

#[cfg(test)]
mod tests;
