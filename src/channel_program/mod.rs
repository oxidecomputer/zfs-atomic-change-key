// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Shared utilities for ZFS channel program execution.
//!
//! Channel programs are Lua scripts that execute atomically in ZFS kernel
//! context. This module provides JSON parsing for channel program output.
//!
//! The channel program is invoked with `zfs program -j` which outputs JSON.
//! The Lua script returns a table with either:
//! - `{ success = true }` on success
//! - `{ error = "message", error_code = N }` on failure

use crate::error::ChannelProgramError;
use serde::Deserialize;

/// JSON output from `zfs program -j`.
///
/// The output wraps the Lua return value in a `return` field.
#[derive(Debug, Deserialize)]
struct ChannelProgramOutput {
    /// The return value from the Lua script.
    ///
    /// This is `None` if the script didn't return anything (empty `{}`),
    /// or if the return value was `nil` (serialized as `true` by ZFS).
    #[serde(rename = "return")]
    return_value: Option<ReturnValue>,
}

/// The return value from our Lua channel program.
///
/// We use an untagged enum to handle the case where `return nil` produces
/// `{"return": true}` instead of a table.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ReturnValue {
    /// A proper table return value from our script.
    Table(ReturnTable),
    /// Placeholder for `return nil` which ZFS serializes as `true`.
    /// This shouldn't happen with our scripts, but we handle it gracefully.
    #[allow(dead_code)]
    Nil(bool),
}

/// The table returned by our Lua channel program.
#[derive(Debug, Deserialize)]
struct ReturnTable {
    /// Present and `true` if the operation succeeded.
    success: Option<bool>,
    /// Error message if the operation failed.
    error: Option<String>,
    /// ZFS error code if the operation failed.
    error_code: Option<i64>,
}

/// Parse the JSON output from `zfs program -j`.
///
/// The channel program returns a Lua table that is serialized to JSON.
/// We expect either `{ success = true }` or `{ error = "message" }`.
///
/// # Arguments
///
/// * `stdout` - The standard output from the channel program (JSON)
/// * `stderr` - The standard error from the channel program
///
/// # Returns
///
/// * `Ok(())` if the operation succeeded (`success = true` in output)
/// * `Err(ChannelProgramError)` with error details if the operation failed
pub fn parse_channel_program_output(stdout: &str, stderr: &str) -> Result<(), ChannelProgramError> {
    // Empty stdout means no JSON was produced
    if stdout.is_empty() {
        // Check stderr for ZFS-level errors
        if !stderr.is_empty() {
            return Err(ChannelProgramError::ZfsError {
                stderr: stderr.to_string(),
            });
        }
        return Err(ChannelProgramError::NoOutput);
    }

    // Parse the JSON output
    let output: ChannelProgramOutput =
        serde_json::from_str(stdout).map_err(|e| ChannelProgramError::InvalidJson {
            message: e.to_string(),
            json: stdout.to_string(),
        })?;

    // Check the return value
    match output.return_value {
        Some(ReturnValue::Table(table)) => {
            // Check for success first
            if table.success == Some(true) {
                return Ok(());
            }

            // Check for error
            if let Some(error) = table.error {
                return Err(ChannelProgramError::OperationFailed {
                    message: error,
                    error_code: table.error_code,
                });
            }

            // Neither success nor error - unexpected
            Err(ChannelProgramError::UnexpectedOutput {
                json: stdout.to_string(),
            })
        }
        Some(ReturnValue::Nil(_)) => {
            // Script returned nil - this shouldn't happen with our scripts
            Err(ChannelProgramError::UnexpectedOutput {
                json: stdout.to_string(),
            })
        }
        None => {
            // No return value (empty {} or missing return field)
            // Check stderr for ZFS-level errors
            if !stderr.is_empty() {
                return Err(ChannelProgramError::ZfsError {
                    stderr: stderr.to_string(),
                });
            }
            Err(ChannelProgramError::UnexpectedOutput {
                json: stdout.to_string(),
            })
        }
    }
}

#[cfg(test)]
mod tests;
