// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Error types for channel program execution.

/// Error from channel program execution.
///
/// Channel programs are Lua scripts that run in ZFS kernel context. These
/// errors indicate failures during or after script execution.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ChannelProgramError {
    /// The channel program returned an error in its result.
    ///
    /// This typically means a ZFS operation (property set, key change) failed
    /// within the Lua script.
    #[error("{message}")]
    OperationFailed {
        /// Error message from the channel program.
        message: String,
        /// ZFS error code (e.g., ENOENT, EBUSY) if available.
        error_code: Option<i64>,
    },

    /// ZFS-level error written to stderr.
    ///
    /// This occurs when `zfs program` itself fails, rather than the Lua script.
    #[error("{stderr}")]
    ZfsError {
        /// The stderr output from the `zfs program` command.
        stderr: String,
    },

    /// Channel program returned no output.
    ///
    /// The Lua script should always return a success or error result.
    /// Empty output suggests the script didn't complete normally.
    #[error("channel program returned no output")]
    NoOutput,

    /// Failed to parse the JSON output from `zfs program -j`.
    #[error("invalid JSON from channel program: {message}")]
    InvalidJson {
        /// The parse error message.
        message: String,
        /// The raw JSON that failed to parse.
        json: String,
    },

    /// Channel program returned JSON without success or error fields.
    ///
    /// The script ran but produced unexpected output, suggesting a bug
    /// in the Lua script generation.
    #[error("channel program returned unexpected output: {json}")]
    UnexpectedOutput {
        /// The JSON output that was unexpected.
        json: String,
    },
}
