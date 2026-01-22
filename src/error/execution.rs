// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Error types for command execution.

use std::process::ExitStatus;

/// Information about a failed command execution.
///
/// Contains the command that was run, its exit status, and captured output.
#[derive(Debug)]
pub struct CommandFailureInfo {
    /// The command string (program + arguments).
    pub command: String,
    /// Process exit status.
    pub status: ExitStatus,
    /// Captured stdout.
    pub stdout: String,
    /// Captured stderr.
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
///
/// These errors occur when running `zfs` or `zfs program` commands.
#[derive(thiserror::Error, Debug)]
pub enum CommandError {
    /// Failed to spawn the command.
    ///
    /// The command couldn't be started (e.g., binary not found, permission denied).
    #[error("Failed to start execution of [{command}]: {err}")]
    ExecutionStart {
        /// The command that failed to start.
        command: String,
        /// The underlying I/O error.
        err: std::io::Error,
    },

    /// Command ran but exited with non-zero status.
    #[error("{0}")]
    CommandFailure(
        /// Details about the failed command execution.
        Box<CommandFailureInfo>,
    ),
}
