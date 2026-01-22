// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Error types for channel program execution.

/// Error from channel program execution.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ChannelProgramError {
    /// The error marker was found with an extracted message.
    #[error("{message}")]
    OperationFailed { message: String },

    /// ZFS-level error from stderr.
    #[error("{stderr}")]
    ZfsError { stderr: String },

    /// Channel program returned no output.
    #[error("channel program returned no output (expected success marker)")]
    NoOutput,

    /// Channel program returned output without success/error markers.
    #[error("channel program returned unexpected output (no success marker): {first_line}")]
    UnexpectedOutput { first_line: String },
}
