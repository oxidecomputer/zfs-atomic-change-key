// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Command execution utilities for ZFS operations.

use std::process::Output;
use tokio::process::Command;

use crate::change_key::Key;
use crate::error::{CommandError, CommandFailureInfo};

/// Path to the ZFS command.
pub(crate) const ZFS: &str = "/usr/sbin/zfs";

/// Path to pfexec for privilege escalation.
pub(crate) const PFEXEC: &str = "/usr/bin/pfexec";

/// Convert a Command to a string representation for error messages.
fn command_to_string(command: &std::process::Command) -> String {
    let program = command.get_program().to_string_lossy();
    let args: Vec<_> = command
        .get_args()
        .map(|arg| arg.to_string_lossy())
        .collect();

    if args.is_empty() {
        program.to_string()
    } else {
        format!("{} {}", program, args.join(" "))
    }
}

/// Convert command output to an ExecutionError.
fn output_to_exec_error(command: &std::process::Command, output: &Output) -> CommandError {
    CommandError::CommandFailure(Box::new(CommandFailureInfo {
        command: command_to_string(command),
        status: output.status,
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
    }))
}

/// Execute a command with stdin input asynchronously.
///
/// This is used to pipe Lua scripts to `zfs program` without exposing
/// sensitive data in command-line arguments.
pub(crate) async fn execute_with_stdin(
    command: &mut Command,
    stdin_data: &[u8],
) -> Result<Output, CommandError> {
    use tokio::io::AsyncWriteExt;

    command.stdin(std::process::Stdio::piped());
    command.stdout(std::process::Stdio::piped());
    command.stderr(std::process::Stdio::piped());

    let mut child = command
        .spawn()
        .map_err(|err| CommandError::ExecutionStart {
            command: command_to_string(command.as_std()),
            err,
        })?;

    // Write stdin data
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_data)
            .await
            .map_err(|err| CommandError::ExecutionStart {
                command: command_to_string(command.as_std()),
                err,
            })?;
        // Drop stdin to signal EOF
    }

    let output = child
        .wait_with_output()
        .await
        .map_err(|err| CommandError::ExecutionStart {
            command: command_to_string(command.as_std()),
            err,
        })?;

    if !output.status.success() {
        return Err(output_to_exec_error(command.as_std(), &output));
    }

    Ok(output)
}

/// Maximum instruction limit for ZFS channel programs.
///
/// This is the documented maximum for `zfs program -t`. The kernel tunable
/// `zfs_lua_max_instrlimit` can lower this, but the documented default maximum
/// is 100 million instructions.
const ZFS_PROGRAM_MAX_INSTRLIMIT: &str = "100000000";

/// Maximum memory limit for ZFS channel programs.
///
/// This is the documented maximum for `zfs program -m`. The kernel tunable
/// `zfs_lua_max_memlimit` can lower this, but the documented default maximum
/// is 100 MB.
const ZFS_PROGRAM_MAX_MEMLIMIT: &str = "104857600";

/// Create a command for running ZFS channel programs.
///
/// The Lua script should be piped to stdin using `execute_with_stdin`.
///
/// We explicitly request the maximum documented resource limits to ensure
/// the channel program has sufficient resources to complete. If the kernel
/// has lower limits configured (via `zfs_lua_max_instrlimit` or
/// `zfs_lua_max_memlimit`), the command will fail with a clear error.
///
/// The `-j` flag requests JSON output, which is parsed by
/// [`crate::channel_program::parse_channel_program_output`].
pub(crate) fn zfs_program_command(pool: &str) -> Command {
    let mut cmd = Command::new(PFEXEC);
    cmd.env_clear();
    cmd.env("LC_ALL", "C.UTF-8");
    cmd.args([
        ZFS,
        "program",
        "-j",
        "-t",
        ZFS_PROGRAM_MAX_INSTRLIMIT,
        "-m",
        ZFS_PROGRAM_MAX_MEMLIMIT,
        pool,
        "/dev/stdin",
    ]);
    cmd
}

/// Create a command for changing a ZFS dataset's encryption key.
///
/// The key should be piped to stdin using `execute_with_stdin`.
/// This is the direct path for key-only changes (no property updates).
///
/// Command options:
/// - `-o keyformat=X` - set based on key material type (hex, raw, passphrase)
/// - `-o keylocation=X` - if specified
/// - `-o pbkdf2iters=X` - if specified (passphrase only)
/// - `-l` - if load_key_first is true
pub(crate) fn zfs_change_key_command(
    dataset: &str,
    key: &Key,
    keylocation: Option<&str>,
    pbkdf2iters: Option<u32>,
    load_key_first: bool,
) -> Command {
    let mut cmd = Command::new(PFEXEC);
    cmd.env_clear();
    cmd.env("LC_ALL", "C.UTF-8");

    cmd.arg(ZFS);
    cmd.arg("change-key");

    // Add -l flag if load_key_first is set
    if load_key_first {
        cmd.arg("-l");
    }

    // Set keyformat based on key type
    cmd.arg("-o");
    cmd.arg(format!("keyformat={}", key.format().as_str()));

    // Add keylocation if specified
    if let Some(loc) = keylocation {
        cmd.arg("-o");
        cmd.arg(format!("keylocation={}", loc));
    }

    // Add pbkdf2iters if specified
    if let Some(iters) = pbkdf2iters {
        cmd.arg("-o");
        cmd.arg(format!("pbkdf2iters={}", iters));
    }

    // Add the dataset name
    cmd.arg(dataset);

    cmd
}

/// Format key material for stdin to `zfs change-key`.
///
/// Returns a `Vec<u8>` that MUST be zeroized after use.
///
/// Format depends on key type:
/// - Hex: 64 hex characters + newline
/// - Raw: 32 raw bytes (no newline)
/// - Passphrase: UTF-8 string + newline
pub(crate) fn format_key_for_stdin(key: &Key) -> Vec<u8> {
    match key {
        Key::Hex(bytes) => {
            let mut s = hex::encode(bytes);
            s.push('\n');
            s.into_bytes()
        }
        Key::Raw(bytes) => {
            // Raw: 32 bytes, no newline
            bytes.to_vec()
        }
        Key::Passphrase(s) => {
            let mut data = s.as_bytes().to_vec();
            data.push(b'\n');
            data
        }
    }
}

#[cfg(test)]
mod tests;
