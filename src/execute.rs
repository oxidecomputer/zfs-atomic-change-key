// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Command execution utilities for ZFS operations.

use std::process::Output;
use tokio::process::Command;

use crate::change_key::{ChangeKeyOptions, KeyMaterial};
use crate::error::{CommandFailureInfo, ExecutionError};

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
fn output_to_exec_error(command: &std::process::Command, output: &Output) -> ExecutionError {
    ExecutionError::CommandFailure(Box::new(CommandFailureInfo {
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
) -> Result<Output, ExecutionError> {
    use tokio::io::AsyncWriteExt;

    command.stdin(std::process::Stdio::piped());
    command.stdout(std::process::Stdio::piped());
    command.stderr(std::process::Stdio::piped());

    let mut child = command
        .spawn()
        .map_err(|err| ExecutionError::ExecutionStart {
            command: command_to_string(command.as_std()),
            err,
        })?;

    // Write stdin data
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_data)
            .await
            .map_err(|err| ExecutionError::ExecutionStart {
                command: command_to_string(command.as_std()),
                err,
            })?;
        // Drop stdin to signal EOF
    }

    let output = child
        .wait_with_output()
        .await
        .map_err(|err| ExecutionError::ExecutionStart {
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
pub(crate) fn zfs_program_command(pool: &str) -> Command {
    let mut cmd = Command::new(PFEXEC);
    cmd.env_clear();
    cmd.env("LC_ALL", "C.UTF-8");
    cmd.args([
        ZFS,
        "program",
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
/// Command options are built based on the provided `ChangeKeyOptions`:
/// - `-o keyformat=X` - set based on key material type (hex, raw, passphrase)
/// - `-o keylocation=X` - if specified in options
/// - `-o pbkdf2iters=X` - if specified in options (passphrase only)
/// - `-l` - if load_key_first is true
pub(crate) fn zfs_change_key_command(dataset: &str, options: &ChangeKeyOptions) -> Command {
    let mut cmd = Command::new(PFEXEC);
    cmd.env_clear();
    cmd.env("LC_ALL", "C.UTF-8");

    cmd.arg(ZFS);
    cmd.arg("change-key");

    // Add -l flag if load_key_first is set
    if options.load_key_first() {
        cmd.arg("-l");
    }

    // Set keyformat based on key type
    let key = options.key();
    cmd.arg("-o");
    cmd.arg(format!("keyformat={}", key.format().as_str()));

    // Add keylocation if specified
    if let Some(loc) = options.keylocation() {
        cmd.arg("-o");
        cmd.arg(format!("keylocation={}", loc));
    }

    // Add pbkdf2iters if specified
    if let Some(iters) = options.pbkdf2iters() {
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
pub(crate) fn format_key_for_stdin(key: &KeyMaterial) -> Vec<u8> {
    match key {
        KeyMaterial::Hex(bytes) => {
            let mut s = hex::encode(bytes);
            s.push('\n');
            s.into_bytes()
        }
        KeyMaterial::Raw(bytes) => {
            // Raw: 32 bytes, no newline
            bytes.to_vec()
        }
        KeyMaterial::Passphrase(s) => {
            let mut data = s.as_bytes().to_vec();
            data.push(b'\n');
            data
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    #[test]
    fn test_command_to_string_no_args() {
        let cmd = std::process::Command::new("/usr/bin/echo");
        assert_eq!(command_to_string(&cmd), "/usr/bin/echo");
    }

    #[test]
    fn test_command_to_string_with_args() {
        let mut cmd = std::process::Command::new("/usr/sbin/zfs");
        cmd.args(["list", "-H", "tank/dataset"]);
        assert_eq!(
            command_to_string(&cmd),
            "/usr/sbin/zfs list -H tank/dataset"
        );
    }

    #[test]
    fn test_command_to_string_with_spaces_in_args() {
        let mut cmd = std::process::Command::new("/bin/test");
        cmd.args(["arg with spaces", "another arg"]);
        // Note: command_to_string doesn't quote args, just joins with spaces
        assert_eq!(
            command_to_string(&cmd),
            "/bin/test arg with spaces another arg"
        );
    }

    #[test]
    fn test_output_to_exec_error() {
        let mut cmd = std::process::Command::new("/usr/sbin/zfs");
        cmd.args(["destroy", "tank/test"]);

        let output = Output {
            status: ExitStatus::from_raw(256), // exit code 1
            stdout: b"some output".to_vec(),
            stderr: b"dataset is busy".to_vec(),
        };

        let err = output_to_exec_error(&cmd, &output);

        match err {
            ExecutionError::CommandFailure(info) => {
                assert!(info.command.contains("/usr/sbin/zfs"));
                assert!(info.command.contains("destroy"));
                assert!(info.command.contains("tank/test"));
                assert_eq!(info.stdout, "some output");
                assert_eq!(info.stderr, "dataset is busy");
            }
            _ => panic!("Expected CommandFailure variant"),
        }
    }

    #[test]
    fn test_zfs_program_command_structure() {
        let cmd = zfs_program_command("testpool");
        let std_cmd = cmd.as_std();

        // Verify the program is pfexec
        assert_eq!(std_cmd.get_program(), PFEXEC);

        // Verify the arguments include explicit resource limits
        let args: Vec<_> = std_cmd.get_args().collect();
        assert_eq!(args.len(), 8);
        assert_eq!(args[0], ZFS);
        assert_eq!(args[1], "program");
        assert_eq!(args[2], "-t");
        assert_eq!(args[3], ZFS_PROGRAM_MAX_INSTRLIMIT);
        assert_eq!(args[4], "-m");
        assert_eq!(args[5], ZFS_PROGRAM_MAX_MEMLIMIT);
        assert_eq!(args[6], "testpool");
        assert_eq!(args[7], "/dev/stdin");
    }

    #[test]
    fn test_zfs_program_command_env_cleared() {
        // Set an environment variable before creating command
        std::env::set_var("TEST_VAR_FOR_ZFS_ATOMIC_REKEY", "should_not_appear");

        let cmd = zfs_program_command("tank");
        let std_cmd = cmd.as_std();

        // The command should have env_clear() called, so env vars from parent
        // should not be inherited. We can only verify LC_ALL is set.
        let envs: Vec<_> = std_cmd.get_envs().collect();

        // Should have exactly one env var: LC_ALL
        assert_eq!(envs.len(), 1);
        assert_eq!(envs[0].0, "LC_ALL");
        assert_eq!(envs[0].1, Some(std::ffi::OsStr::new("C.UTF-8")));

        // Clean up
        std::env::remove_var("TEST_VAR_FOR_ZFS_ATOMIC_REKEY");
    }

    #[test]
    fn test_zfs_program_command_pool_with_special_chars() {
        // Pool names with valid ZFS characters
        let cmd = zfs_program_command("my-pool_123");
        let std_cmd = cmd.as_std();

        let args: Vec<_> = std_cmd.get_args().collect();
        // Pool name is at index 6 (after: zfs, program, -t, limit, -m, limit)
        assert_eq!(args[6], "my-pool_123");
    }

    #[test]
    fn test_zfs_change_key_command_hex_format() {
        use crate::change_key::KeyMaterial;

        let key = KeyMaterial::hex([0xAA; 32]);
        let options = ChangeKeyOptions::new(key).build().unwrap();
        let cmd = zfs_change_key_command("tank/encrypted", &options);
        let std_cmd = cmd.as_std();

        // Verify the program is pfexec
        assert_eq!(std_cmd.get_program(), PFEXEC);

        // Verify the arguments
        let args: Vec<_> = std_cmd.get_args().collect();
        assert!(args.contains(&std::ffi::OsStr::new("change-key")));
        assert!(args.contains(&std::ffi::OsStr::new("keyformat=hex")));
        assert!(args.contains(&std::ffi::OsStr::new("tank/encrypted")));
    }

    #[test]
    fn test_zfs_change_key_command_raw_format() {
        use crate::change_key::KeyMaterial;

        let key = KeyMaterial::raw([0xBB; 32]);
        let options = ChangeKeyOptions::new(key).build().unwrap();
        let cmd = zfs_change_key_command("tank/raw", &options);
        let std_cmd = cmd.as_std();

        let args: Vec<_> = std_cmd.get_args().collect();
        assert!(args.contains(&std::ffi::OsStr::new("keyformat=raw")));
    }

    #[test]
    fn test_zfs_change_key_command_passphrase_format() {
        use crate::change_key::KeyMaterial;

        let key = KeyMaterial::passphrase("my-secure-passphrase").unwrap();
        let options = ChangeKeyOptions::new(key).build().unwrap();
        let cmd = zfs_change_key_command("tank/pass", &options);
        let std_cmd = cmd.as_std();

        let args: Vec<_> = std_cmd.get_args().collect();
        assert!(args.contains(&std::ffi::OsStr::new("keyformat=passphrase")));
    }

    #[test]
    fn test_zfs_change_key_command_with_keylocation() {
        use crate::change_key::KeyMaterial;

        let key = KeyMaterial::hex([0xAA; 32]);
        let options = ChangeKeyOptions::new(key)
            .keylocation("file:///path/to/key")
            .build()
            .unwrap();
        let cmd = zfs_change_key_command("tank/loc", &options);
        let std_cmd = cmd.as_std();

        let args: Vec<_> = std_cmd.get_args().collect();
        assert!(args.contains(&std::ffi::OsStr::new("keylocation=file:///path/to/key")));
    }

    #[test]
    fn test_zfs_change_key_command_with_pbkdf2iters() {
        use crate::change_key::KeyMaterial;

        let key = KeyMaterial::passphrase("my-secure-passphrase").unwrap();
        let options = ChangeKeyOptions::new(key)
            .pbkdf2iters(500_000)
            .build()
            .unwrap();
        let cmd = zfs_change_key_command("tank/pbkdf", &options);
        let std_cmd = cmd.as_std();

        let args: Vec<_> = std_cmd.get_args().collect();
        assert!(args.contains(&std::ffi::OsStr::new("pbkdf2iters=500000")));
    }

    #[test]
    fn test_zfs_change_key_command_load_key_first() {
        use crate::change_key::KeyMaterial;

        let key = KeyMaterial::hex([0xAA; 32]);
        let options = ChangeKeyOptions::new(key)
            .load_key_first()
            .build()
            .unwrap();
        let cmd = zfs_change_key_command("tank/load", &options);
        let std_cmd = cmd.as_std();

        let args: Vec<_> = std_cmd.get_args().collect();
        assert!(args.contains(&std::ffi::OsStr::new("-l")));
    }

    #[test]
    fn test_zfs_change_key_command_env_cleared() {
        use crate::change_key::KeyMaterial;

        std::env::set_var("TEST_VAR_FOR_ZFS_CHANGE_KEY", "should_not_appear");

        let key = KeyMaterial::hex([0xAA; 32]);
        let options = ChangeKeyOptions::new(key).build().unwrap();
        let cmd = zfs_change_key_command("tank/test", &options);
        let std_cmd = cmd.as_std();

        // Should have exactly one env var: LC_ALL
        let envs: Vec<_> = std_cmd.get_envs().collect();
        assert_eq!(envs.len(), 1);
        assert_eq!(envs[0].0, "LC_ALL");
        assert_eq!(envs[0].1, Some(std::ffi::OsStr::new("C.UTF-8")));

        std::env::remove_var("TEST_VAR_FOR_ZFS_CHANGE_KEY");
    }

    #[test]
    fn test_format_key_for_stdin_hex() {
        use crate::change_key::KeyMaterial;

        let key = KeyMaterial::hex([0xAB; 32]);
        let stdin = format_key_for_stdin(&key);

        // Should be 64 hex chars + newline = 65 bytes
        assert_eq!(stdin.len(), 65);
        assert_eq!(&stdin[..64], b"abababababababababababababababababababababababababababababababab");
        assert_eq!(stdin[64], b'\n');
    }

    #[test]
    fn test_format_key_for_stdin_raw() {
        use crate::change_key::KeyMaterial;

        let key = KeyMaterial::raw([0xCD; 32]);
        let stdin = format_key_for_stdin(&key);

        // Should be exactly 32 bytes, no newline
        assert_eq!(stdin.len(), 32);
        assert_eq!(stdin, vec![0xCD; 32]);
    }

    #[test]
    fn test_format_key_for_stdin_passphrase() {
        use crate::change_key::KeyMaterial;

        let key = KeyMaterial::passphrase("my-passphrase").unwrap();
        let stdin = format_key_for_stdin(&key);

        // Should be passphrase bytes + newline
        assert_eq!(stdin, b"my-passphrase\n");
    }

    #[tokio::test]
    async fn test_execute_with_stdin_success() {
        // Use 'cat' as a simple command that echoes stdin to stdout
        let mut cmd = Command::new("cat");
        let input = b"hello world";

        let result = execute_with_stdin(&mut cmd, input).await;

        match result {
            Ok(output) => {
                assert_eq!(output.stdout, b"hello world");
                assert!(output.status.success());
            }
            Err(e) => panic!("Expected success, got error: {:?}", e),
        }
    }

    #[tokio::test]
    async fn test_execute_with_stdin_command_failure() {
        // Use 'false' command which always exits with status 1
        let mut cmd = Command::new("false");

        let result = execute_with_stdin(&mut cmd, b"").await;

        assert!(result.is_err());
        match result.unwrap_err() {
            ExecutionError::CommandFailure(info) => {
                assert!(!info.status.success());
            }
            _ => panic!("Expected CommandFailure variant"),
        }
    }

    #[tokio::test]
    async fn test_execute_with_stdin_nonexistent_command() {
        let mut cmd = Command::new("/nonexistent/command/path");

        let result = execute_with_stdin(&mut cmd, b"test").await;

        assert!(result.is_err());
        match result.unwrap_err() {
            ExecutionError::ExecutionStart { command, err } => {
                assert!(command.contains("/nonexistent/command/path"));
                assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
            }
            _ => panic!("Expected ExecutionStart variant"),
        }
    }
}
