// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Unit tests for command execution and ZFS command construction.
//!
//! These tests verify:
//! - Command string formatting for error messages
//! - ZFS program command construction (pool, resource limits, stdin)
//! - ZFS change-key command construction (key formats, options)
//! - Stdin formatting for different key types
//! - Async execution with stdin piping
//!
//! These tests do NOT require a real ZFS system - they verify command
//! construction and execution mechanics only.

use super::*;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;

// =========================================================================
// Command String Formatting
// =========================================================================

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

// =========================================================================
// Error Conversion
// =========================================================================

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
        CommandError::CommandFailure(info) => {
            assert!(info.command.contains("/usr/sbin/zfs"));
            assert!(info.command.contains("destroy"));
            assert!(info.command.contains("tank/test"));
            assert_eq!(info.stdout, "some output");
            assert_eq!(info.stderr, "dataset is busy");
        }
        _ => panic!("Expected CommandFailure variant"),
    }
}

// =========================================================================
// ZFS Program Command Construction
// =========================================================================

#[test]
fn test_zfs_program_command_structure() {
    let cmd = zfs_program_command("testpool");
    let std_cmd = cmd.as_std();

    // Verify the program is pfexec
    assert_eq!(std_cmd.get_program(), PFEXEC);

    // Verify the arguments include -j for JSON output and explicit resource limits
    let args: Vec<_> = std_cmd.get_args().collect();
    assert_eq!(args.len(), 9);
    assert_eq!(args[0], ZFS);
    assert_eq!(args[1], "program");
    assert_eq!(args[2], "-j");
    assert_eq!(args[3], "-t");
    assert_eq!(args[4], ZFS_PROGRAM_MAX_INSTRLIMIT);
    assert_eq!(args[5], "-m");
    assert_eq!(args[6], ZFS_PROGRAM_MAX_MEMLIMIT);
    assert_eq!(args[7], "testpool");
    assert_eq!(args[8], "/dev/stdin");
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
    // Pool name is at index 7 (after: zfs, program, -j, -t, limit, -m, limit)
    assert_eq!(args[7], "my-pool_123");
}

// =========================================================================
// ZFS Change-Key Command Construction
// =========================================================================

#[test]
fn test_zfs_change_key_command_hex_format() {
    use crate::change_key::Key;

    let key = Key::hex([0xAA; 32]);
    let cmd = zfs_change_key_command("tank/encrypted", &key, None, None, false);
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
    use crate::change_key::Key;

    let key = Key::raw([0xBB; 32]);
    let cmd = zfs_change_key_command("tank/raw", &key, None, None, false);
    let std_cmd = cmd.as_std();

    let args: Vec<_> = std_cmd.get_args().collect();
    assert!(args.contains(&std::ffi::OsStr::new("keyformat=raw")));
}

#[test]
fn test_zfs_change_key_command_passphrase_format() {
    use crate::change_key::Key;

    let key = Key::passphrase("my-secure-passphrase").unwrap();
    let cmd = zfs_change_key_command("tank/pass", &key, None, None, false);
    let std_cmd = cmd.as_std();

    let args: Vec<_> = std_cmd.get_args().collect();
    assert!(args.contains(&std::ffi::OsStr::new("keyformat=passphrase")));
}

#[test]
fn test_zfs_change_key_command_with_keylocation() {
    use crate::change_key::Key;

    let key = Key::hex([0xAA; 32]);
    let cmd = zfs_change_key_command("tank/loc", &key, Some("file:///path/to/key"), None, false);
    let std_cmd = cmd.as_std();

    let args: Vec<_> = std_cmd.get_args().collect();
    assert!(args.contains(&std::ffi::OsStr::new("keylocation=file:///path/to/key")));
}

#[test]
fn test_zfs_change_key_command_with_pbkdf2iters() {
    use crate::change_key::Key;

    let key = Key::passphrase("my-secure-passphrase").unwrap();
    let cmd = zfs_change_key_command("tank/pbkdf", &key, None, Some(500_000), false);
    let std_cmd = cmd.as_std();

    let args: Vec<_> = std_cmd.get_args().collect();
    assert!(args.contains(&std::ffi::OsStr::new("pbkdf2iters=500000")));
}

#[test]
fn test_zfs_change_key_command_load_key_first() {
    use crate::change_key::Key;

    let key = Key::hex([0xAA; 32]);
    let cmd = zfs_change_key_command("tank/load", &key, None, None, true);
    let std_cmd = cmd.as_std();

    let args: Vec<_> = std_cmd.get_args().collect();
    assert!(args.contains(&std::ffi::OsStr::new("-l")));
}

#[test]
fn test_zfs_change_key_command_env_cleared() {
    use crate::change_key::Key;

    std::env::set_var("TEST_VAR_FOR_ZFS_CHANGE_KEY", "should_not_appear");

    let key = Key::hex([0xAA; 32]);
    let cmd = zfs_change_key_command("tank/test", &key, None, None, false);
    let std_cmd = cmd.as_std();

    // Should have exactly one env var: LC_ALL
    let envs: Vec<_> = std_cmd.get_envs().collect();
    assert_eq!(envs.len(), 1);
    assert_eq!(envs[0].0, "LC_ALL");
    assert_eq!(envs[0].1, Some(std::ffi::OsStr::new("C.UTF-8")));

    std::env::remove_var("TEST_VAR_FOR_ZFS_CHANGE_KEY");
}

// =========================================================================
// Stdin Formatting
// =========================================================================

#[test]
fn test_format_key_for_stdin_hex() {
    use crate::change_key::Key;

    let key = Key::hex([0xAB; 32]);
    let stdin = format_key_for_stdin(&key);

    // Should be 64 hex chars + newline = 65 bytes
    assert_eq!(stdin.len(), 65);
    assert_eq!(
        &stdin[..64],
        b"abababababababababababababababababababababababababababababababab"
    );
    assert_eq!(stdin[64], b'\n');
}

#[test]
fn test_format_key_for_stdin_raw() {
    use crate::change_key::Key;

    let key = Key::raw([0xCD; 32]);
    let stdin = format_key_for_stdin(&key);

    // Should be exactly 32 bytes, no newline
    assert_eq!(stdin.len(), 32);
    assert_eq!(stdin, vec![0xCD; 32]);
}

#[test]
fn test_format_key_for_stdin_passphrase() {
    use crate::change_key::Key;

    let key = Key::passphrase("my-passphrase").unwrap();
    let stdin = format_key_for_stdin(&key);

    // Should be passphrase bytes + newline
    assert_eq!(stdin, b"my-passphrase\n");
}

// =========================================================================
// Async Execution
// =========================================================================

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
        CommandError::CommandFailure(info) => {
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
        CommandError::ExecutionStart { command, err } => {
            assert!(command.contains("/nonexistent/command/path"));
            assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        }
        _ => panic!("Expected ExecutionStart variant"),
    }
}
