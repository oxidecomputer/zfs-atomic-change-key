// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Shared test utilities for ZFS integration tests.
//!
//! Not all helpers are used by every test file, so we allow dead code.

#![allow(dead_code)]

use std::error::Error;
use std::process::Command;

use tempfile::TempDir;
use zfs_atomic_change_key::{Dataset, Key};

// =========================================================================
// Test Key Constants
// =========================================================================
// These constants provide semantically named keys for use in tests.
// Using named constants makes test intent clearer and avoids magic numbers.

/// First key used in rotation sequences - easily identifiable hex pattern (0x11...)
pub const TEST_KEY_1: [u8; 32] = [0x11; 32];
/// Second key used after first rotation (0x22...)
pub const TEST_KEY_2: [u8; 32] = [0x22; 32];
/// Third key used after second rotation (0x33...)
pub const TEST_KEY_3: [u8; 32] = [0x33; 32];
/// Key that looks obviously different for contrast tests (0xAA...)
pub const TEST_KEY_CONTRAST: [u8; 32] = [0xAA; 32];

/// Integration test harness that creates a temporary ZFS pool.
///
/// The pool is automatically destroyed when dropped.
pub struct TestPool {
    name: String,
    _backing_dir: TempDir,
}

impl TestPool {
    /// Create a new test pool with a unique name.
    pub async fn create() -> Result<Self, Box<dyn Error>> {
        Self::create_with_prefix("zfstest").await
    }

    /// Create a new test pool with a custom prefix.
    pub async fn create_with_prefix(prefix: &str) -> Result<Self, Box<dyn Error>> {
        let backing_dir = TempDir::new()?;
        let backing_file = backing_dir.path().join("test_pool.img");

        // Use timestamp, pid, and random suffix for uniqueness
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id();
        let random: u32 = rand::random();
        let name = format!("{}_{}_{:x}_{:x}", prefix, timestamp, pid, random);

        // Create a sparse file for the pool (1GB virtual size)
        let output = Command::new("truncate")
            .args(["-s", "1G", backing_file.to_str().unwrap()])
            .output()?;

        if !output.status.success() {
            return Err(format!(
                "Failed to create backing file: {}",
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }

        // Create the pool
        let output = Command::new("pfexec")
            .args([
                "zpool",
                "create",
                "-f",
                &name,
                backing_file.to_str().unwrap(),
            ])
            .output()?;

        if !output.status.success() {
            return Err(format!(
                "Failed to create pool: {}",
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }

        Ok(Self {
            name,
            _backing_dir: backing_dir,
        })
    }

    /// Get the pool name.
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl Drop for TestPool {
    fn drop(&mut self) {
        // Destroy the pool (ignore errors)
        let _ = Command::new("pfexec")
            .args(["zpool", "destroy", "-f", &self.name])
            .output();

        // The backing file and directory will be cleaned up by TempDir
    }
}

/// Create an encrypted dataset manually via zfs command.
///
/// Creates the dataset with keyformat=hex.
pub fn zfs_create_encrypted(dataset: &Dataset, key: &Key) -> Result<(), String> {
    use std::io::Write;
    use std::process::Stdio;

    let keyformat = key.format().as_str();

    let mut child = Command::new("pfexec")
        .args([
            "zfs",
            "create",
            "-o",
            "encryption=aes-256-gcm",
            "-o",
            &format!("keyformat={}", keyformat),
            "-o",
            "keylocation=prompt",
            dataset.as_str(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn zfs create: {}", e))?;

    if let Some(mut stdin) = child.stdin.take() {
        let stdin_data = format_key_for_stdin(key);
        stdin
            .write_all(&stdin_data)
            .map_err(|e| format!("Failed to write key: {}", e))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("Failed to wait: {}", e))?;

    if !output.status.success() {
        return Err(format!(
            "zfs create failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

/// Format key material for stdin to ZFS commands.
fn format_key_for_stdin(key: &Key) -> Vec<u8> {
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

/// Helper to get a user property value from a dataset.
pub fn zfs_get_property(dataset: &Dataset, name: &str) -> Result<String, String> {
    let output = Command::new("pfexec")
        .args(["zfs", "get", "-H", "-o", "value", name, dataset.as_str()])
        .output()
        .map_err(|e| format!("Failed to run 'zfs get': {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "'zfs get {} {}' failed: {}",
            name,
            dataset.as_str(),
            stderr.trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Get property value and source (local, inherited, or unset).
///
/// Returns (value, source) where source is:
/// - "local" if property is set on this dataset
/// - "inherited from <parent>" if inherited
/// - "-" if property is unset/default
pub fn zfs_get_property_with_source(
    dataset: &Dataset,
    name: &str,
) -> Result<(String, String), String> {
    let output = Command::new("pfexec")
        .args([
            "zfs",
            "get",
            "-H",
            "-o",
            "value,source",
            name,
            dataset.as_str(),
        ])
        .output()
        .map_err(|e| format!("Failed to run 'zfs get': {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "'zfs get {} {}' failed: {}",
            name,
            dataset.as_str(),
            stderr.trim()
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout.trim();
    let mut parts = line.split('\t');
    let value = parts.next().unwrap_or("-").to_string();
    let source = parts.next().unwrap_or("-").to_string();

    Ok((value, source))
}

/// Helper to set a user property on a dataset.
pub fn zfs_set_property(dataset: &Dataset, name: &str, value: &str) -> Result<(), String> {
    let output = Command::new("pfexec")
        .args([
            "zfs",
            "set",
            &format!("{}={}", name, value),
            dataset.as_str(),
        ])
        .output()
        .map_err(|e| format!("Failed to run 'zfs set': {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "'zfs set {} {}' failed: {}",
            name,
            dataset.as_str(),
            stderr.trim()
        ));
    }
    Ok(())
}

/// Helper to unmount a dataset.
pub fn zfs_unmount(dataset: &Dataset) -> Result<(), String> {
    let output = Command::new("pfexec")
        .args(["zfs", "unmount", dataset.as_str()])
        .output()
        .map_err(|e| format!("Failed to run 'zfs unmount': {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Ignore "not mounted" errors
        if !stderr.contains("not currently mounted") {
            return Err(format!(
                "'zfs unmount {}' failed: {}",
                dataset.as_str(),
                stderr.trim()
            ));
        }
    }
    Ok(())
}

/// Helper to unload an encryption key from a dataset.
pub fn zfs_unload_key(dataset: &Dataset) -> Result<(), String> {
    // First unmount the dataset (required before unloading key)
    zfs_unmount(dataset)?;

    let output = Command::new("pfexec")
        .args(["zfs", "unload-key", dataset.as_str()])
        .output()
        .map_err(|e| format!("Failed to run 'zfs unload-key': {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "'zfs unload-key {}' failed: {}",
            dataset.as_str(),
            stderr.trim()
        ));
    }
    Ok(())
}

/// Helper to load an encryption key for a dataset (hex format).
///
/// Returns `Ok(())` if the key was successfully loaded, `Err` if the key was wrong
/// or the operation failed.
pub fn zfs_load_key(dataset: &Dataset, key: &Key) -> Result<(), String> {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = Command::new("pfexec")
        .args(["zfs", "load-key", "-L", "prompt", dataset.as_str()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn 'zfs load-key': {}", e))?;

    // Write the key to stdin
    if let Some(mut stdin) = child.stdin.take() {
        let stdin_data = format_key_for_stdin(key);
        stdin
            .write_all(&stdin_data)
            .map_err(|e| format!("Failed to write key to stdin: {}", e))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("Failed to wait for 'zfs load-key': {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "'zfs load-key {}' failed: {}",
            dataset.as_str(),
            stderr.trim()
        ));
    }
    Ok(())
}

/// Helper to load key using raw bytes (for raw keyformat testing).
pub fn zfs_load_key_raw(dataset: &Dataset, key: &[u8; 32]) -> Result<(), String> {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = Command::new("pfexec")
        .args(["zfs", "load-key", "-L", "prompt", dataset.as_str()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn 'zfs load-key': {}", e))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(key)
            .map_err(|e| format!("Failed to write key to stdin: {}", e))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("Failed to wait for 'zfs load-key': {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "'zfs load-key {}' failed: {}",
            dataset.as_str(),
            stderr.trim()
        ));
    }
    Ok(())
}

/// Helper to load key using passphrase.
pub fn zfs_load_key_passphrase(dataset: &Dataset, passphrase: &str) -> Result<(), String> {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = Command::new("pfexec")
        .args(["zfs", "load-key", "-L", "prompt", dataset.as_str()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn 'zfs load-key': {}", e))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(passphrase.as_bytes())
            .map_err(|e| format!("Failed to write passphrase to stdin: {}", e))?;
        stdin
            .write_all(b"\n")
            .map_err(|e| format!("Failed to write newline to stdin: {}", e))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("Failed to wait for 'zfs load-key': {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "'zfs load-key {}' failed: {}",
            dataset.as_str(),
            stderr.trim()
        ));
    }
    Ok(())
}

/// Helper to mount a dataset.
pub fn zfs_mount(dataset: &Dataset) -> Result<(), String> {
    let output = Command::new("pfexec")
        .args(["zfs", "mount", dataset.as_str()])
        .output()
        .map_err(|e| format!("Failed to run 'zfs mount': {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Ignore "already mounted" errors
        if !stderr.contains("already mounted") {
            return Err(format!(
                "'zfs mount {}' failed: {}",
                dataset.as_str(),
                stderr.trim()
            ));
        }
    }
    Ok(())
}

/// Helper to check if a dataset has a specific property value.
///
/// Returns `Ok(true)` if property matches, `Ok(false)` if it doesn't match,
/// or `Err` if the zfs command fails (e.g., dataset doesn't exist).
pub fn dataset_has_property(
    dataset: &Dataset,
    property: &str,
    expected_value: &str,
) -> Result<bool, String> {
    let output = Command::new("pfexec")
        .args([
            "zfs",
            "get",
            "-H",
            "-o",
            "value",
            property,
            dataset.as_str(),
        ])
        .output()
        .map_err(|e| format!("Failed to run 'zfs get': {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "'zfs get {} {}' failed: {}",
            property,
            dataset.as_str(),
            stderr.trim()
        ));
    }

    let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
    Ok(value == expected_value)
}

/// List all datasets in a pool.
pub fn list_datasets(pool: &str) -> Vec<String> {
    Command::new("pfexec")
        .args(["zfs", "list", "-H", "-r", "-o", "name", pool])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

/// Execute a raw Lua channel program against a pool.
///
/// Uses `-j` flag for JSON output to match the library's behavior.
pub fn execute_channel_program(pool: &str, lua_script: &str) -> Result<String, String> {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = Command::new("pfexec")
        .args(["zfs", "program", "-j", pool, "/dev/stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn zfs program: {}", e))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(lua_script.as_bytes())
            .map_err(|e| format!("Failed to write script: {}", e))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("Failed to wait: {}", e))?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    if !output.status.success() {
        return Err(format!(
            "zfs program failed: {}\nstderr: {}",
            stdout, stderr
        ));
    }

    Ok(stdout)
}
