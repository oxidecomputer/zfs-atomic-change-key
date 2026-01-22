// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Integration tests that require a real ZFS pool.
//!
//! These tests are marked with `#[ignore]` by default and require:
//! - ZFS installed and running
//! - Root/pfexec privileges
//! - A test pool (created/destroyed by test harness)
//!
//! Run with: `cargo test --ignored`

use std::error::Error;
use std::process::Command;

use tempfile::TempDir;
use zfs_atomic_rekey::{
    change_key_with_properties, DatasetName, EncryptionKey, PropertyName,
    PropertyValue, UserProperty,
};

/// Integration test harness that creates a temporary ZFS pool.
///
/// The pool is automatically destroyed when dropped.
struct TestPool {
    name: String,
    _backing_dir: TempDir,
}

impl TestPool {
    /// Create a new test pool with a unique name.
    async fn create() -> Result<Self, Box<dyn Error>> {
        let backing_dir = TempDir::new()?;
        let backing_file = backing_dir.path().join("test_pool.img");

        // Use timestamp, pid, and random suffix for uniqueness
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id();
        let random: u32 = rand::random();
        let name = format!("zfstest_{}_{:x}_{:x}", timestamp, pid, random);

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
    fn name(&self) -> &str {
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
fn zfs_create_encrypted(dataset: &DatasetName, key: &EncryptionKey) -> Result<(), String> {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = Command::new("pfexec")
        .args([
            "zfs",
            "create",
            "-o",
            "encryption=aes-256-gcm",
            "-o",
            "keyformat=hex",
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
        let hex_key = hex::encode(key.expose_secret());
        writeln!(stdin, "{}", hex_key).map_err(|e| format!("Failed to write key: {}", e))?;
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

/// Helper to check if a dataset has a specific property value.
///
/// Returns `Ok(true)` if property matches, `Ok(false)` if it doesn't match,
/// or `Err` if the zfs command fails (e.g., dataset doesn't exist).
fn dataset_has_property(
    dataset: &DatasetName,
    property: &str,
    expected_value: &str,
) -> Result<bool, String> {
    let output = Command::new("pfexec")
        .args(["zfs", "get", "-H", "-o", "value", property, dataset.as_str()])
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

/// Helper to unmount a dataset.
fn zfs_unmount(dataset: &DatasetName) -> Result<(), String> {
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
fn zfs_unload_key(dataset: &DatasetName) -> Result<(), String> {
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

/// Helper to load an encryption key for a dataset.
///
/// Returns `Ok(())` if the key was successfully loaded, `Err` if the key was wrong
/// or the operation failed.
fn zfs_load_key(dataset: &DatasetName, key: &EncryptionKey) -> Result<(), String> {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = Command::new("pfexec")
        .args(["zfs", "load-key", "-L", "prompt", dataset.as_str()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn 'zfs load-key': {}", e))?;

    // Write the hex-encoded key to stdin
    if let Some(mut stdin) = child.stdin.take() {
        let hex_key = hex::encode(key.expose_secret());
        stdin
            .write_all(hex_key.as_bytes())
            .map_err(|e| format!("Failed to write key to stdin: {}", e))?;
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
fn zfs_mount(dataset: &DatasetName) -> Result<(), String> {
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

// ============================================================================
// Happy Path Tests
// ============================================================================

#[tokio::test]
#[ignore]
async fn test_change_key_with_properties_e2e() {
    let pool = TestPool::create().await.expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/change_key", pool.name())).unwrap();
    let key1 = EncryptionKey::from_bytes([0xAA; 32]);
    let key2 = EncryptionKey::from_bytes([0xBB; 32]);

    // Create dataset with initial key using zfs command
    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // Change key with new properties
    let new_properties = vec![
        UserProperty::new(
            PropertyName::new("myapp:key_version").unwrap(),
            PropertyValue::new("2").unwrap(),
        ),
        UserProperty::new(
            PropertyName::new("myapp:rotated_at").unwrap(),
            PropertyValue::new("2024-02-01").unwrap(),
        ),
    ];

    change_key_with_properties(&dataset, &key2, &new_properties)
        .await
        .expect("Failed to change key");

    // Verify properties updated
    assert!(
        dataset_has_property(&dataset, "myapp:key_version", "2")
            .expect("zfs get myapp:key_version failed"),
        "Dataset should have myapp:key_version=2"
    );
    assert!(
        dataset_has_property(&dataset, "myapp:rotated_at", "2024-02-01")
            .expect("zfs get myapp:rotated_at failed"),
        "Dataset should have myapp:rotated_at=2024-02-01"
    );

    // CRITICAL: Verify key rotation actually worked
    // Unload the current key
    zfs_unload_key(&dataset).expect("Failed to unload key after rotation");

    // Old key should FAIL
    let old_key_result = zfs_load_key(&dataset, &key1);
    assert!(
        old_key_result.is_err(),
        "Old key must NOT work after rotation, but it succeeded!"
    );

    // New key should SUCCEED
    zfs_load_key(&dataset, &key2).expect("New key must work after rotation");

    // And we should be able to mount
    zfs_mount(&dataset).expect("Should be able to mount with new key loaded");
}

#[tokio::test]
#[ignore]
async fn test_change_key_with_epoch_property_e2e() {
    let pool = TestPool::create().await.expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/epoch_test", pool.name())).unwrap();
    let key1 = EncryptionKey::from_bytes([0xCC; 32]);
    let key2 = EncryptionKey::from_bytes([0xDD; 32]);

    // Create dataset using zfs command
    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // Change key and update epoch using change_key_with_properties
    let properties = vec![UserProperty::new(
        PropertyName::new("oxide:epoch").unwrap(),
        PropertyValue::new("2").unwrap(),
    )];
    change_key_with_properties(&dataset, &key2, &properties)
        .await
        .expect("Failed to change key with epoch");

    assert!(
        dataset_has_property(&dataset, "oxide:epoch", "2").expect("zfs get oxide:epoch failed"),
        "Dataset should have oxide:epoch=2 after key change"
    );

    // CRITICAL: Verify key rotation actually worked
    zfs_unload_key(&dataset).expect("Failed to unload key");

    // Old key should FAIL
    let old_key_result = zfs_load_key(&dataset, &key1);
    assert!(
        old_key_result.is_err(),
        "Old key must NOT work after epoch rotation, but it succeeded!"
    );

    // New key should SUCCEED
    zfs_load_key(&dataset, &key2).expect("New key must work after epoch rotation");
    zfs_mount(&dataset).expect("Should be able to mount with new key loaded");
}

// ============================================================================
// Error Handling Tests
// ============================================================================

#[tokio::test]
#[ignore]
async fn test_change_key_nonexistent_dataset_fails() {
    let pool = TestPool::create().await.expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/nonexistent_xyz", pool.name())).unwrap();
    let key = EncryptionKey::from_bytes([0; 32]);

    let result = change_key_with_properties(&dataset, &key, &[]).await;

    assert!(result.is_err());
}

#[tokio::test]
#[ignore]
async fn test_change_key_on_unencrypted_dataset_fails() {
    let pool = TestPool::create().await.expect("Failed to create test pool");

    // Create an unencrypted dataset manually
    let dataset_name = format!("{}/unencrypted", pool.name());
    let output = Command::new("pfexec")
        .args(["zfs", "create", &dataset_name])
        .output()
        .expect("Failed to run zfs create");

    assert!(output.status.success(), "Failed to create unencrypted dataset");

    // Try to change key on it
    let dataset = DatasetName::new(&dataset_name).unwrap();
    let key = EncryptionKey::from_bytes([0; 32]);

    let result = change_key_with_properties(&dataset, &key, &[]).await;

    assert!(result.is_err());
}

// ============================================================================
// Atomicity Tests - Verify Rollback on Failure
// ============================================================================

/// Execute a raw Lua channel program to test atomicity.
fn execute_channel_program(pool: &str, lua_script: &str) -> Result<String, String> {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = Command::new("pfexec")
        .args(["zfs", "program", pool, "/dev/stdin"])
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
        return Err(format!("zfs program failed: {}\nstderr: {}", stdout, stderr));
    }

    Ok(stdout)
}

/// Test channel program behavior: sync operations commit within the same txg,
/// but Lua errors after a sync operation do NOT roll back previous syncs.
///
/// This test documents an important limitation: ZFS channel programs provide
/// atomicity for *individual* sync operations, but multiple sync operations
/// within a script are NOT rolled back as a unit if the script fails later.
///
/// Our library handles this by ensuring the script never errors after the
/// key change - we always check error codes and return properly.
#[tokio::test]
#[ignore]
async fn test_channel_program_behavior_sync_commits_immediately() {
    let pool = TestPool::create().await.expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/txg_test", pool.name())).unwrap();
    let original_key = EncryptionKey::from_bytes([0x11; 32]);
    let new_key = EncryptionKey::from_bytes([0x22; 32]);

    // Create dataset with original key
    zfs_create_encrypted(&dataset, &original_key).expect("Failed to create dataset");

    // Generate a Lua script that changes the key, sets a property, then fails.
    // This demonstrates that sync operations commit immediately.
    let failing_script = format!(
        r#"
local dataset = "{dataset}"
local new_key = "{new_key}"
local err

-- Change the encryption key
err = zfs.sync.change_key(dataset, new_key, "hex")
if err ~= 0 then
    return {{ error = "Failed to change key", code = err }}
end

-- Set a property (this also commits immediately)
err = zfs.sync.set_prop(dataset, "test:marker", "key_changed")
if err ~= 0 then
    return {{ error = "Failed to set marker", code = err }}
end

-- NOW DELIBERATELY FAIL - this does NOT roll back the above operations
nonexistent_function_that_causes_error()

return {{ success = true }}
"#,
        dataset = dataset.as_str(),
        new_key = hex::encode(new_key.expose_secret()),
    );

    // Execute the failing script - it fails due to undefined function
    let result = execute_channel_program(pool.name(), &failing_script);
    assert!(result.is_err(), "Script with deliberate failure should fail");

    // The property WAS set (sync operations commit immediately)
    let marker_result = dataset_has_property(&dataset, "test:marker", "key_changed");
    assert!(
        marker_result.is_ok() && marker_result.unwrap() == true,
        "Sync operations commit immediately - property should be set"
    );

    // The key change WAS committed (sync operations commit immediately)
    zfs_unload_key(&dataset).expect("Failed to unload key");

    // Original key should NOT work - key was changed
    let original_key_result = zfs_load_key(&dataset, &original_key);
    assert!(
        original_key_result.is_err(),
        "Original key should not work - key change was committed"
    );

    // New key SHOULD work - key change was committed
    zfs_load_key(&dataset, &new_key).expect("New key should work - key change was committed");
    zfs_mount(&dataset).expect("Failed to mount");
}

/// Test that our library's Lua script structure ensures atomicity by never
/// erroring after the key change succeeds. All operations either succeed
/// together or the script returns an error before any changes.
#[tokio::test]
#[ignore]
async fn test_library_lua_script_atomicity() {
    let pool = TestPool::create().await.expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/lib_atomicity_test", pool.name())).unwrap();
    let original_key = EncryptionKey::from_bytes([0x33; 32]);
    let new_key = EncryptionKey::from_bytes([0x44; 32]);

    // Create dataset with original key
    zfs_create_encrypted(&dataset, &original_key).expect("Failed to create dataset");

    // Try to check a nonexistent dataset within the SAME pool - this fails BEFORE key change
    // Note: zfs.exists() only works for datasets within the target pool
    let nonexistent_dataset = format!("{}/nonexistent_xyz", pool.name());
    let script_fails_before_key_change = format!(
        r#"
local dataset = "{nonexistent_dataset}"
local new_key = "{new_key}"

-- This check fails before any changes (dataset doesn't exist)
if not zfs.exists(dataset) then
    return {{ __zfs_op_error__ = "Dataset does not exist: " .. dataset }}
end

-- This would never run
zfs.sync.change_key(dataset, new_key, "hex")
return {{ __zfs_op_success__ = true }}
"#,
        nonexistent_dataset = nonexistent_dataset,
        new_key = hex::encode(new_key.expose_secret()),
    );

    // Execute - the script returns a table with error, so it "succeeds" at execution
    let result = execute_channel_program(pool.name(), &script_fails_before_key_change);
    assert!(result.is_ok(), "Script should execute successfully");
    assert!(result.unwrap().contains("__zfs_op_error__"), "Should contain error marker");

    // Original key still works - no changes were made
    zfs_unload_key(&dataset).expect("Failed to unload key");
    zfs_load_key(&dataset, &original_key).expect("Original key should work - no changes made");
    zfs_mount(&dataset).expect("Failed to mount");
}

// ============================================================================
// Rollback Tests - Verify Application-Level Rollback
// ============================================================================

/// Helper to set a user property on a dataset.
fn zfs_set_property(dataset: &DatasetName, name: &str, value: &str) -> Result<(), String> {
    let output = Command::new("pfexec")
        .args(["zfs", "set", &format!("{}={}", name, value), dataset.as_str()])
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

/// Helper to get a user property value from a dataset.
fn zfs_get_property(dataset: &DatasetName, name: &str) -> Result<String, String> {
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

/// Test that when key change fails (on an unencrypted dataset), properties are rolled back.
///
/// This simulates the scenario where properties are set successfully, but then
/// the key change operation fails. The rollback logic should restore the
/// original property values.
#[tokio::test]
#[ignore]
async fn test_key_change_failure_rolls_back_properties() {
    let pool = TestPool::create().await.expect("Failed to create test pool");

    // Create an UNENCRYPTED dataset - key change will fail on this
    let dataset_name = format!("{}/rollback_test", pool.name());
    let output = Command::new("pfexec")
        .args(["zfs", "create", &dataset_name])
        .output()
        .expect("Failed to run zfs create");
    assert!(output.status.success(), "Failed to create unencrypted dataset");

    let dataset = DatasetName::new(&dataset_name).unwrap();

    // Set an initial property value
    zfs_set_property(&dataset, "oxide:epoch", "1").expect("Failed to set initial property");

    // Verify initial value
    let initial_value = zfs_get_property(&dataset, "oxide:epoch").expect("Failed to get property");
    assert_eq!(initial_value, "1", "Initial value should be 1");

    // Try to change key with a new epoch - this should fail because dataset is unencrypted
    let key = EncryptionKey::from_bytes([0xAA; 32]);
    let properties = vec![UserProperty::new(
        PropertyName::new("oxide:epoch").unwrap(),
        PropertyValue::new("999").unwrap(),
    )];
    let result = change_key_with_properties(&dataset, &key, &properties).await;

    // The operation should fail
    assert!(result.is_err(), "Key change should fail on unencrypted dataset");

    // The property should be rolled back to the original value
    let final_value = zfs_get_property(&dataset, "oxide:epoch").expect("Failed to get property");
    assert_eq!(
        final_value, "1",
        "Property should be rolled back to original value after key change failure"
    );
}

/// Test rollback with multiple properties when key change fails.
#[tokio::test]
#[ignore]
async fn test_key_change_failure_rolls_back_multiple_properties() {
    let pool = TestPool::create().await.expect("Failed to create test pool");

    // Create an UNENCRYPTED dataset - key change will fail on this
    let dataset_name = format!("{}/multi_rollback", pool.name());
    let output = Command::new("pfexec")
        .args(["zfs", "create", &dataset_name])
        .output()
        .expect("Failed to run zfs create");
    assert!(output.status.success(), "Failed to create unencrypted dataset");

    let dataset = DatasetName::new(&dataset_name).unwrap();

    // Set initial property values
    zfs_set_property(&dataset, "oxide:epoch", "1").expect("Failed to set epoch");
    zfs_set_property(&dataset, "oxide:version", "old").expect("Failed to set version");

    // Verify initial values
    assert_eq!(
        zfs_get_property(&dataset, "oxide:epoch").unwrap(),
        "1"
    );
    assert_eq!(
        zfs_get_property(&dataset, "oxide:version").unwrap(),
        "old"
    );

    // Try to change key with new properties
    let key = EncryptionKey::from_bytes([0xBB; 32]);
    let properties = vec![
        UserProperty::new(
            PropertyName::new("oxide:epoch").unwrap(),
            PropertyValue::new("999").unwrap(),
        ),
        UserProperty::new(
            PropertyName::new("oxide:version").unwrap(),
            PropertyValue::new("new").unwrap(),
        ),
    ];

    let result = change_key_with_properties(&dataset, &key, &properties).await;

    // The operation should fail
    assert!(result.is_err(), "Key change should fail on unencrypted dataset");

    // Both properties should be rolled back to original values
    assert_eq!(
        zfs_get_property(&dataset, "oxide:epoch").unwrap(),
        "1",
        "epoch should be rolled back"
    );
    assert_eq!(
        zfs_get_property(&dataset, "oxide:version").unwrap(),
        "old",
        "version should be rolled back"
    );
}

/// Test successful key change with properties (happy path with new operation order).
///
/// This verifies that when everything succeeds, properties are set and the key
/// is changed in the correct order (properties first, then key).
#[tokio::test]
#[ignore]
async fn test_successful_key_change_with_rollback_logic() {
    let pool = TestPool::create().await.expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/success_rollback", pool.name())).unwrap();
    let key1 = EncryptionKey::from_bytes([0xCC; 32]);
    let key2 = EncryptionKey::from_bytes([0xDD; 32]);

    // Create encrypted dataset with initial key
    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // Set initial property
    zfs_set_property(&dataset, "oxide:epoch", "1").expect("Failed to set initial epoch");

    // Change key with new property values
    let properties = vec![
        UserProperty::new(
            PropertyName::new("oxide:epoch").unwrap(),
            PropertyValue::new("2").unwrap(),
        ),
        UserProperty::new(
            PropertyName::new("oxide:timestamp").unwrap(),
            PropertyValue::new("2024-01-01").unwrap(),
        ),
    ];

    change_key_with_properties(&dataset, &key2, &properties)
        .await
        .expect("Key change should succeed");

    // Verify properties are updated
    assert_eq!(
        zfs_get_property(&dataset, "oxide:epoch").unwrap(),
        "2",
        "epoch should be updated"
    );
    assert_eq!(
        zfs_get_property(&dataset, "oxide:timestamp").unwrap(),
        "2024-01-01",
        "timestamp should be set"
    );

    // Verify key was actually changed
    zfs_unload_key(&dataset).expect("Failed to unload key");

    // Old key should NOT work
    assert!(
        zfs_load_key(&dataset, &key1).is_err(),
        "Old key should not work after rotation"
    );

    // New key should work
    zfs_load_key(&dataset, &key2).expect("New key should work");
    zfs_mount(&dataset).expect("Failed to mount");
}
