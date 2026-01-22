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

mod common;

use std::process::Command;

use common::{
    dataset_has_property, execute_channel_program, zfs_create_encrypted, zfs_get_property,
    zfs_load_key, zfs_mount, zfs_set_property, zfs_unload_key, TestPool,
};
use zfs_atomic_rekey::{change_key_with_properties, DatasetName, EncryptionKey};

// ============================================================================
// Happy Path Tests
// ============================================================================

/// Test key-only change (no properties) using the direct `zfs change-key` path.
///
/// This verifies the optimized code path that bypasses channel programs when
/// no properties need to be updated atomically with the key change.
#[tokio::test]
#[ignore]
async fn test_change_key_only_no_properties_e2e() {
    let pool = TestPool::create().await.expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/key_only", pool.name())).unwrap();
    let key1 = EncryptionKey::from_bytes([0x11; 32]);
    let key2 = EncryptionKey::from_bytes([0x22; 32]);

    // Create dataset with initial key
    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // Change key WITHOUT any properties (uses direct zfs change-key path)
    change_key_with_properties::<[(&'static str, &str); 0], &str>(&dataset, &key2, [])
        .await
        .expect("Failed to change key");

    // CRITICAL: Verify key rotation actually worked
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

/// Test key change with properties using the channel program path.
///
/// This verifies the atomic key change and property update functionality.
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
    change_key_with_properties(&dataset, &key2, [
        ("myapp:key_version", "2"),
        ("myapp:rotated_at", "2024-02-01"),
    ])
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

// ============================================================================
// Error Handling Tests
// ============================================================================

#[tokio::test]
#[ignore]
async fn test_change_key_nonexistent_dataset_fails() {
    let pool = TestPool::create().await.expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/nonexistent_xyz", pool.name())).unwrap();
    let key = EncryptionKey::from_bytes([0; 32]);

    let result =
        change_key_with_properties::<[(&'static str, &str); 0], &str>(&dataset, &key, []).await;

    let err = result.expect_err("Should fail on nonexistent dataset");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("nonexistent_xyz"),
        "Error should contain dataset name for debugging: {}",
        err_msg
    );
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

    let result =
        change_key_with_properties::<[(&'static str, &str); 0], &str>(&dataset, &key, []).await;

    let err = result.expect_err("Should fail on unencrypted dataset");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("unencrypted"),
        "Error should contain dataset name for debugging: {}",
        err_msg
    );
}

// ============================================================================
// ZFS Channel Program Behavior Documentation
// ============================================================================

/// **ZFS BEHAVIOR DOCUMENTATION TEST**
///
/// This test documents an important ZFS channel program behavior, NOT library behavior.
/// It uses hand-written Lua to demonstrate that sync operations commit immediately
/// within channel programs - Lua errors after a sync operation do NOT roll back.
///
/// Our library handles this by ensuring scripts never error after the key change -
/// we always check error codes and return properly rather than throwing Lua errors.
#[tokio::test]
#[ignore]
async fn test_zfs_sync_commits_immediately() {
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
        marker_result.is_ok() && marker_result.unwrap(),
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

// ============================================================================
// Rollback Tests - Verify Application-Level Rollback
// ============================================================================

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

    // Set initial property with distinctive value
    zfs_set_property(&dataset, "oxide:epoch", "original_epoch_abc123")
        .expect("Failed to set initial property");

    // Verify initial value
    let initial_value = zfs_get_property(&dataset, "oxide:epoch").expect("Failed to get property");
    assert_eq!(
        initial_value, "original_epoch_abc123",
        "Initial value should be set correctly"
    );

    // Try to change key with a new epoch - this should fail because dataset is unencrypted
    let key = EncryptionKey::from_bytes([0xAA; 32]);
    let result =
        change_key_with_properties(&dataset, &key, [("oxide:epoch", "new_epoch_xyz789")]).await;

    // The operation should fail
    assert!(result.is_err(), "Key change should fail on unencrypted dataset");

    // The property should be rolled back to the exact original value
    let final_value = zfs_get_property(&dataset, "oxide:epoch").expect("Failed to get property");
    assert_eq!(
        final_value, "original_epoch_abc123",
        "Property must be rolled back to exact original value after key change failure"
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

    // Set initial property values with distinctive values
    zfs_set_property(&dataset, "oxide:epoch", "original_epoch_multi_111")
        .expect("Failed to set epoch");
    zfs_set_property(&dataset, "oxide:version", "original_version_multi_222")
        .expect("Failed to set version");

    // Verify initial values
    assert_eq!(
        zfs_get_property(&dataset, "oxide:epoch").unwrap(),
        "original_epoch_multi_111"
    );
    assert_eq!(
        zfs_get_property(&dataset, "oxide:version").unwrap(),
        "original_version_multi_222"
    );

    // Try to change key with new properties
    let key = EncryptionKey::from_bytes([0xBB; 32]);
    let result = change_key_with_properties(&dataset, &key, [
        ("oxide:epoch", "new_epoch_multi_999"),
        ("oxide:version", "new_version_multi_888"),
    ])
    .await;

    // The operation should fail
    assert!(result.is_err(), "Key change should fail on unencrypted dataset");

    // Both properties should be rolled back to exact original values
    assert_eq!(
        zfs_get_property(&dataset, "oxide:epoch").unwrap(),
        "original_epoch_multi_111",
        "epoch must be rolled back to exact original value"
    );
    assert_eq!(
        zfs_get_property(&dataset, "oxide:version").unwrap(),
        "original_version_multi_222",
        "version must be rolled back to exact original value"
    );
}

/// Test that rollback correctly unsets (removes) properties that didn't exist before.
///
/// This tests the edge case where a property is newly created during the operation,
/// then needs to be rolled back. The rollback should restore the property to unset
/// state ("-" in ZFS terminology), not to some default value.
#[tokio::test]
#[ignore]
async fn test_rollback_unsets_newly_created_properties() {
    let pool = TestPool::create().await.expect("Failed to create test pool");

    // Create an UNENCRYPTED dataset - key change will fail on this
    let dataset_name = format!("{}/new_prop_rollback", pool.name());
    let output = Command::new("pfexec")
        .args(["zfs", "create", &dataset_name])
        .output()
        .expect("Failed to run zfs create");
    assert!(output.status.success(), "Failed to create unencrypted dataset");

    let dataset = DatasetName::new(&dataset_name).unwrap();

    // Verify the property does NOT exist (should be "-" for user properties)
    let initial_value =
        zfs_get_property(&dataset, "oxide:new_prop").expect("Failed to get property");
    assert_eq!(
        initial_value, "-",
        "Property should not exist initially (ZFS returns '-' for unset user properties)"
    );

    // Try to change key while setting a new property
    let key = EncryptionKey::from_bytes([0xCC; 32]);
    let result =
        change_key_with_properties(&dataset, &key, [("oxide:new_prop", "should_be_rolled_back")])
            .await;

    // The operation should fail (unencrypted dataset)
    assert!(result.is_err(), "Key change should fail on unencrypted dataset");

    // The property should be unset again (rolled back to "-")
    let final_value = zfs_get_property(&dataset, "oxide:new_prop").expect("Failed to get property");
    assert_eq!(
        final_value, "-",
        "Newly created property must be removed (rolled back to unset state) after failure"
    );
}
