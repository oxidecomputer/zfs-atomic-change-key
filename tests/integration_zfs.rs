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

/// Test rollback with a MIX of existing properties (restore value) and new properties (inherit).
///
/// This is the most complex rollback scenario: some properties existed before and need
/// their values restored, while others didn't exist and need to be removed via inherit.
/// The rollback must handle both correctly in the same operation.
#[tokio::test]
#[ignore]
async fn test_rollback_mixed_existing_and_new_properties() {
    let pool = TestPool::create().await.expect("Failed to create test pool");

    // Create an UNENCRYPTED dataset - key change will fail
    let dataset_name = format!("{}/mixed_rollback", pool.name());
    let output = Command::new("pfexec")
        .args(["zfs", "create", &dataset_name])
        .output()
        .expect("Failed to run zfs create");
    assert!(output.status.success(), "Failed to create unencrypted dataset");

    let dataset = DatasetName::new(&dataset_name).unwrap();

    // Set up mixed initial state:
    // - oxide:existing1 = has a value (should be RESTORED)
    // - oxide:existing2 = has a value (should be RESTORED)
    // - oxide:new1 = unset (should be INHERITED/removed)
    // - oxide:new2 = unset (should be INHERITED/removed)
    zfs_set_property(&dataset, "oxide:existing1", "original_value_1")
        .expect("Failed to set existing1");
    zfs_set_property(&dataset, "oxide:existing2", "original_value_2")
        .expect("Failed to set existing2");

    // Verify initial state
    assert_eq!(zfs_get_property(&dataset, "oxide:existing1").unwrap(), "original_value_1");
    assert_eq!(zfs_get_property(&dataset, "oxide:existing2").unwrap(), "original_value_2");
    assert_eq!(zfs_get_property(&dataset, "oxide:new1").unwrap(), "-");
    assert_eq!(zfs_get_property(&dataset, "oxide:new2").unwrap(), "-");

    // Try to change key with all four properties - this will fail and trigger rollback
    let key = EncryptionKey::from_bytes([0xDD; 32]);
    let result = change_key_with_properties(&dataset, &key, [
        ("oxide:existing1", "changed_value_1"),  // Was set -> restore
        ("oxide:new1", "brand_new_value_1"),     // Was unset -> inherit
        ("oxide:existing2", "changed_value_2"),  // Was set -> restore
        ("oxide:new2", "brand_new_value_2"),     // Was unset -> inherit
    ])
    .await;

    // Operation should fail
    assert!(result.is_err(), "Key change should fail on unencrypted dataset");

    // Verify rollback handled both types correctly:
    // - Existing properties restored to original values
    assert_eq!(
        zfs_get_property(&dataset, "oxide:existing1").unwrap(),
        "original_value_1",
        "existing1 must be restored to original value"
    );
    assert_eq!(
        zfs_get_property(&dataset, "oxide:existing2").unwrap(),
        "original_value_2",
        "existing2 must be restored to original value"
    );
    // - New properties removed (back to unset)
    assert_eq!(
        zfs_get_property(&dataset, "oxide:new1").unwrap(),
        "-",
        "new1 must be removed (inherited back to unset)"
    );
    assert_eq!(
        zfs_get_property(&dataset, "oxide:new2").unwrap(),
        "-",
        "new2 must be removed (inherited back to unset)"
    );
}

// ============================================================================
// Consecutive Operations Tests
// ============================================================================

/// Test multiple consecutive key rotations work correctly.
///
/// Real-world usage involves rotating keys multiple times over the lifetime
/// of a dataset. Each rotation should work correctly regardless of previous
/// rotations, and properties should accumulate/update correctly.
#[tokio::test]
#[ignore]
async fn test_consecutive_key_rotations() {
    let pool = TestPool::create().await.expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/consecutive", pool.name())).unwrap();

    let key1 = EncryptionKey::from_bytes([0x11; 32]);
    let key2 = EncryptionKey::from_bytes([0x22; 32]);
    let key3 = EncryptionKey::from_bytes([0x33; 32]);

    // Create dataset with initial key
    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // === First rotation ===
    change_key_with_properties(&dataset, &key2, [
        ("oxide:epoch", "1"),
        ("oxide:rotated_by", "test_rotation_1"),
    ])
    .await
    .expect("First rotation should succeed");

    // Verify first rotation
    assert_eq!(zfs_get_property(&dataset, "oxide:epoch").unwrap(), "1");
    assert_eq!(zfs_get_property(&dataset, "oxide:rotated_by").unwrap(), "test_rotation_1");

    zfs_unload_key(&dataset).expect("Failed to unload after first rotation");
    assert!(zfs_load_key(&dataset, &key1).is_err(), "Old key1 should not work");
    zfs_load_key(&dataset, &key2).expect("key2 should work after first rotation");
    zfs_mount(&dataset).expect("Failed to mount");

    // === Second rotation ===
    change_key_with_properties(&dataset, &key3, [
        ("oxide:epoch", "2"),                    // Update existing
        ("oxide:rotated_by", "test_rotation_2"), // Update existing
        ("oxide:new_in_rotation_2", "hello"),    // Add new property
    ])
    .await
    .expect("Second rotation should succeed");

    // Verify second rotation
    assert_eq!(zfs_get_property(&dataset, "oxide:epoch").unwrap(), "2");
    assert_eq!(zfs_get_property(&dataset, "oxide:rotated_by").unwrap(), "test_rotation_2");
    assert_eq!(zfs_get_property(&dataset, "oxide:new_in_rotation_2").unwrap(), "hello");

    zfs_unload_key(&dataset).expect("Failed to unload after second rotation");
    assert!(zfs_load_key(&dataset, &key1).is_err(), "Old key1 should not work");
    assert!(zfs_load_key(&dataset, &key2).is_err(), "Old key2 should not work");
    zfs_load_key(&dataset, &key3).expect("key3 should work after second rotation");
    zfs_mount(&dataset).expect("Failed to mount");
}

/// Test that updating a property to its current value works correctly.
///
/// Edge case: what if we "change" a property to the same value it already has?
#[tokio::test]
#[ignore]
async fn test_change_key_with_same_property_value() {
    let pool = TestPool::create().await.expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/same_value", pool.name())).unwrap();

    let key1 = EncryptionKey::from_bytes([0xAA; 32]);
    let key2 = EncryptionKey::from_bytes([0xBB; 32]);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // Set initial property
    zfs_set_property(&dataset, "oxide:epoch", "42").expect("Failed to set property");

    // Change key but set the property to the SAME value
    change_key_with_properties(&dataset, &key2, [("oxide:epoch", "42")])
        .await
        .expect("Should succeed even when property value unchanged");

    // Verify property still has the value
    assert_eq!(zfs_get_property(&dataset, "oxide:epoch").unwrap(), "42");

    // Verify key was changed
    zfs_unload_key(&dataset).expect("Failed to unload key");
    assert!(zfs_load_key(&dataset, &key1).is_err(), "Old key should not work");
    zfs_load_key(&dataset, &key2).expect("New key should work");
}

// ============================================================================
// Direct Path Edge Cases
// ============================================================================

/// Test the direct path (no properties) fails correctly on unencrypted dataset.
///
/// This complements test_change_key_on_unencrypted_dataset_fails which uses
/// the channel program path (with properties).
#[tokio::test]
#[ignore]
async fn test_direct_path_on_unencrypted_dataset_fails() {
    let pool = TestPool::create().await.expect("Failed to create test pool");

    // Create an unencrypted dataset
    let dataset_name = format!("{}/unenc_direct", pool.name());
    let output = Command::new("pfexec")
        .args(["zfs", "create", &dataset_name])
        .output()
        .expect("Failed to run zfs create");
    assert!(output.status.success(), "Failed to create unencrypted dataset");

    let dataset = DatasetName::new(&dataset_name).unwrap();
    let key = EncryptionKey::from_bytes([0xFF; 32]);

    // Use the direct path (no properties) - should fail
    let result =
        change_key_with_properties::<[(&'static str, &str); 0], &str>(&dataset, &key, []).await;

    let err = result.expect_err("Direct path should fail on unencrypted dataset");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("unenc_direct"),
        "Error should contain dataset name: {}",
        err_msg
    );
}

/// Test changing key when the encryption key is currently unloaded.
///
/// ZFS requires the key to be loaded to change it. This verifies we get
/// a sensible error in this case.
#[tokio::test]
#[ignore]
async fn test_change_key_with_key_unloaded_fails() {
    let pool = TestPool::create().await.expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/key_unloaded", pool.name())).unwrap();

    let key1 = EncryptionKey::from_bytes([0x11; 32]);
    let key2 = EncryptionKey::from_bytes([0x22; 32]);

    // Create encrypted dataset
    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // Unload the key
    zfs_unload_key(&dataset).expect("Failed to unload key");

    // Try to change the key while it's unloaded - should fail
    let result =
        change_key_with_properties::<[(&'static str, &str); 0], &str>(&dataset, &key2, []).await;

    assert!(
        result.is_err(),
        "Changing key with key unloaded should fail"
    );

    // Reload original key to verify dataset is still intact
    zfs_load_key(&dataset, &key1).expect("Original key should still work");
}

// ============================================================================
// Property Value Edge Cases
// ============================================================================

/// Test that property values with special characters are preserved exactly.
///
/// Property values may contain spaces, equals signs, and other characters
/// that could be mishandled by shell escaping or Lua string handling.
#[tokio::test]
#[ignore]
async fn test_property_values_with_special_characters() {
    let pool = TestPool::create().await.expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/special_chars", pool.name())).unwrap();

    let key1 = EncryptionKey::from_bytes([0xAA; 32]);
    let key2 = EncryptionKey::from_bytes([0xBB; 32]);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // Test various special characters that might cause issues
    let test_values = [
        ("oxide:spaces", "value with spaces"),
        ("oxide:equals", "key=value"),
        ("oxide:colons", "time:12:30:45"),
        ("oxide:slashes", "path/to/something"),
        ("oxide:mixed", "a=b c:d/e"),
    ];

    change_key_with_properties(&dataset, &key2, test_values)
        .await
        .expect("Key change with special character values should succeed");

    // Verify all values preserved exactly
    for (name, expected) in test_values {
        let actual = zfs_get_property(&dataset, name).expect(&format!("Failed to get {}", name));
        assert_eq!(
            actual, expected,
            "Property {} value not preserved: expected '{}', got '{}'",
            name, expected, actual
        );
    }

    // Verify key was changed
    zfs_unload_key(&dataset).expect("Failed to unload key");
    zfs_load_key(&dataset, &key2).expect("New key should work");
}

// ============================================================================
// Partial Failure Tests (via direct channel program)
// ============================================================================

/// Test that partial property-set failure correctly rolls back previous properties.
///
/// This tests the Lua rollback logic path `rollback(i - 1)` which is triggered
/// when property N fails after properties 0..N-1 succeeded.
///
/// We use the library's actual Lua generation (via test_helpers) but inject
/// an invalid property name (`:bad` - empty namespace) that ZFS will reject.
/// This causes the second property set to fail, triggering rollback of the first.
#[tokio::test]
#[ignore]
async fn test_partial_property_set_failure_rollback() {
    let pool = TestPool::create().await.expect("Failed to create test pool");
    let dataset_name = format!("{}/partial_fail", pool.name());
    let dataset = DatasetName::new(&dataset_name).unwrap();

    let key1 = EncryptionKey::from_bytes([0x11; 32]);
    let key2_hex = "22".repeat(32); // 64 hex chars = 32 bytes

    // Create encrypted dataset
    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // Set an initial property value we can verify gets rolled back
    zfs_set_property(&dataset, "test:prop1", "original_value")
        .expect("Failed to set initial property");

    // Generate a Lua script using the library's actual template, but with
    // an invalid property injected. We use the native property "quota" with
    // an invalid value "notanumber" - ZFS rejects this with EINVAL.
    // This causes the second set_prop to fail, triggering rollback of the first.
    let script = zfs_atomic_rekey::test_helpers::generate_lua_script_unchecked(
        &dataset_name,
        &key2_hex,
        &[
            ("test:prop1", "new_value"),  // Valid user property - will succeed
            ("quota", "notanumber"),      // Native property with invalid value - ZFS rejects
        ],
    );

    // Execute the library's generated script
    let result = execute_channel_program(pool.name(), &script);

    // The channel program should complete (return a result), but indicate failure
    // because quota with invalid value is rejected by ZFS
    assert!(result.is_ok(), "Channel program should complete execution");
    let output = result.unwrap();
    assert!(
        output.contains("__zfs_op_error__"),
        "Should indicate error from invalid property: {}",
        output
    );
    assert!(
        output.contains("quota"),
        "Error message should mention the failing property: {}",
        output
    );

    // CRITICAL: Verify prop1 was rolled back to original value
    // This proves the rollback(i - 1) path works correctly
    let final_value = zfs_get_property(&dataset, "test:prop1").expect("Failed to get property");
    assert_eq!(
        final_value, "original_value",
        "Property must be rolled back after partial set_prop failure"
    );
}
