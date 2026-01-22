// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Rollback integration tests.
//!
//! These tests verify that when operations fail, properties are correctly
//! rolled back to their original state.
//!
//! To trigger late failures (at the `change_key` phase) that exercise rollback,
//! we use invalid key formats. The early validation checks catch common errors
//! (unencrypted, not encryption root, key not loaded), but invalid key format
//! is only detected inside `zfs.sync.change_key()`.
//!
//! Run with: `cargo test --test rollback -- --ignored`

mod common;

use common::{
    execute_channel_program, zfs_create_encrypted, zfs_get_property, zfs_set_property, TestPool,
};
use zfs_atomic_change_key::{DatasetName, EncryptionKey};

/// An invalid key that will cause `zfs.sync.change_key()` to fail.
/// This is too short (only 2 hex chars = 1 byte, need 64 hex chars = 32 bytes).
const INVALID_KEY_HEX: &str = "aa";

/// Test that when key change fails (invalid key format), properties are rolled back.
///
/// This simulates the scenario where properties are set successfully, but then
/// the key change operation fails. The rollback logic should restore the
/// original property values.
#[tokio::test]
#[ignore]
async fn test_key_change_failure_rolls_back_single_property() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    let dataset_name = format!("{}/rollback_test", pool.name());
    let dataset = DatasetName::new(&dataset_name).unwrap();
    let key = EncryptionKey::from_bytes([0xAA; 32]);

    // Create an encrypted dataset
    zfs_create_encrypted(&dataset, &key).expect("Failed to create encrypted dataset");

    // Set initial property with distinctive value
    zfs_set_property(&dataset, "oxide:epoch", "original_epoch_abc123")
        .expect("Failed to set initial property");

    // Verify initial value
    let initial_value = zfs_get_property(&dataset, "oxide:epoch").expect("Failed to get property");
    assert_eq!(
        initial_value, "original_epoch_abc123",
        "Initial value should be set correctly"
    );

    // Generate script with invalid key - this will fail at change_key phase
    let script = zfs_atomic_change_key::test_helpers::generate_lua_script_unchecked(
        &dataset_name,
        INVALID_KEY_HEX,
        &[("oxide:epoch", "new_epoch_xyz789")],
    );

    // Execute - should fail at change_key
    let result = execute_channel_program(pool.name(), &script);
    assert!(result.is_ok(), "Channel program should complete execution");
    let output = result.unwrap();
    assert!(
        output.contains("__zfs_op_error__"),
        "Should indicate error: {}",
        output
    );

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
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    let dataset_name = format!("{}/multi_rollback", pool.name());
    let dataset = DatasetName::new(&dataset_name).unwrap();
    let key = EncryptionKey::from_bytes([0xBB; 32]);

    // Create an encrypted dataset
    zfs_create_encrypted(&dataset, &key).expect("Failed to create encrypted dataset");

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

    // Generate script with invalid key
    let script = zfs_atomic_change_key::test_helpers::generate_lua_script_unchecked(
        &dataset_name,
        INVALID_KEY_HEX,
        &[
            ("oxide:epoch", "new_epoch_multi_999"),
            ("oxide:version", "new_version_multi_888"),
        ],
    );

    // Execute - should fail at change_key
    let result = execute_channel_program(pool.name(), &script);
    assert!(result.is_ok(), "Channel program should complete execution");
    assert!(
        result.unwrap().contains("__zfs_op_error__"),
        "Should indicate error"
    );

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
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    let dataset_name = format!("{}/new_prop_rollback", pool.name());
    let dataset = DatasetName::new(&dataset_name).unwrap();
    let key = EncryptionKey::from_bytes([0xCC; 32]);

    // Create an encrypted dataset
    zfs_create_encrypted(&dataset, &key).expect("Failed to create encrypted dataset");

    // Verify the property does NOT exist (should be "-" for user properties)
    let initial_value =
        zfs_get_property(&dataset, "oxide:new_prop").expect("Failed to get property");
    assert_eq!(
        initial_value, "-",
        "Property should not exist initially (ZFS returns '-' for unset user properties)"
    );

    // Generate script with invalid key
    let script = zfs_atomic_change_key::test_helpers::generate_lua_script_unchecked(
        &dataset_name,
        INVALID_KEY_HEX,
        &[("oxide:new_prop", "should_be_rolled_back")],
    );

    // Execute - should fail at change_key
    let result = execute_channel_program(pool.name(), &script);
    assert!(result.is_ok(), "Channel program should complete execution");
    assert!(
        result.unwrap().contains("__zfs_op_error__"),
        "Should indicate error"
    );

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
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    let dataset_name = format!("{}/mixed_rollback", pool.name());
    let dataset = DatasetName::new(&dataset_name).unwrap();
    let key = EncryptionKey::from_bytes([0xDD; 32]);

    // Create an encrypted dataset
    zfs_create_encrypted(&dataset, &key).expect("Failed to create encrypted dataset");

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
    assert_eq!(
        zfs_get_property(&dataset, "oxide:existing1").unwrap(),
        "original_value_1"
    );
    assert_eq!(
        zfs_get_property(&dataset, "oxide:existing2").unwrap(),
        "original_value_2"
    );
    assert_eq!(zfs_get_property(&dataset, "oxide:new1").unwrap(), "-");
    assert_eq!(zfs_get_property(&dataset, "oxide:new2").unwrap(), "-");

    // Generate script with invalid key
    let script = zfs_atomic_change_key::test_helpers::generate_lua_script_unchecked(
        &dataset_name,
        INVALID_KEY_HEX,
        &[
            ("oxide:existing1", "changed_value_1"), // Was set -> restore
            ("oxide:new1", "brand_new_value_1"),    // Was unset -> inherit
            ("oxide:existing2", "changed_value_2"), // Was set -> restore
            ("oxide:new2", "brand_new_value_2"),    // Was unset -> inherit
        ],
    );

    // Execute - should fail at change_key
    let result = execute_channel_program(pool.name(), &script);
    assert!(result.is_ok(), "Channel program should complete execution");
    assert!(
        result.unwrap().contains("__zfs_op_error__"),
        "Should indicate error"
    );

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

/// Test that partial property-set failure correctly rolls back previous properties.
///
/// This tests the Lua rollback logic path `rollback(i - 1)` which is triggered
/// when property N fails after properties 0..N-1 succeeded.
///
/// We use the library's actual Lua generation (via test_helpers) but inject
/// an invalid native property that ZFS will reject. This causes the second
/// property set to fail, triggering rollback of the first.
#[tokio::test]
#[ignore]
async fn test_partial_property_set_failure_rollback() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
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
    let script = zfs_atomic_change_key::test_helpers::generate_lua_script_unchecked(
        &dataset_name,
        &key2_hex,
        &[
            ("test:prop1", "new_value"), // Valid user property - will succeed
            ("quota", "notanumber"),     // Native property with invalid value - ZFS rejects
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

/// Test that early validation catches unencrypted datasets.
#[tokio::test]
#[ignore]
async fn test_early_check_unencrypted_dataset() {
    use std::process::Command;

    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    // Create an UNENCRYPTED dataset
    let dataset_name = format!("{}/unencrypted", pool.name());
    let output = Command::new("pfexec")
        .args(["zfs", "create", &dataset_name])
        .output()
        .expect("Failed to run zfs create");
    assert!(output.status.success(), "Failed to create dataset");

    // Try to run the channel program - should fail early
    let script = zfs_atomic_change_key::test_helpers::generate_lua_script_unchecked(
        &dataset_name,
        &"aa".repeat(32),
        &[("test:prop", "value")],
    );

    let result = execute_channel_program(pool.name(), &script);
    assert!(result.is_ok(), "Channel program should complete");
    let output = result.unwrap();
    assert!(
        output.contains("__zfs_op_error__"),
        "Should indicate error: {}",
        output
    );
    assert!(
        output.contains("not ready for key change"),
        "Error should mention 'not ready for key change': {}",
        output
    );
}

/// Test that early validation catches non-encryption-root datasets.
#[tokio::test]
#[ignore]
async fn test_early_check_non_encryption_root() {
    use std::process::Command;

    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    // Create an encrypted parent
    let parent_name = format!("{}/enc_parent", pool.name());
    let parent = DatasetName::new(&parent_name).unwrap();
    let key = EncryptionKey::from_bytes([0xAA; 32]);
    zfs_create_encrypted(&parent, &key).expect("Failed to create encrypted parent");

    // Create a child that inherits encryption (NOT an encryption root)
    let child_name = format!("{}/enc_parent/child", pool.name());
    let output = Command::new("pfexec")
        .args(["zfs", "create", &child_name])
        .output()
        .expect("Failed to run zfs create");
    assert!(output.status.success(), "Failed to create child dataset");

    // Try to run the channel program on the child - should fail early
    let script = zfs_atomic_change_key::test_helpers::generate_lua_script_unchecked(
        &child_name,
        &"bb".repeat(32),
        &[("test:prop", "value")],
    );

    let result = execute_channel_program(pool.name(), &script);
    assert!(result.is_ok(), "Channel program should complete");
    let output = result.unwrap();
    assert!(
        output.contains("__zfs_op_error__"),
        "Should indicate error: {}",
        output
    );
    assert!(
        output.contains("not ready for key change"),
        "Error should mention 'not ready for key change': {}",
        output
    );
}

/// Test that early validation catches key-not-loaded condition.
#[tokio::test]
#[ignore]
async fn test_early_check_key_not_loaded() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    let dataset_name = format!("{}/key_unloaded", pool.name());
    let dataset = DatasetName::new(&dataset_name).unwrap();
    let key = EncryptionKey::from_bytes([0xCC; 32]);

    // Create an encrypted dataset
    zfs_create_encrypted(&dataset, &key).expect("Failed to create encrypted dataset");

    // Unload the key
    common::zfs_unload_key(&dataset).expect("Failed to unload key");

    // Try to run the channel program - should fail early
    let script = zfs_atomic_change_key::test_helpers::generate_lua_script_unchecked(
        &dataset_name,
        &"dd".repeat(32),
        &[("test:prop", "value")],
    );

    let result = execute_channel_program(pool.name(), &script);
    assert!(result.is_ok(), "Channel program should complete");
    let output = result.unwrap();
    assert!(
        output.contains("__zfs_op_error__"),
        "Should indicate error: {}",
        output
    );
    assert!(
        output.contains("not ready for key change"),
        "Error should mention 'not ready for key change': {}",
        output
    );
}
