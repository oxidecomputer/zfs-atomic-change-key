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
    TEST_KEY_1, TEST_KEY_CONTRAST,
};
use zfs_atomic_change_key::{Dataset, Key};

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
    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    let dataset_name = format!("{}/single_property_rollback", pool.name());
    let dataset = Dataset::new(&dataset_name).unwrap();
    let key = Key::hex(TEST_KEY_CONTRAST);

    zfs_create_encrypted(&dataset, &key).expect("Failed to create encrypted dataset");
    zfs_set_property(&dataset, "oxide:epoch", "original_epoch_abc123")
        .expect("Failed to set initial property");

    let initial_value = zfs_get_property(&dataset, "oxide:epoch").expect("Failed to get property");
    assert_eq!(
        initial_value, "original_epoch_abc123",
        "Initial value should be set correctly"
    );

    // --- Action: Execute failing operation ---
    let script = zfs_atomic_change_key::test_helpers::generate_lua_script_unchecked(
        &dataset_name,
        INVALID_KEY_HEX,
        &[("oxide:epoch", "new_epoch_xyz789")],
    );

    let result = execute_channel_program(pool.name(), &script);
    assert!(result.is_ok(), "Channel program should complete execution");
    let output = result.unwrap();
    assert!(
        output.contains("__zfs_op_error__"),
        "Should indicate error: {}",
        output
    );

    // --- Verify: Property rolled back ---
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
    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    let dataset_name = format!("{}/multiple_property_rollback", pool.name());
    let dataset = Dataset::new(&dataset_name).unwrap();
    let key = Key::hex([0xBB; 32]);

    zfs_create_encrypted(&dataset, &key).expect("Failed to create encrypted dataset");
    zfs_set_property(&dataset, "oxide:epoch", "original_epoch_multi_111")
        .expect("Failed to set epoch");
    zfs_set_property(&dataset, "oxide:version", "original_version_multi_222")
        .expect("Failed to set version");

    assert_eq!(
        zfs_get_property(&dataset, "oxide:epoch").unwrap(),
        "original_epoch_multi_111"
    );
    assert_eq!(
        zfs_get_property(&dataset, "oxide:version").unwrap(),
        "original_version_multi_222"
    );

    // --- Action: Execute failing operation ---
    let script = zfs_atomic_change_key::test_helpers::generate_lua_script_unchecked(
        &dataset_name,
        INVALID_KEY_HEX,
        &[
            ("oxide:epoch", "new_epoch_multi_999"),
            ("oxide:version", "new_version_multi_888"),
        ],
    );

    let result = execute_channel_program(pool.name(), &script);
    assert!(result.is_ok(), "Channel program should complete execution");
    assert!(
        result.unwrap().contains("__zfs_op_error__"),
        "Should indicate error"
    );

    // --- Verify: Both properties rolled back ---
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
    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    let dataset_name = format!("{}/new_property_unset_rollback", pool.name());
    let dataset = Dataset::new(&dataset_name).unwrap();
    let key = Key::hex([0xCC; 32]);

    zfs_create_encrypted(&dataset, &key).expect("Failed to create encrypted dataset");

    let initial_value =
        zfs_get_property(&dataset, "oxide:new_prop").expect("Failed to get property");
    assert_eq!(
        initial_value, "-",
        "Property should not exist initially (ZFS returns '-' for unset user properties)"
    );

    // --- Action: Execute failing operation ---
    let script = zfs_atomic_change_key::test_helpers::generate_lua_script_unchecked(
        &dataset_name,
        INVALID_KEY_HEX,
        &[("oxide:new_prop", "should_be_rolled_back")],
    );

    let result = execute_channel_program(pool.name(), &script);
    assert!(result.is_ok(), "Channel program should complete execution");
    assert!(
        result.unwrap().contains("__zfs_op_error__"),
        "Should indicate error"
    );

    // --- Verify: Property unset (rolled back to "-") ---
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
    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    let dataset_name = format!("{}/mixed_existing_new_rollback", pool.name());
    let dataset = Dataset::new(&dataset_name).unwrap();
    let key = Key::hex([0xDD; 32]);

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

    // --- Action: Execute failing operation ---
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

    let result = execute_channel_program(pool.name(), &script);
    assert!(result.is_ok(), "Channel program should complete execution");
    assert!(
        result.unwrap().contains("__zfs_op_error__"),
        "Should indicate error"
    );

    // --- Verify: Existing properties restored ---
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

    // --- Verify: New properties removed ---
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
    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset_name = format!("{}/partial_property_failure", pool.name());
    let dataset = Dataset::new(&dataset_name).unwrap();

    let key1 = Key::hex(TEST_KEY_1);
    let key2_hex = "22".repeat(32); // 64 hex chars = 32 bytes

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");
    zfs_set_property(&dataset, "test:prop1", "original_value")
        .expect("Failed to set initial property");

    // --- Action: Execute operation where second property fails ---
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

    let result = execute_channel_program(pool.name(), &script);

    // --- Verify: Error message ---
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

    // --- Verify: First property rolled back ---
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

    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    let dataset_name = format!("{}/unencrypted_early_check", pool.name());
    let output = Command::new("pfexec")
        .args(["zfs", "create", &dataset_name])
        .output()
        .expect("Failed to run zfs create");
    assert!(output.status.success(), "Failed to create dataset");

    // --- Action ---
    let script = zfs_atomic_change_key::test_helpers::generate_lua_script_unchecked(
        &dataset_name,
        &"aa".repeat(32),
        &[("test:prop", "value")],
    );

    let result = execute_channel_program(pool.name(), &script);

    // --- Verify ---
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

    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    let parent_name = format!("{}/enc_parent", pool.name());
    let parent = Dataset::new(&parent_name).unwrap();
    let key = Key::hex(TEST_KEY_CONTRAST);
    zfs_create_encrypted(&parent, &key).expect("Failed to create encrypted parent");

    // Create a child that inherits encryption (NOT an encryption root)
    let child_name = format!("{}/enc_parent/child", pool.name());
    let output = Command::new("pfexec")
        .args(["zfs", "create", &child_name])
        .output()
        .expect("Failed to run zfs create");
    assert!(output.status.success(), "Failed to create child dataset");

    // --- Action ---
    let script = zfs_atomic_change_key::test_helpers::generate_lua_script_unchecked(
        &child_name,
        &"bb".repeat(32),
        &[("test:prop", "value")],
    );

    let result = execute_channel_program(pool.name(), &script);

    // --- Verify ---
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
    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    let dataset_name = format!("{}/key_not_loaded_early_check", pool.name());
    let dataset = Dataset::new(&dataset_name).unwrap();
    let key = Key::hex([0xCC; 32]);

    zfs_create_encrypted(&dataset, &key).expect("Failed to create encrypted dataset");
    common::zfs_unload_key(&dataset).expect("Failed to unload key");

    // --- Action ---
    let script = zfs_atomic_change_key::test_helpers::generate_lua_script_unchecked(
        &dataset_name,
        &"dd".repeat(32),
        &[("test:prop", "value")],
    );

    let result = execute_channel_program(pool.name(), &script);

    // --- Verify ---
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
