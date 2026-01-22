// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Tests for property inheritance preservation during rollback.
//!
//! This tests a specific edge case: when a dataset inherits a property from
//! a parent, and a key change operation fails triggering rollback, the property
//! should remain inherited (not become locally set with the inherited value).
//!
//! Run with: `cargo test --test inherited_property_rollback -- --ignored`

mod common;

use std::process::Command;

use common::{execute_channel_program, zfs_create_encrypted, TestPool};
use zfs_atomic_change_key::{DatasetName, EncryptionKey};

/// Helper to get both value and source of a property.
///
/// Returns (value, source) where source is:
/// - "local" if property is set on this dataset
/// - "inherited from <parent>" if inherited
/// - "-" if property is unset/default
fn zfs_get_property_with_source(dataset: &DatasetName, name: &str) -> Result<(String, String), String> {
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

/// Helper to set a property on a dataset using zfs set.
fn zfs_set_property(dataset: &DatasetName, name: &str, value: &str) -> Result<(), String> {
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

/// Test that rollback preserves property inheritance.
///
/// This tests the edge case where:
/// 1. Parent dataset has a user property set locally
/// 2. Child dataset inherits that property
/// 3. Key change operation on child fails, triggering rollback
/// 4. After rollback, child's property should still be INHERITED, not local
///
/// BUG: The current implementation will break inheritance by explicitly
/// setting the property on the child with the inherited value.
#[tokio::test]
#[ignore]
async fn test_rollback_preserves_inherited_property() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    // Create parent encrypted dataset
    let parent_name = format!("{}/parent", pool.name());
    let parent = DatasetName::new(&parent_name).unwrap();
    let key1 = EncryptionKey::from_bytes([0x11; 32]);
    zfs_create_encrypted(&parent, &key1).expect("Failed to create parent dataset");

    // Set a property on the parent - children will inherit this
    zfs_set_property(&parent, "oxide:inherited_prop", "parent_value")
        .expect("Failed to set property on parent");

    // Verify parent has the property locally
    let (parent_value, parent_source) =
        zfs_get_property_with_source(&parent, "oxide:inherited_prop")
            .expect("Failed to get parent property");
    assert_eq!(parent_value, "parent_value");
    assert_eq!(parent_source, "local", "Parent property should be local");

    // Create child encrypted dataset - it will inherit the property
    let child_name = format!("{}/parent/child", pool.name());
    let child = DatasetName::new(&child_name).unwrap();
    let child_key = EncryptionKey::from_bytes([0x22; 32]);
    zfs_create_encrypted(&child, &child_key).expect("Failed to create child dataset");

    // Verify child inherits the property (not local!)
    let (child_value, child_source) =
        zfs_get_property_with_source(&child, "oxide:inherited_prop")
            .expect("Failed to get child property");
    assert_eq!(
        child_value, "parent_value",
        "Child should see inherited value"
    );
    assert!(
        child_source.starts_with("inherited from"),
        "Child property should be inherited, but got source: {}",
        child_source
    );

    println!("=== BEFORE ROLLBACK ===");
    println!(
        "Child oxide:inherited_prop = '{}' (source: {})",
        child_value, child_source
    );

    // Now attempt a key change on the child that will FAIL
    // We use an invalid key format (too short) to trigger failure at change_key phase
    // AFTER the properties have been set, exercising the rollback path
    let invalid_key_hex = "aa"; // Too short - will fail at change_key
    let script = zfs_atomic_change_key::test_helpers::generate_lua_script_unchecked(
        &child_name,
        invalid_key_hex,
        &[
            // This property is inherited - the bug would turn it local on rollback
            ("oxide:inherited_prop", "new_value_that_will_be_rolled_back"),
        ],
    );

    // Execute the channel program - it should fail
    let result = execute_channel_program(pool.name(), &script);
    assert!(result.is_ok(), "Channel program should complete execution");
    let output = result.unwrap();
    assert!(
        output.contains("__zfs_op_error__"),
        "Should indicate error: {}",
        output
    );

    // === CRITICAL CHECK ===
    // After rollback, the property should STILL BE INHERITED, not local!
    let (final_value, final_source) =
        zfs_get_property_with_source(&child, "oxide:inherited_prop")
            .expect("Failed to get child property after rollback");

    println!("=== AFTER ROLLBACK ===");
    println!(
        "Child oxide:inherited_prop = '{}' (source: {})",
        final_value, final_source
    );

    // The value should still be the parent's value
    assert_eq!(
        final_value, "parent_value",
        "Value should still be the inherited value after rollback"
    );

    // THE BUG: The source will be "local" instead of "inherited from ..."
    // because the rollback does zfs.sync.set_prop() with the inherited value
    // instead of zfs.sync.inherit()
    assert!(
        final_source.starts_with("inherited from"),
        "BUG: Property inheritance was broken by rollback!\n\
         Expected: inherited from {}\n\
         Got: {}\n\
         The rollback incorrectly set the property locally instead of preserving inheritance.",
        parent_name,
        final_source
    );
}

/// Test that rollback correctly distinguishes between:
/// - Properties that were unset (should use inherit)
/// - Properties that were inherited (should use inherit)
/// - Properties that were locally set (should restore value)
///
/// This is the comprehensive test for the three rollback scenarios.
#[tokio::test]
#[ignore]
async fn test_rollback_handles_all_property_sources_correctly() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    // Create parent with a property
    let parent_name = format!("{}/parent2", pool.name());
    let parent = DatasetName::new(&parent_name).unwrap();
    let parent_key = EncryptionKey::from_bytes([0xAA; 32]);
    zfs_create_encrypted(&parent, &parent_key).expect("Failed to create parent");
    zfs_set_property(&parent, "oxide:from_parent", "inherited_value")
        .expect("Failed to set parent property");

    // Create child
    let child_name = format!("{}/parent2/child2", pool.name());
    let child = DatasetName::new(&child_name).unwrap();
    let child_key = EncryptionKey::from_bytes([0xBB; 32]);
    zfs_create_encrypted(&child, &child_key).expect("Failed to create child");

    // Set a LOCAL property on the child
    zfs_set_property(&child, "oxide:local_prop", "local_value")
        .expect("Failed to set local property");

    // Verify initial state:
    // - oxide:from_parent is INHERITED
    // - oxide:local_prop is LOCAL
    // - oxide:unset_prop is UNSET (-)
    let (_, inherited_source) = zfs_get_property_with_source(&child, "oxide:from_parent")
        .expect("Failed to get inherited prop");
    let (_, local_source) =
        zfs_get_property_with_source(&child, "oxide:local_prop").expect("Failed to get local prop");
    let (unset_value, _) =
        zfs_get_property_with_source(&child, "oxide:unset_prop").expect("Failed to get unset prop");

    assert!(
        inherited_source.starts_with("inherited"),
        "oxide:from_parent should be inherited"
    );
    assert_eq!(local_source, "local", "oxide:local_prop should be local");
    assert_eq!(unset_value, "-", "oxide:unset_prop should be unset");

    println!("=== INITIAL STATE ===");
    println!("oxide:from_parent - source: {}", inherited_source);
    println!("oxide:local_prop - source: {}", local_source);
    println!("oxide:unset_prop - value: {}", unset_value);

    // Attempt operation that will fail and trigger rollback
    // Use invalid key format to trigger failure at change_key phase
    let invalid_key_hex = "bb"; // Too short - will fail at change_key
    let script = zfs_atomic_change_key::test_helpers::generate_lua_script_unchecked(
        &child_name,
        invalid_key_hex,
        &[
            ("oxide:from_parent", "new_inherited"), // Was inherited
            ("oxide:local_prop", "new_local"),      // Was local
            ("oxide:unset_prop", "new_unset"),      // Was unset
        ],
    );

    let result = execute_channel_program(pool.name(), &script);
    assert!(
        result.is_ok() && result.unwrap().contains("__zfs_op_error__"),
        "Operation should fail"
    );

    // Check final state after rollback
    let (final_inherited_value, final_inherited_source) =
        zfs_get_property_with_source(&child, "oxide:from_parent")
            .expect("Failed to get inherited prop after rollback");
    let (final_local_value, final_local_source) =
        zfs_get_property_with_source(&child, "oxide:local_prop")
            .expect("Failed to get local prop after rollback");
    let (final_unset_value, final_unset_source) =
        zfs_get_property_with_source(&child, "oxide:unset_prop")
            .expect("Failed to get unset prop after rollback");

    println!("=== AFTER ROLLBACK ===");
    println!(
        "oxide:from_parent - value: {}, source: {}",
        final_inherited_value, final_inherited_source
    );
    println!(
        "oxide:local_prop - value: {}, source: {}",
        final_local_value, final_local_source
    );
    println!(
        "oxide:unset_prop - value: {}, source: {}",
        final_unset_value, final_unset_source
    );

    // Verify rollback handled each case correctly:

    // 1. Inherited property should STILL be inherited (not local!)
    assert_eq!(
        final_inherited_value, "inherited_value",
        "Inherited value should be restored"
    );
    assert!(
        final_inherited_source.starts_with("inherited"),
        "BUG: Inherited property became local after rollback! Source: {}",
        final_inherited_source
    );

    // 2. Local property should be restored to local value
    assert_eq!(
        final_local_value, "local_value",
        "Local value should be restored"
    );
    assert_eq!(
        final_local_source, "local",
        "Local property should remain local"
    );

    // 3. Unset property should remain unset
    assert_eq!(
        final_unset_value, "-",
        "Unset property should remain unset"
    );
}

/// Verify that zfs.get_prop in channel programs returns the source correctly.
///
/// This diagnostic test helps us understand what values zfs.get_prop returns
/// for inherited vs local properties.
#[tokio::test]
#[ignore]
async fn test_channel_program_get_prop_returns_source() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    // Create parent with property
    let parent_name = format!("{}/diag_parent", pool.name());
    let parent = DatasetName::new(&parent_name).unwrap();
    let parent_key = EncryptionKey::from_bytes([0x11; 32]);
    zfs_create_encrypted(&parent, &parent_key).expect("Failed to create parent");
    zfs_set_property(&parent, "oxide:test", "parent_set_this").expect("Failed to set property");

    // Create child (inherits property)
    let child_name = format!("{}/diag_parent/diag_child", pool.name());
    let child = DatasetName::new(&child_name).unwrap();
    let child_key = EncryptionKey::from_bytes([0x22; 32]);
    zfs_create_encrypted(&child, &child_key).expect("Failed to create child");

    // Set a local property on child
    zfs_set_property(&child, "oxide:local", "child_set_this").expect("Failed to set local prop");

    // Run a diagnostic channel program to check what zfs.get_prop returns
    let script = format!(
        r#"
        local dataset = "{child}"
        local parent = "{parent}"

        -- Get the inherited property
        local inherited_val, inherited_source = zfs.get_prop(dataset, "oxide:test")

        -- Get the local property
        local local_val, local_source = zfs.get_prop(dataset, "oxide:local")

        -- Get an unset property
        local unset_val, unset_source = zfs.get_prop(dataset, "oxide:nonexistent")

        return {{
            inherited_value = inherited_val,
            inherited_source = inherited_source or "nil",
            local_value = local_val,
            local_source = local_source or "nil",
            unset_value = unset_val or "nil",
            unset_source = unset_source or "nil",
            dataset = dataset,
            parent = parent
        }}
        "#,
        child = child_name,
        parent = parent_name
    );

    let result = execute_channel_program(pool.name(), &script).expect("Channel program failed");
    println!("=== CHANNEL PROGRAM OUTPUT ===");
    println!("{}", result);

    // The output should show us:
    // - For inherited property: value = "parent_set_this", source = parent dataset name (or nil?)
    // - For local property: value = "child_set_this", source = child dataset name
    // - For unset property: value = nil, source = nil
}

/// Test that rollback restores inheritance even when property was set to same value.
///
/// This tests a subtle edge case:
/// 1. Child inherits property with value "X" from parent
/// 2. Operation sets property to "X" (same value) - this makes it local
/// 3. Operation fails, triggering rollback
/// 4. After rollback, property should be INHERITED again (not local)
///
/// This verifies that the rollback logic tracks the original *source* (inherited)
/// rather than just the value, and correctly uses inherit() to restore it.
#[tokio::test]
#[ignore]
async fn test_rollback_restores_inheritance_even_when_set_to_same_value() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    // Create parent encrypted dataset with a property
    let parent_name = format!("{}/same_val_parent", pool.name());
    let parent = DatasetName::new(&parent_name).unwrap();
    let parent_key = EncryptionKey::from_bytes([0x55; 32]);
    zfs_create_encrypted(&parent, &parent_key).expect("Failed to create parent dataset");

    // Set a property on the parent
    zfs_set_property(&parent, "oxide:same_value_rollback", "inherited_value")
        .expect("Failed to set property on parent");

    // Create child encrypted dataset - it will inherit the property
    let child_name = format!("{}/same_val_parent/same_val_child", pool.name());
    let child = DatasetName::new(&child_name).unwrap();
    let child_key = EncryptionKey::from_bytes([0x66; 32]);
    zfs_create_encrypted(&child, &child_key).expect("Failed to create child dataset");

    // Verify child inherits the property initially
    let (initial_value, initial_source) =
        zfs_get_property_with_source(&child, "oxide:same_value_rollback")
            .expect("Failed to get child property");
    assert_eq!(initial_value, "inherited_value");
    assert!(
        initial_source.starts_with("inherited from"),
        "Child property should be inherited initially, got source: {}",
        initial_source
    );

    println!("=== BEFORE FAILED OPERATION ===");
    println!(
        "Child oxide:same_value_rollback = '{}' (source: {})",
        initial_value, initial_source
    );

    // Attempt a key change that will FAIL, setting the property to the SAME value
    let invalid_key_hex = "aa"; // Too short - will fail at change_key
    let script = zfs_atomic_change_key::test_helpers::generate_lua_script_unchecked(
        &child_name,
        invalid_key_hex,
        &[
            // Set to the SAME value it already has via inheritance
            ("oxide:same_value_rollback", "inherited_value"),
        ],
    );

    // Execute the channel program - should fail and trigger rollback
    let result = execute_channel_program(pool.name(), &script);
    assert!(result.is_ok(), "Channel program should complete execution");
    let output = result.unwrap();
    assert!(
        output.contains("__zfs_op_error__"),
        "Operation should fail: {}",
        output
    );

    // After rollback, the property should be INHERITED again (not local)
    let (final_value, final_source) =
        zfs_get_property_with_source(&child, "oxide:same_value_rollback")
            .expect("Failed to get child property after rollback");

    println!("=== AFTER ROLLBACK ===");
    println!(
        "Child oxide:same_value_rollback = '{}' (source: {})",
        final_value, final_source
    );

    // The value should still be the same
    assert_eq!(
        final_value, "inherited_value",
        "Value should still be 'inherited_value'"
    );

    // The property should be INHERITED, not local
    // This verifies rollback tracks source, not just value
    assert!(
        final_source.starts_with("inherited from"),
        "Property should be inherited after rollback (not local), \
         even though it was set to the same value before rollback. Got source: {}",
        final_source
    );
}

/// Test that setting a property to its inherited value makes it local.
///
/// This verifies the expected ZFS behavior: when you explicitly set a property
/// (via zfs.sync.set_prop) to the same value it already has through inheritance,
/// the property becomes locally set rather than remaining inherited.
///
/// This is NOT a bug - it's expected behavior. The test documents this semantic
/// so we understand that our atomic operation will "localize" inherited properties
/// even when setting them to the same value.
#[tokio::test]
#[ignore]
async fn test_setting_inherited_value_makes_property_local() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    // Create parent encrypted dataset with a property
    let parent_name = format!("{}/local_parent", pool.name());
    let parent = DatasetName::new(&parent_name).unwrap();
    let parent_key = EncryptionKey::from_bytes([0x33; 32]);
    zfs_create_encrypted(&parent, &parent_key).expect("Failed to create parent dataset");

    // Set a property on the parent
    zfs_set_property(&parent, "oxide:same_value_test", "the_value")
        .expect("Failed to set property on parent");

    // Create child encrypted dataset - it will inherit the property
    let child_name = format!("{}/local_parent/local_child", pool.name());
    let child = DatasetName::new(&child_name).unwrap();
    let child_key = EncryptionKey::from_bytes([0x44; 32]);
    zfs_create_encrypted(&child, &child_key).expect("Failed to create child dataset");

    // Verify child inherits the property initially
    let (initial_value, initial_source) =
        zfs_get_property_with_source(&child, "oxide:same_value_test")
            .expect("Failed to get child property");
    assert_eq!(initial_value, "the_value", "Child should see inherited value");
    assert!(
        initial_source.starts_with("inherited from"),
        "Child property should be inherited initially, got source: {}",
        initial_source
    );

    println!("=== BEFORE KEY CHANGE ===");
    println!(
        "Child oxide:same_value_test = '{}' (source: {})",
        initial_value, initial_source
    );

    // Now perform a SUCCESSFUL key change that sets the property to the SAME value
    let new_key_hex = "55".repeat(32); // Valid 32-byte key
    let script = zfs_atomic_change_key::test_helpers::generate_lua_script_unchecked(
        &child_name,
        &new_key_hex,
        &[
            // Set to the SAME value it already has via inheritance
            ("oxide:same_value_test", "the_value"),
        ],
    );

    // Execute the channel program - should succeed
    let result = execute_channel_program(pool.name(), &script);
    assert!(result.is_ok(), "Channel program should complete execution");
    let output = result.unwrap();
    assert!(
        output.contains("__zfs_op_success__"),
        "Operation should succeed: {}",
        output
    );

    // After successful operation, the property should now be LOCAL (not inherited)
    // even though the value is the same
    let (final_value, final_source) =
        zfs_get_property_with_source(&child, "oxide:same_value_test")
            .expect("Failed to get child property after key change");

    println!("=== AFTER KEY CHANGE ===");
    println!(
        "Child oxide:same_value_test = '{}' (source: {})",
        final_value, final_source
    );

    // The value should be the same
    assert_eq!(
        final_value, "the_value",
        "Value should still be 'the_value'"
    );

    // But now it should be LOCAL, not inherited
    // This is expected ZFS behavior: set_prop always creates a local property
    assert_eq!(
        final_source, "local",
        "Property should now be local (not inherited) after being explicitly set, \
         even though it was set to the same value. Got source: {}",
        final_source
    );
}
