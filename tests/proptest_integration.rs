// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Property-based integration tests with real ZFS operations.
//!
//! These tests use proptest to fuzz `with_properties` against
//! actual ZFS datasets. Each test iteration creates a fresh pool and
//! dataset, performs operations with randomly generated inputs, and
//! cleans up via TestPool's Drop implementation.
//!
//! Run with: `cargo test --test proptest_integration -- --ignored`
//!
//! Note: These tests are slow (~1s per iteration) due to real ZFS operations.
//! The default configuration runs 10 iterations, which takes about 10-15 seconds.

mod common;

use common::{zfs_create_encrypted, zfs_get_property, zfs_load_key, zfs_unload_key, TestPool};
use proptest::prelude::*;
use std::process::Command;
use tokio::runtime::Runtime;
use zfs_atomic_change_key::{with_properties, ChangeKeyOptions, DatasetName, KeyMaterial};

/// Create a tokio runtime for running async code in proptest.
fn runtime() -> Runtime {
    Runtime::new().expect("Failed to create tokio runtime")
}

/// Helper to set a property via zfs command (for setup in rollback tests).
fn set_property_cmd(dataset: &str, name: &str, value: &str) {
    let output = Command::new("pfexec")
        .args(["zfs", "set", &format!("{}={}", name, value), dataset])
        .output()
        .expect("Failed to run zfs set");
    assert!(output.status.success(), "zfs set failed: {:?}", output);
}

/// Helper to get a property via zfs command.
fn get_property_cmd(dataset: &str, name: &str) -> String {
    let output = Command::new("pfexec")
        .args(["zfs", "get", "-H", "-o", "value", name, dataset])
        .output()
        .expect("Failed to run zfs get");
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

// Configure proptest for expensive integration tests:
// - Fewer cases (real ZFS operations are slow)
// - Disable persistence (tests are non-deterministic due to timing)
proptest! {
    #![proptest_config(ProptestConfig {
        cases: 10,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    /// Fuzz key rotation with random valid encryption keys.
    ///
    /// This verifies that:
    /// 1. Any valid 32-byte key can be used as the new encryption key
    /// 2. The key change actually works (old key rejected, new key accepted)
    /// 3. No panics or crashes occur with arbitrary valid keys
    #[test]
    #[ignore]
    fn fuzz_key_rotation_with_random_keys(
        initial_key_bytes in prop::array::uniform32(any::<u8>()),
        new_key_bytes in prop::array::uniform32(any::<u8>()),
    ) {
        // Skip if keys are identical (not a useful test case)
        prop_assume!(initial_key_bytes != new_key_bytes);

        runtime().block_on(async {
            let pool = TestPool::create().await.expect("Failed to create pool");
            let dataset = DatasetName::new(&format!("{}/fuzz_key", pool.name())).unwrap();

            // Create encrypted dataset with initial key
            let initial_key = KeyMaterial::hex(initial_key_bytes);
            zfs_create_encrypted(&dataset, &initial_key)
                .expect("Failed to create encrypted dataset");

            // Change to new key (no properties)
            let new_key = KeyMaterial::hex(new_key_bytes);
            let options = ChangeKeyOptions::new(new_key).build().unwrap();
            let no_props: [(&'static str, &str); 0] = [];
            with_properties(&dataset, &options, no_props)
                .await
                .expect("Key rotation should succeed");

            // Verify: unload, old key fails, new key works
            zfs_unload_key(&dataset).expect("Failed to unload key");
            let initial_key_for_test = KeyMaterial::hex(initial_key_bytes);
            prop_assert!(
                zfs_load_key(&dataset, &initial_key_for_test).is_err(),
                "Old key should be rejected"
            );
            let new_key_for_load = KeyMaterial::hex(new_key_bytes);
            zfs_load_key(&dataset, &new_key_for_load).expect("New key should work");

            Ok(())
        })?;
    }

    /// Fuzz key rotation with random property values.
    ///
    /// This verifies that property values containing various allowed characters
    /// (spaces, equals, colons, slashes) are correctly preserved through the
    /// channel program.
    ///
    /// Note: ZFS strips leading/trailing whitespace from property values, so we
    /// generate values that start and end with non-whitespace characters.
    #[test]
    #[ignore]
    fn fuzz_key_rotation_with_random_property_values(
        key_bytes in prop::array::uniform32(any::<u8>()),
        // Property values: start/end with alphanumeric (ZFS strips leading/trailing whitespace)
        // Middle can contain spaces, equals, colons, slashes, dots, dashes
        value1 in "[a-zA-Z0-9][a-zA-Z0-9 =:/.\\-]{0,48}[a-zA-Z0-9]",
        value2 in "[a-zA-Z0-9][a-zA-Z0-9 =:/.\\-]{0,48}[a-zA-Z0-9]",
    ) {
        runtime().block_on(async {
            let pool = TestPool::create().await.expect("Failed to create pool");
            let dataset = DatasetName::new(&format!("{}/fuzz_props", pool.name())).unwrap();

            let initial_key = KeyMaterial::hex([0x00; 32]);
            zfs_create_encrypted(&dataset, &initial_key)
                .expect("Failed to create encrypted dataset");

            // Change key with random property values
            let new_key = KeyMaterial::hex(key_bytes);
            let options = ChangeKeyOptions::new(new_key).build().unwrap();
            with_properties(&dataset, &options, [
                ("test:prop1", value1.as_str()),
                ("test:prop2", value2.as_str()),
            ])
            .await
            .expect("Key rotation with properties should succeed");

            // Verify properties are set exactly
            let actual1 = zfs_get_property(&dataset, "test:prop1")
                .expect("Failed to get prop1");
            let actual2 = zfs_get_property(&dataset, "test:prop2")
                .expect("Failed to get prop2");

            prop_assert_eq!(
                actual1, value1,
                "Property value must be preserved exactly"
            );
            prop_assert_eq!(
                actual2, value2,
                "Property value must be preserved exactly"
            );

            // Verify key was changed
            zfs_unload_key(&dataset).expect("Failed to unload key");
            let new_key_for_load = KeyMaterial::hex(key_bytes);
            zfs_load_key(&dataset, &new_key_for_load).expect("New key should work");

            Ok(())
        })?;
    }

    /// Fuzz with varying numbers of properties (0 to 5).
    ///
    /// This tests the edge cases of:
    /// - No properties (direct path)
    /// - One property
    /// - Multiple properties
    #[test]
    #[ignore]
    fn fuzz_key_rotation_with_varying_property_count(
        key_bytes in prop::array::uniform32(any::<u8>()),
        prop_count in 0usize..=5,
    ) {
        // Static property names (required by API for security)
        const PROP_NAMES: [&str; 5] = [
            "test:prop0",
            "test:prop1",
            "test:prop2",
            "test:prop3",
            "test:prop4",
        ];

        runtime().block_on(async {
            let pool = TestPool::create().await.expect("Failed to create pool");
            let dataset = DatasetName::new(&format!("{}/fuzz_count", pool.name())).unwrap();

            let initial_key = KeyMaterial::hex([0xFF; 32]);
            zfs_create_encrypted(&dataset, &initial_key)
                .expect("Failed to create encrypted dataset");

            // Generate property values for the requested count
            let values: Vec<String> = (0..prop_count)
                .map(|i| format!("value{}", i))
                .collect();

            // Build property list with static names and dynamic values
            let properties: Vec<(&'static str, &str)> = PROP_NAMES[..prop_count]
                .iter()
                .zip(values.iter())
                .map(|(name, value)| (*name, value.as_str()))
                .collect();

            // Change key with generated properties
            let new_key = KeyMaterial::hex(key_bytes);
            let options = ChangeKeyOptions::new(new_key).build().unwrap();
            with_properties(&dataset, &options, properties.clone())
                .await
                .expect("Key rotation should succeed");

            // Verify all properties are set
            for (name, expected) in &properties {
                let actual = zfs_get_property(&dataset, name)
                    .expect(&format!("Failed to get {}", name));
                prop_assert_eq!(
                    &actual, expected,
                    "Property {} must match", name
                );
            }

            // Verify key was changed
            zfs_unload_key(&dataset).expect("Failed to unload key");
            let new_key_for_load = KeyMaterial::hex(key_bytes);
            zfs_load_key(&dataset, &new_key_for_load).expect("New key should work");

            Ok(())
        })?;
    }

    /// Fuzz consecutive key rotations.
    ///
    /// This verifies that multiple sequential key changes work correctly,
    /// simulating a dataset that undergoes many key rotations over time.
    #[test]
    #[ignore]
    fn fuzz_consecutive_key_rotations(
        key1_bytes in prop::array::uniform32(any::<u8>()),
        key2_bytes in prop::array::uniform32(any::<u8>()),
        key3_bytes in prop::array::uniform32(any::<u8>()),
    ) {
        // Ensure all keys are different
        prop_assume!(key1_bytes != key2_bytes);
        prop_assume!(key2_bytes != key3_bytes);
        prop_assume!(key1_bytes != key3_bytes);

        runtime().block_on(async {
            let pool = TestPool::create().await.expect("Failed to create pool");
            let dataset = DatasetName::new(&format!("{}/fuzz_consec", pool.name())).unwrap();

            let initial_key = KeyMaterial::hex([0x00; 32]);
            zfs_create_encrypted(&dataset, &initial_key)
                .expect("Failed to create encrypted dataset");

            // First rotation
            let key1 = KeyMaterial::hex(key1_bytes);
            let options1 = ChangeKeyOptions::new(key1).build().unwrap();
            with_properties(&dataset, &options1, [("test:epoch", "1")])
                .await
                .expect("First rotation should succeed");

            // Second rotation
            let key2 = KeyMaterial::hex(key2_bytes);
            let options2 = ChangeKeyOptions::new(key2).build().unwrap();
            with_properties(&dataset, &options2, [("test:epoch", "2")])
                .await
                .expect("Second rotation should succeed");

            // Third rotation
            let key3 = KeyMaterial::hex(key3_bytes);
            let options3 = ChangeKeyOptions::new(key3).build().unwrap();
            with_properties(&dataset, &options3, [("test:epoch", "3")])
                .await
                .expect("Third rotation should succeed");

            // Only the final key should work
            zfs_unload_key(&dataset).expect("Failed to unload key");

            let initial_key_test = KeyMaterial::hex([0x00; 32]);
            prop_assert!(
                zfs_load_key(&dataset, &initial_key_test).is_err(),
                "Initial key should not work"
            );
            let key1_test = KeyMaterial::hex(key1_bytes);
            prop_assert!(
                zfs_load_key(&dataset, &key1_test).is_err(),
                "Key1 should not work"
            );
            let key2_test = KeyMaterial::hex(key2_bytes);
            prop_assert!(
                zfs_load_key(&dataset, &key2_test).is_err(),
                "Key2 should not work"
            );
            let key3_load = KeyMaterial::hex(key3_bytes);
            zfs_load_key(&dataset, &key3_load).expect("Final key should work");

            // Verify final epoch
            let epoch = zfs_get_property(&dataset, "test:epoch")
                .expect("Failed to get epoch");
            prop_assert_eq!(epoch, "3", "Final epoch should be 3");

            Ok(())
        })?;
    }
}

// ============================================================================
// Rollback verification tests
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 10,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    /// Fuzz rollback behavior: verify original property values are preserved
    /// exactly when key change fails on an unencrypted dataset.
    ///
    /// This tests that random property values are correctly saved and restored
    /// during rollback, catching any issues with value escaping or handling.
    #[test]
    #[ignore]
    fn fuzz_rollback_preserves_original_values(
        // Random original values (must not have leading/trailing whitespace)
        orig_value1 in "[a-zA-Z0-9][a-zA-Z0-9_\\-]{0,30}[a-zA-Z0-9]",
        orig_value2 in "[a-zA-Z0-9][a-zA-Z0-9_\\-]{0,30}[a-zA-Z0-9]",
        // Random new values that would be set (before failure)
        new_value1 in "[a-zA-Z0-9][a-zA-Z0-9_\\-]{0,30}[a-zA-Z0-9]",
        new_value2 in "[a-zA-Z0-9][a-zA-Z0-9_\\-]{0,30}[a-zA-Z0-9]",
    ) {
        // Skip if values are the same (not a useful test of rollback)
        prop_assume!(orig_value1 != new_value1);
        prop_assume!(orig_value2 != new_value2);

        runtime().block_on(async {
            let pool = TestPool::create().await.expect("Failed to create pool");

            // Create UNENCRYPTED dataset - key change will fail, triggering rollback
            let dataset_name = format!("{}/rollback_fuzz", pool.name());
            let output = std::process::Command::new("pfexec")
                .args(["zfs", "create", &dataset_name])
                .output()
                .expect("Failed to run zfs create");
            prop_assert!(output.status.success(), "Failed to create unencrypted dataset");

            let dataset = DatasetName::new(&dataset_name).unwrap();

            // Set original property values
            set_property_cmd(&dataset_name, "test:prop1", &orig_value1);
            set_property_cmd(&dataset_name, "test:prop2", &orig_value2);

            // Attempt key change (will fail on unencrypted dataset)
            let key = KeyMaterial::hex([0xEE; 32]);
            let options = ChangeKeyOptions::new(key).build().unwrap();
            let result = with_properties(&dataset, &options, [
                ("test:prop1", new_value1.as_str()),
                ("test:prop2", new_value2.as_str()),
            ])
            .await;

            prop_assert!(result.is_err(), "Key change should fail on unencrypted dataset");

            // Verify original values were restored exactly
            let final1 = zfs_get_property(&dataset, "test:prop1")
                .expect("Failed to get prop1");
            let final2 = zfs_get_property(&dataset, "test:prop2")
                .expect("Failed to get prop2");

            prop_assert_eq!(
                final1, orig_value1,
                "Rollback must restore original value exactly"
            );
            prop_assert_eq!(
                final2, orig_value2,
                "Rollback must restore original value exactly"
            );

            Ok(())
        })?;
    }

    /// Fuzz rollback for newly-created properties (should be removed on rollback).
    #[test]
    #[ignore]
    fn fuzz_rollback_removes_new_properties(
        new_value in "[a-zA-Z0-9][a-zA-Z0-9_\\-]{0,30}[a-zA-Z0-9]",
        prop_num in 0u32..100,  // Use number to make unique property names
    ) {
        runtime().block_on(async {
            let pool = TestPool::create().await.expect("Failed to create pool");

            // Create UNENCRYPTED dataset
            let dataset_name = format!("{}/new_prop_fuzz", pool.name());
            let output = std::process::Command::new("pfexec")
                .args(["zfs", "create", &dataset_name])
                .output()
                .expect("Failed to run zfs create");
            prop_assert!(output.status.success(), "Failed to create dataset");

            let dataset = DatasetName::new(&dataset_name).unwrap();
            let prop_name = format!("test:newprop{}", prop_num);

            // Verify property does NOT exist (ZFS returns "-" for unset user props)
            let initial = get_property_cmd(&dataset_name, &prop_name);
            prop_assert_eq!(initial, "-", "Property should not exist initially");

            // Attempt to set it during a failing key change
            let key = KeyMaterial::hex([0xFF; 32]);
            let options = ChangeKeyOptions::new(key).build().unwrap();

            // We need to use a static property name, so we'll use a fixed one
            let result = with_properties(&dataset, &options, [
                ("test:brandnew", new_value.as_str()),
            ])
            .await;

            prop_assert!(result.is_err(), "Should fail on unencrypted dataset");

            // Property should be unset again (rolled back via inherit)
            let final_val = get_property_cmd(&dataset_name, "test:brandnew");
            prop_assert_eq!(
                final_val, "-",
                "New property must be removed on rollback"
            );

            Ok(())
        })?;
    }
}

// ============================================================================
// Variable-length sequence tests
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 5,  // Fewer cases since each does multiple rotations
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    /// Fuzz with variable-length sequences of consecutive key rotations.
    ///
    /// This tests that the library handles arbitrarily many rotations correctly,
    /// not just 2-3 as in the fixed tests.
    #[test]
    #[ignore]
    fn fuzz_variable_length_rotation_sequence(
        rotation_count in 2usize..=7,  // 2-7 rotations
        base_key_byte in any::<u8>(),
    ) {
        runtime().block_on(async {
            let pool = TestPool::create().await.expect("Failed to create pool");
            let dataset = DatasetName::new(&format!("{}/seq_fuzz", pool.name())).unwrap();

            // Generate key bytes for all rotations (store bytes, not KeyMaterial, since it doesn't Clone)
            let key_bytes_list: Vec<[u8; 32]> = (0..rotation_count)
                .map(|i| {
                    let byte = base_key_byte.wrapping_add(i as u8 + 1);
                    [byte; 32]
                })
                .collect();

            let initial_key = KeyMaterial::hex([0x00; 32]);
            zfs_create_encrypted(&dataset, &initial_key)
                .expect("Failed to create dataset");

            // Perform all rotations
            for (i, key_bytes) in key_bytes_list.iter().enumerate() {
                let epoch = format!("{}", i + 1);
                let key = KeyMaterial::hex(*key_bytes);
                let options = ChangeKeyOptions::new(key).build().unwrap();
                with_properties(&dataset, &options, [("test:epoch", epoch.as_str())])
                    .await
                    .expect(&format!("Rotation {} should succeed", i + 1));

                // Verify epoch
                let actual_epoch = zfs_get_property(&dataset, "test:epoch")
                    .expect("Failed to get epoch");
                prop_assert_eq!(
                    actual_epoch, epoch.clone(),
                    "Epoch should be {} after rotation {}", epoch, i + 1
                );
            }

            // Verify only the final key works
            zfs_unload_key(&dataset).expect("Failed to unload key");

            // All previous keys (including initial) should fail
            let initial_key_test = KeyMaterial::hex([0x00; 32]);
            prop_assert!(
                zfs_load_key(&dataset, &initial_key_test).is_err(),
                "Initial key should not work"
            );
            for (i, key_bytes) in key_bytes_list[..key_bytes_list.len()-1].iter().enumerate() {
                let key = KeyMaterial::hex(*key_bytes);
                prop_assert!(
                    zfs_load_key(&dataset, &key).is_err(),
                    "Key {} should not work", i + 1
                );
            }

            // Final key should work
            let final_key_bytes = key_bytes_list.last().unwrap();
            let final_key = KeyMaterial::hex(*final_key_bytes);
            zfs_load_key(&dataset, &final_key)
                .expect("Final key should work");

            Ok(())
        })?;
    }
}

// ============================================================================
// Targeted fuzz tests for edge cases
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 5,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    /// Fuzz with property values containing ZFS-allowed special characters.
    ///
    /// ZFS property values can contain many special characters that might
    /// cause issues with shell escaping or Lua string handling.
    #[test]
    #[ignore]
    fn fuzz_special_character_property_values(
        // Test various combinations of special chars that are allowed
        spaces in " {1,5}",
        equals in "={1,3}",
        colons in ":{1,3}",
        slashes in "/{1,3}",
    ) {
        let value = format!("prefix{}middle{}end{}{}", spaces, equals, colons, slashes);

        runtime().block_on(async {
            let pool = TestPool::create().await.expect("Failed to create pool");
            let dataset = DatasetName::new(&format!("{}/fuzz_special", pool.name())).unwrap();

            let initial_key = KeyMaterial::hex([0xAA; 32]);
            let new_key = KeyMaterial::hex([0xBB; 32]);

            zfs_create_encrypted(&dataset, &initial_key)
                .expect("Failed to create encrypted dataset");

            let options = ChangeKeyOptions::new(new_key).build().unwrap();
            with_properties(&dataset, &options, [
                ("test:special", value.as_str()),
            ])
            .await
            .expect("Key rotation with special chars should succeed");

            let actual = zfs_get_property(&dataset, "test:special")
                .expect("Failed to get property");

            prop_assert_eq!(
                actual, value,
                "Special character value must be preserved exactly"
            );

            Ok(())
        })?;
    }

    /// Fuzz with boundary-length property values.
    ///
    /// Test values near the maximum allowed length to catch off-by-one errors
    /// or buffer issues.
    #[test]
    #[ignore]
    fn fuzz_boundary_length_property_values(
        // Length from 1 to 1024 (reasonable for testing, not the full 8192 max)
        length in 1usize..=1024,
        fill_char in prop::sample::select(vec!['a', 'z', '0', '9', '-', '_']),
    ) {
        let value: String = std::iter::repeat(fill_char).take(length).collect();

        runtime().block_on(async {
            let pool = TestPool::create().await.expect("Failed to create pool");
            let dataset = DatasetName::new(&format!("{}/fuzz_len", pool.name())).unwrap();

            let initial_key = KeyMaterial::hex([0xCC; 32]);
            let new_key = KeyMaterial::hex([0xDD; 32]);

            zfs_create_encrypted(&dataset, &initial_key)
                .expect("Failed to create encrypted dataset");

            let options = ChangeKeyOptions::new(new_key).build().unwrap();
            with_properties(&dataset, &options, [
                ("test:longval", value.as_str()),
            ])
            .await
            .expect("Key rotation with long value should succeed");

            let actual = zfs_get_property(&dataset, "test:longval")
                .expect("Failed to get property");

            prop_assert_eq!(
                actual.len(), length,
                "Property value length must be preserved"
            );
            prop_assert_eq!(
                actual, value,
                "Property value must be preserved exactly"
            );

            Ok(())
        })?;
    }

    /// Fuzz "same value" updates where property is set to its current value.
    ///
    /// This edge case verifies the operation works even when not changing
    /// the property value (idempotent behavior).
    #[test]
    #[ignore]
    fn fuzz_same_value_property_update(
        key_bytes in prop::array::uniform32(any::<u8>()),
        // Value that will be both original and "new"
        value in "[a-zA-Z0-9][a-zA-Z0-9_\\-]{0,30}[a-zA-Z0-9]",
    ) {
        runtime().block_on(async {
            let pool = TestPool::create().await.expect("Failed to create pool");
            let dataset = DatasetName::new(&format!("{}/same_val", pool.name())).unwrap();

            let initial_key = KeyMaterial::hex([0x00; 32]);
            zfs_create_encrypted(&dataset, &initial_key)
                .expect("Failed to create dataset");

            // Set initial property value
            set_property_cmd(dataset.as_str(), "test:idempotent", &value);

            // Change key while setting property to the SAME value
            let new_key = KeyMaterial::hex(key_bytes);
            let options = ChangeKeyOptions::new(new_key).build().unwrap();
            with_properties(&dataset, &options, [
                ("test:idempotent", value.as_str()),
            ])
            .await
            .expect("Same-value update should succeed");

            // Verify value unchanged
            let actual = zfs_get_property(&dataset, "test:idempotent")
                .expect("Failed to get property");
            prop_assert_eq!(
                actual, value,
                "Property value should remain unchanged"
            );

            // Verify key was changed
            zfs_unload_key(&dataset).expect("Failed to unload key");
            let new_key_for_load = KeyMaterial::hex(key_bytes);
            zfs_load_key(&dataset, &new_key_for_load).expect("New key should work");

            Ok(())
        })?;
    }

    /// Fuzz with Unicode property values.
    ///
    /// The validation layer allows Unicode in property values (just not control
    /// characters, quotes, or backslashes). Verify ZFS handles these correctly.
    #[test]
    #[ignore]
    fn fuzz_unicode_property_values(
        key_bytes in prop::array::uniform32(any::<u8>()),
        // Unicode values: mix of ASCII and common Unicode chars
        // Using specific chars rather than arbitrary unicode to avoid control chars
        prefix in "[a-zA-Z]{1,10}",
        suffix in "[a-zA-Z]{1,10}",
    ) {
        // Test specific unicode strings that should be valid
        let unicode_parts = ["日本語", "données", "данные", "🔐", "Ω", "∞"];

        runtime().block_on(async {
            let pool = TestPool::create().await.expect("Failed to create pool");
            let dataset = DatasetName::new(&format!("{}/unicode", pool.name())).unwrap();

            let initial_key = KeyMaterial::hex([0x00; 32]);
            zfs_create_encrypted(&dataset, &initial_key)
                .expect("Failed to create dataset");

            // Pick a unicode part based on key to get some variety
            let unicode_idx = key_bytes[0] as usize % unicode_parts.len();
            let unicode_value = format!("{}{}{}", prefix, unicode_parts[unicode_idx], suffix);

            let new_key = KeyMaterial::hex(key_bytes);
            let options = ChangeKeyOptions::new(new_key).build().unwrap();
            with_properties(&dataset, &options, [
                ("test:unicode", unicode_value.as_str()),
            ])
            .await
            .expect("Unicode property value should succeed");

            let actual = zfs_get_property(&dataset, "test:unicode")
                .expect("Failed to get property");
            prop_assert_eq!(
                actual, unicode_value,
                "Unicode value must be preserved exactly"
            );

            // Verify key changed
            zfs_unload_key(&dataset).expect("Failed to unload key");
            let new_key_for_load = KeyMaterial::hex(key_bytes);
            zfs_load_key(&dataset, &new_key_for_load).expect("New key should work");

            Ok(())
        })?;
    }

    /// Fuzz to verify key rotation has no unintended side effects.
    ///
    /// This test captures ALL properties before the operation, performs key
    /// rotation, then verifies that ONLY the specified property changed.
    /// This catches any unintended side effects on any ZFS property.
    #[test]
    #[ignore]
    fn fuzz_no_side_effects_on_unspecified_properties(
        key_bytes in prop::array::uniform32(any::<u8>()),
        // Random values for properties we WON'T touch
        untouched1 in "[a-zA-Z0-9][a-zA-Z0-9_\\-]{0,20}[a-zA-Z0-9]",
        untouched2 in "[a-zA-Z0-9][a-zA-Z0-9_\\-]{0,20}[a-zA-Z0-9]",
        // Random value for property we WILL change
        new_value in "[a-zA-Z0-9][a-zA-Z0-9_\\-]{0,20}[a-zA-Z0-9]",
    ) {
        runtime().block_on(async {
            let pool = TestPool::create().await.expect("Failed to create pool");
            let dataset = DatasetName::new(&format!("{}/side_effect", pool.name())).unwrap();

            let initial_key = KeyMaterial::hex([0x00; 32]);
            zfs_create_encrypted(&dataset, &initial_key)
                .expect("Failed to create dataset");

            // Set up "untouched" properties with random values
            set_property_cmd(dataset.as_str(), "test:untouched1", &untouched1);
            set_property_cmd(dataset.as_str(), "test:untouched2", &untouched2);

            // Capture ALL properties before
            let before = get_all_properties(dataset.as_str());

            // Rotate key, changing ONLY test:changed
            let new_key = KeyMaterial::hex(key_bytes);
            let options = ChangeKeyOptions::new(new_key).build().unwrap();
            with_properties(&dataset, &options, [
                ("test:changed", new_value.as_str()),
            ])
            .await
            .expect("Key rotation should succeed");

            // Capture ALL properties after
            let after = get_all_properties(dataset.as_str());

            // Verify every property that existed before is unchanged (except test:changed)
            for (prop, before_value) in &before {
                let after_value = after.get(prop).expect(&format!(
                    "Property '{}' disappeared!", prop
                ));

                if prop == "test:changed" {
                    // This one should have changed
                    prop_assert_eq!(
                        after_value, &new_value,
                        "test:changed should have new value"
                    );
                } else {
                    // Everything else must be unchanged
                    prop_assert_eq!(
                        before_value, after_value,
                        "Property '{}' changed unexpectedly: '{}' -> '{}'",
                        prop, before_value, after_value
                    );
                }
            }

            // Verify no unexpected new properties (except test:changed)
            for prop in after.keys() {
                if !before.contains_key(prop) && prop != "test:changed" {
                    prop_assert!(false, "Unexpected new property: '{}'", prop);
                }
            }

            Ok(())
        })?;
    }
}

/// Get all properties of a dataset as a HashMap.
fn get_all_properties(dataset: &str) -> std::collections::HashMap<String, String> {
    let output = Command::new("pfexec")
        .args(["zfs", "get", "-H", "-o", "property,value", "all", dataset])
        .output()
        .expect("Failed to run zfs get all");

    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let mut parts = line.splitn(2, '\t');
            let prop = parts.next()?.to_string();
            let value = parts.next()?.to_string();
            Some((prop, value))
        })
        .collect()
}
