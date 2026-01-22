// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Property-based integration tests with real ZFS operations.
//!
//! These tests use proptest to fuzz `change_key_with_properties` against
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
use tokio::runtime::Runtime;
use zfs_atomic_rekey::{change_key_with_properties, DatasetName, EncryptionKey};

/// Create a tokio runtime for running async code in proptest.
fn runtime() -> Runtime {
    Runtime::new().expect("Failed to create tokio runtime")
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

        let initial_key = EncryptionKey::from_bytes(initial_key_bytes);
        let new_key = EncryptionKey::from_bytes(new_key_bytes);

        runtime().block_on(async {
            let pool = TestPool::create().await.expect("Failed to create pool");
            let dataset = DatasetName::new(&format!("{}/fuzz_key", pool.name())).unwrap();

            // Create encrypted dataset with initial key
            zfs_create_encrypted(&dataset, &initial_key)
                .expect("Failed to create encrypted dataset");

            // Change to new key (no properties)
            change_key_with_properties::<[(&str, &str); 0], &str>(&dataset, &new_key, [])
                .await
                .expect("Key rotation should succeed");

            // Verify: unload, old key fails, new key works
            zfs_unload_key(&dataset).expect("Failed to unload key");
            prop_assert!(
                zfs_load_key(&dataset, &initial_key).is_err(),
                "Old key should be rejected"
            );
            zfs_load_key(&dataset, &new_key).expect("New key should work");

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
        let initial_key = EncryptionKey::from_bytes([0x00; 32]);
        let new_key = EncryptionKey::from_bytes(key_bytes);

        runtime().block_on(async {
            let pool = TestPool::create().await.expect("Failed to create pool");
            let dataset = DatasetName::new(&format!("{}/fuzz_props", pool.name())).unwrap();

            zfs_create_encrypted(&dataset, &initial_key)
                .expect("Failed to create encrypted dataset");

            // Change key with random property values
            change_key_with_properties(&dataset, &new_key, [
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
            zfs_load_key(&dataset, &new_key).expect("New key should work");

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

        let initial_key = EncryptionKey::from_bytes([0xFF; 32]);
        let new_key = EncryptionKey::from_bytes(key_bytes);

        runtime().block_on(async {
            let pool = TestPool::create().await.expect("Failed to create pool");
            let dataset = DatasetName::new(&format!("{}/fuzz_count", pool.name())).unwrap();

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
            change_key_with_properties(&dataset, &new_key, properties.clone())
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
            zfs_load_key(&dataset, &new_key).expect("New key should work");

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

        let initial_key = EncryptionKey::from_bytes([0x00; 32]);
        let key1 = EncryptionKey::from_bytes(key1_bytes);
        let key2 = EncryptionKey::from_bytes(key2_bytes);
        let key3 = EncryptionKey::from_bytes(key3_bytes);

        runtime().block_on(async {
            let pool = TestPool::create().await.expect("Failed to create pool");
            let dataset = DatasetName::new(&format!("{}/fuzz_consec", pool.name())).unwrap();

            zfs_create_encrypted(&dataset, &initial_key)
                .expect("Failed to create encrypted dataset");

            // First rotation
            change_key_with_properties(&dataset, &key1, [("test:epoch", "1")])
                .await
                .expect("First rotation should succeed");

            // Second rotation
            change_key_with_properties(&dataset, &key2, [("test:epoch", "2")])
                .await
                .expect("Second rotation should succeed");

            // Third rotation
            change_key_with_properties(&dataset, &key3, [("test:epoch", "3")])
                .await
                .expect("Third rotation should succeed");

            // Only the final key should work
            zfs_unload_key(&dataset).expect("Failed to unload key");

            prop_assert!(
                zfs_load_key(&dataset, &initial_key).is_err(),
                "Initial key should not work"
            );
            prop_assert!(
                zfs_load_key(&dataset, &key1).is_err(),
                "Key1 should not work"
            );
            prop_assert!(
                zfs_load_key(&dataset, &key2).is_err(),
                "Key2 should not work"
            );
            zfs_load_key(&dataset, &key3).expect("Final key should work");

            // Verify final epoch
            let epoch = zfs_get_property(&dataset, "test:epoch")
                .expect("Failed to get epoch");
            prop_assert_eq!(epoch, "3", "Final epoch should be 3");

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

            let initial_key = EncryptionKey::from_bytes([0xAA; 32]);
            let new_key = EncryptionKey::from_bytes([0xBB; 32]);

            zfs_create_encrypted(&dataset, &initial_key)
                .expect("Failed to create encrypted dataset");

            change_key_with_properties(&dataset, &new_key, [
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

            let initial_key = EncryptionKey::from_bytes([0xCC; 32]);
            let new_key = EncryptionKey::from_bytes([0xDD; 32]);

            zfs_create_encrypted(&dataset, &initial_key)
                .expect("Failed to create encrypted dataset");

            change_key_with_properties(&dataset, &new_key, [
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
}
