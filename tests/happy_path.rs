// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Happy path integration tests for successful key rotation operations.
//!
//! Run with: `cargo test --test happy_path -- --ignored`

mod common;

use common::{
    dataset_has_property, zfs_create_encrypted, zfs_get_property, zfs_load_key, zfs_mount,
    zfs_set_property, zfs_unload_key, TestPool,
};
use zfs_atomic_rekey::{change_key_with_properties, DatasetName, EncryptionKey};

/// Test key-only change (no properties) using the direct `zfs change-key` path.
///
/// This verifies the optimized code path that bypasses channel programs when
/// no properties need to be updated atomically with the key change.
#[tokio::test]
#[ignore]
async fn test_change_key_only_no_properties() {
    let pool = TestPool::create().await.expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/key_only", pool.name())).unwrap();
    let key1 = EncryptionKey::from_bytes([0x11; 32]);
    let key2 = EncryptionKey::from_bytes([0x22; 32]);

    // Create dataset with initial key
    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // Change key WITHOUT any properties (uses direct zfs change-key path)
    let no_props: [(&str, &str); 0] = [];
    change_key_with_properties(&dataset, &key2, no_props)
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
async fn test_change_key_with_properties() {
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
    assert_eq!(
        zfs_get_property(&dataset, "oxide:rotated_by").unwrap(),
        "test_rotation_1"
    );

    zfs_unload_key(&dataset).expect("Failed to unload after first rotation");
    assert!(
        zfs_load_key(&dataset, &key1).is_err(),
        "Old key1 should not work"
    );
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
    assert_eq!(
        zfs_get_property(&dataset, "oxide:rotated_by").unwrap(),
        "test_rotation_2"
    );
    assert_eq!(
        zfs_get_property(&dataset, "oxide:new_in_rotation_2").unwrap(),
        "hello"
    );

    zfs_unload_key(&dataset).expect("Failed to unload after second rotation");
    assert!(
        zfs_load_key(&dataset, &key1).is_err(),
        "Old key1 should not work"
    );
    assert!(
        zfs_load_key(&dataset, &key2).is_err(),
        "Old key2 should not work"
    );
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
    assert!(
        zfs_load_key(&dataset, &key1).is_err(),
        "Old key should not work"
    );
    zfs_load_key(&dataset, &key2).expect("New key should work");
}

/// Test that key rotation preserves the dataset's keylocation setting.
///
/// This is important for datasets that use `keylocation=file://` or similar
/// for automated key loading at boot. The library should not change this.
#[tokio::test]
#[ignore]
async fn test_key_rotation_preserves_keylocation() {
    use std::io::Write;
    use tempfile::NamedTempFile;

    let pool = TestPool::create().await.expect("Failed to create test pool");

    // Create a temporary key file
    let mut keyfile = NamedTempFile::new().expect("Failed to create temp keyfile");
    let key1_hex = "aa".repeat(32);
    writeln!(keyfile, "{}", key1_hex).expect("Failed to write key");
    let keyfile_path = keyfile.path().to_str().unwrap();

    // Create dataset with keylocation=file://
    let dataset_name = format!("{}/keyloc_test", pool.name());
    let output = std::process::Command::new("pfexec")
        .args([
            "zfs",
            "create",
            "-o",
            "encryption=aes-256-gcm",
            "-o",
            "keyformat=hex",
            "-o",
            &format!("keylocation=file://{}", keyfile_path),
            &dataset_name,
        ])
        .output()
        .expect("Failed to run zfs create");
    assert!(output.status.success(), "Failed to create dataset with file keylocation");

    let dataset = DatasetName::new(&dataset_name).unwrap();

    // Verify initial keylocation
    let initial_keyloc = zfs_get_property(&dataset, "keylocation")
        .expect("Failed to get keylocation");
    assert!(
        initial_keyloc.starts_with("file://"),
        "Initial keylocation should be file://, got: {}",
        initial_keyloc
    );

    // Rotate the key
    let key2 = EncryptionKey::from_bytes([0xBB; 32]);
    let no_props: [(&str, &str); 0] = [];
    change_key_with_properties(&dataset, &key2, no_props)
        .await
        .expect("Key rotation should succeed");

    // Verify keylocation is PRESERVED (not changed to "prompt")
    let final_keyloc = zfs_get_property(&dataset, "keylocation")
        .expect("Failed to get keylocation after rotation");
    assert_eq!(
        initial_keyloc, final_keyloc,
        "keylocation must be preserved after key rotation"
    );
}
