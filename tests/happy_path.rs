// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Happy path integration tests for successful key rotation operations.
//!
//! Run with: `cargo test --test happy_path -- --ignored`

mod common;

use common::{
    dataset_has_property, zfs_create_encrypted, zfs_get_property, zfs_load_key, zfs_mount,
    zfs_set_property, zfs_unload_key, TestPool, TEST_KEY_1, TEST_KEY_2, TEST_KEY_3,
};
use zfs_atomic_change_key::{Dataset, Key};

/// Test key-only change (no properties) using the direct `zfs change-key` path.
///
/// This verifies the optimized code path that bypasses channel programs when
/// no properties need to be updated atomically with the key change.
#[tokio::test]
#[ignore]
async fn test_change_key_only_no_properties() {
    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = Dataset::new(&format!("{}/key_only", pool.name())).unwrap();
    let key1 = Key::hex(TEST_KEY_1);
    let key2 = Key::hex(TEST_KEY_2);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // --- Action ---
    dataset
        .change_key(Key::hex(TEST_KEY_2))
        .await
        .expect("Failed to change key");

    // --- Verify: Key rotation worked ---
    zfs_unload_key(&dataset).expect("Failed to unload key after rotation");

    let old_key_result = zfs_load_key(&dataset, &key1);
    assert!(
        old_key_result.is_err(),
        "Old key must NOT work after rotation, but it succeeded!"
    );

    zfs_load_key(&dataset, &key2).expect("New key must work after rotation");
    zfs_mount(&dataset).expect("Should be able to mount with new key loaded");
}

/// Test key change with properties using the channel program path.
///
/// This verifies the atomic key change and property update functionality.
#[tokio::test]
#[ignore]
async fn test_with_properties() {
    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = Dataset::new(&format!("{}/change_key", pool.name())).unwrap();
    let key1 = Key::hex(TEST_KEY_1);
    let key2 = Key::hex(TEST_KEY_2);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // --- Action ---
    dataset
        .change_key(Key::hex(TEST_KEY_2))
        .property("myapp:key_version", "2")
        .property("myapp:rotated_at", "2024-02-01")
        .await
        .expect("Failed to change key");

    // --- Verify: Properties updated ---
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

    // --- Verify: Key rotation worked ---
    zfs_unload_key(&dataset).expect("Failed to unload key after rotation");

    let old_key_result = zfs_load_key(&dataset, &key1);
    assert!(
        old_key_result.is_err(),
        "Old key must NOT work after rotation, but it succeeded!"
    );

    zfs_load_key(&dataset, &key2).expect("New key must work after rotation");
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
    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = Dataset::new(&format!("{}/consecutive", pool.name())).unwrap();

    let key1 = Key::hex(TEST_KEY_1);
    let key2 = Key::hex(TEST_KEY_2);
    let key3 = Key::hex(TEST_KEY_3);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // --- Action: First rotation ---
    dataset
        .change_key(Key::hex(TEST_KEY_2))
        .property("oxide:epoch", "1")
        .property("oxide:rotated_by", "test_rotation_1")
        .await
        .expect("First rotation should succeed");

    // --- Verify: First rotation ---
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

    // --- Action: Second rotation ---
    dataset
        .change_key(Key::hex(TEST_KEY_3))
        .property("oxide:epoch", "2") // Update existing
        .property("oxide:rotated_by", "test_rotation_2") // Update existing
        .property("oxide:new_in_rotation_2", "hello") // Add new property
        .await
        .expect("Second rotation should succeed");

    // --- Verify: Second rotation ---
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
    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = Dataset::new(&format!("{}/same_value", pool.name())).unwrap();

    let key1 = Key::hex(TEST_KEY_1);
    let key2 = Key::hex(TEST_KEY_2);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");
    zfs_set_property(&dataset, "oxide:epoch", "42").expect("Failed to set property");

    // --- Action ---
    dataset
        .change_key(Key::hex(TEST_KEY_2))
        .property("oxide:epoch", "42")
        .await
        .expect("Should succeed even when property value unchanged");

    // --- Verify: Property unchanged ---
    assert_eq!(zfs_get_property(&dataset, "oxide:epoch").unwrap(), "42");

    // --- Verify: Key changed ---
    zfs_unload_key(&dataset).expect("Failed to unload key");
    assert!(
        zfs_load_key(&dataset, &key1).is_err(),
        "Old key should not work"
    );
    zfs_load_key(&dataset, &key2).expect("New key should work");
}

/// Get all properties of a dataset as a HashMap.
///
/// Parses `zfs get -H -o property,value all` output.
/// Output format is tab-separated: "property\tvalue" per line.
fn get_all_properties(dataset: &str) -> std::collections::HashMap<String, String> {
    let output = std::process::Command::new("pfexec")
        .args(["zfs", "get", "-H", "-o", "property,value", "all", dataset])
        .output()
        .expect("Failed to run zfs get all");

    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            // Parse tab-separated "property\tvalue" format
            let mut parts = line.splitn(2, '\t');
            let prop = parts.next()?.to_string();
            let value = parts.next()?.to_string();
            Some((prop, value))
        })
        .collect()
}

/// Test that key rotation ONLY changes the specified properties and nothing else.
///
/// This captures ALL properties before the operation and verifies that only
/// the specified properties changed afterward. This catches any unintended
/// side effects on user properties, native properties, or ZFS internals.
#[tokio::test]
#[ignore]
async fn test_key_rotation_only_changes_specified_properties() {
    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = Dataset::new(&format!("{}/side_effects", pool.name())).unwrap();

    let key1 = Key::hex(TEST_KEY_1);
    let key2 = Key::hex(TEST_KEY_2);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    zfs_set_property(&dataset, "myapp:untouched1", "original_value_1")
        .expect("Failed to set untouched1");
    zfs_set_property(&dataset, "myapp:untouched2", "original_value_2")
        .expect("Failed to set untouched2");
    zfs_set_property(&dataset, "myapp:will_change", "old_value")
        .expect("Failed to set will_change");

    let before = get_all_properties(dataset.as_str());

    // --- Action ---
    dataset
        .change_key(Key::hex(TEST_KEY_2))
        .property("myapp:will_change", "new_value")
        .property("myapp:new_prop", "brand_new")
        .await
        .expect("Key rotation should succeed");

    // --- Verify: Only specified properties changed ---
    let after = get_all_properties(dataset.as_str());

    let expected_changes: std::collections::HashSet<&str> = ["myapp:will_change", "myapp:new_prop"]
        .into_iter()
        .collect();

    for (prop, before_value) in &before {
        let after_value = after
            .get(prop)
            .unwrap_or_else(|| panic!("Property '{}' disappeared after key rotation!", prop));

        if expected_changes.contains(prop.as_str()) {
            assert_ne!(
                before_value, after_value,
                "Property '{}' should have changed but didn't",
                prop
            );
        } else {
            assert_eq!(
                before_value, after_value,
                "Property '{}' changed unexpectedly: '{}' -> '{}'",
                prop, before_value, after_value
            );
        }
    }

    // --- Verify: No unexpected new properties ---
    for prop in after.keys() {
        if !before.contains_key(prop) && prop != "myapp:new_prop" {
            panic!("Unexpected new property appeared: '{}'", prop);
        }
    }

    // --- Verify: Specified properties have correct values ---
    assert_eq!(
        after.get("myapp:will_change").unwrap(),
        "new_value",
        "Specified property should be updated"
    );
    assert_eq!(
        after.get("myapp:new_prop").unwrap(),
        "brand_new",
        "New property should be set"
    );

    // --- Verify: Key changed ---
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

    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    let mut keyfile = NamedTempFile::new().expect("Failed to create temp keyfile");
    let key1_hex = "aa".repeat(32);
    writeln!(keyfile, "{}", key1_hex).expect("Failed to write key");
    let keyfile_path = keyfile.path().to_str().unwrap();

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
    assert!(
        output.status.success(),
        "Failed to create dataset with file keylocation"
    );

    let dataset = Dataset::new(&dataset_name).unwrap();

    let initial_keyloc =
        zfs_get_property(&dataset, "keylocation").expect("Failed to get keylocation");
    assert!(
        initial_keyloc.starts_with("file://"),
        "Initial keylocation should be file://, got: {}",
        initial_keyloc
    );

    // --- Action ---
    dataset
        .change_key(Key::hex(TEST_KEY_2))
        .await
        .expect("Key rotation should succeed");

    // --- Verify: Keylocation preserved ---
    let final_keyloc = zfs_get_property(&dataset, "keylocation")
        .expect("Failed to get keylocation after rotation");
    assert_eq!(
        initial_keyloc, final_keyloc,
        "keylocation must be preserved after key rotation"
    );
}
