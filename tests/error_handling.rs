// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Error handling integration tests.
//!
//! These tests verify that various error conditions are handled correctly
//! and produce sensible error messages.
//!
//! Run with: `cargo test --test error_handling -- --ignored`

mod common;

use std::process::Command;

use common::{zfs_create_encrypted, zfs_load_key, zfs_unload_key, TestPool};
use zfs_atomic_change_key::{with_properties, ChangeKeyOptions, DatasetName, KeyMaterial};

#[tokio::test]
#[ignore]
async fn test_change_key_nonexistent_dataset_fails() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/nonexistent_xyz", pool.name())).unwrap();
    let key = KeyMaterial::hex([0; 32]);
    let options = ChangeKeyOptions::new(key).build().unwrap();

    let no_props: [(&str, &str); 0] = [];
    let result = with_properties(&dataset, &options, no_props).await;

    let err = result.expect_err("Should fail on nonexistent dataset");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("nonexistent_xyz"),
        "Error should contain dataset name for debugging: {}",
        err_msg
    );
}

/// Test the channel program path fails correctly on unencrypted dataset.
#[tokio::test]
#[ignore]
async fn test_change_key_on_unencrypted_dataset_fails() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    // Create an unencrypted dataset manually
    let dataset_name = format!("{}/unencrypted", pool.name());
    let output = Command::new("pfexec")
        .args(["zfs", "create", &dataset_name])
        .output()
        .expect("Failed to run zfs create");

    assert!(
        output.status.success(),
        "Failed to create unencrypted dataset"
    );

    // Try to change key on it (with properties, so channel program path)
    let dataset = DatasetName::new(&dataset_name).unwrap();
    let key = KeyMaterial::hex([0; 32]);
    let options = ChangeKeyOptions::new(key).build().unwrap();

    let result = with_properties(&dataset, &options, [("oxide:epoch", "1")]).await;

    let err = result.expect_err("Should fail on unencrypted dataset");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("unencrypted"),
        "Error should contain dataset name for debugging: {}",
        err_msg
    );
}

/// Test the direct path (no properties) fails correctly on unencrypted dataset.
///
/// This complements test_change_key_on_unencrypted_dataset_fails which uses
/// the channel program path (with properties).
#[tokio::test]
#[ignore]
async fn test_direct_path_on_unencrypted_dataset_fails() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    // Create an unencrypted dataset
    let dataset_name = format!("{}/unenc_direct", pool.name());
    let output = Command::new("pfexec")
        .args(["zfs", "create", &dataset_name])
        .output()
        .expect("Failed to run zfs create");
    assert!(
        output.status.success(),
        "Failed to create unencrypted dataset"
    );

    let dataset = DatasetName::new(&dataset_name).unwrap();
    let key = KeyMaterial::hex([0xFF; 32]);
    let options = ChangeKeyOptions::new(key).build().unwrap();

    // Use the direct path (no properties) - should fail
    let no_props: [(&str, &str); 0] = [];
    let result = with_properties(&dataset, &options, no_props).await;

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
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/key_unloaded", pool.name())).unwrap();

    let key1 = KeyMaterial::hex([0x11; 32]);
    let key2 = KeyMaterial::hex([0x22; 32]);

    // Create encrypted dataset
    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // Unload the key
    zfs_unload_key(&dataset).expect("Failed to unload key");

    // Try to change the key while it's unloaded - should fail
    let options = ChangeKeyOptions::new(key2).build().unwrap();
    let no_props: [(&str, &str); 0] = [];
    let result = with_properties(&dataset, &options, no_props).await;

    assert!(
        result.is_err(),
        "Changing key with key unloaded should fail"
    );

    // Reload original key to verify dataset is still intact
    zfs_load_key(&dataset, &key1).expect("Original key should still work");
}
