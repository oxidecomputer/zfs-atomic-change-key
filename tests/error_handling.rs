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

use common::{zfs_create_encrypted, zfs_load_key, zfs_unload_key, TestPool, TEST_KEY_1, TEST_KEY_2};
use zfs_atomic_change_key::{Dataset, Key};

#[tokio::test]
#[ignore]
async fn test_change_key_nonexistent_dataset_fails() {
    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = Dataset::new(&format!("{}/nonexistent_dataset", pool.name())).unwrap();

    // --- Action ---
    let result = dataset.change_key(Key::hex(TEST_KEY_1)).await;

    // --- Verify ---
    let err = result.expect_err("Should fail on nonexistent dataset");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("nonexistent_dataset"),
        "Error should contain dataset name for debugging: {}",
        err_msg
    );
}

/// Test the channel program path fails correctly on unencrypted dataset.
#[tokio::test]
#[ignore]
async fn test_change_key_on_unencrypted_dataset_fails() {
    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    let dataset_name = format!("{}/unencrypted", pool.name());
    let output = Command::new("pfexec")
        .args(["zfs", "create", &dataset_name])
        .output()
        .expect("Failed to run zfs create");

    assert!(
        output.status.success(),
        "Failed to create unencrypted dataset"
    );

    let dataset = Dataset::new(&dataset_name).unwrap();

    // --- Action ---
    let result = dataset
        .change_key(Key::hex(TEST_KEY_1))
        .property("oxide:epoch", "1")
        .await;

    // --- Verify ---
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
    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");

    let dataset_name = format!("{}/unenc_direct", pool.name());
    let output = Command::new("pfexec")
        .args(["zfs", "create", &dataset_name])
        .output()
        .expect("Failed to run zfs create");
    assert!(
        output.status.success(),
        "Failed to create unencrypted dataset"
    );

    let dataset = Dataset::new(&dataset_name).unwrap();

    // --- Action ---
    let result = dataset.change_key(Key::hex(TEST_KEY_1)).await;

    // --- Verify ---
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
    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = Dataset::new(&format!("{}/key_unloaded_change_attempt", pool.name())).unwrap();

    let key1 = Key::hex(TEST_KEY_1);
    let key2 = Key::hex(TEST_KEY_2);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");
    zfs_unload_key(&dataset).expect("Failed to unload key");

    // --- Action ---
    let result = dataset.change_key(key2).await;

    // --- Verify ---
    assert!(
        result.is_err(),
        "Changing key with key unloaded should fail"
    );

    zfs_load_key(&dataset, &key1).expect("Original key should still work");
}
