// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Integration tests for different key formats.
//!
//! These tests verify that the library correctly handles:
//! - Hex key format (default)
//! - Raw key format
//! - Passphrase key format with PBKDF2
//! - pbkdf2iters option
//! - keylocation option
//!
//! **Important API Limitations:**
//!
//! - **Passphrase format**: Only works via the direct path (no properties).
//!   ZFS channel programs run in kernel context and cannot perform PBKDF2
//!   key derivation, which requires userspace processing.
//!
//! - **keylocation option**: Only works via the direct path (no properties).
//!   The channel program Lua API doesn't support keylocation - it's a
//!   command-line option for `zfs change-key`.
//!
//! Run with: `cargo test --test key_formats -- --ignored`

mod common;

use common::{
    zfs_create_encrypted, zfs_get_property, zfs_load_key, zfs_load_key_passphrase,
    zfs_load_key_raw, zfs_unload_key, TestPool,
};
use zfs_atomic_change_key::{with_properties, ChangeKeyOptions, DatasetName, KeyMaterial};

/// Test changing from hex key to raw key format.
///
/// This verifies that:
/// 1. The key format is correctly changed to "raw"
/// 2. The raw key can be used to unlock the dataset
/// 3. The old hex key no longer works
#[tokio::test]
#[ignore]
async fn test_change_key_to_raw_format() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/raw_key", pool.name())).unwrap();

    // Create with hex key
    let key1 = KeyMaterial::hex([0xAA; 32]);
    zfs_create_encrypted(&dataset, &key1).expect("Failed to create encrypted dataset");

    // Change to raw format
    let key2 = KeyMaterial::raw([0xBB; 32]);
    let options = ChangeKeyOptions::new(key2).build().unwrap();
    with_properties(&dataset, &options, [("oxide:format", "raw")])
        .await
        .expect("Key change to raw format should succeed");

    // Verify keyformat changed
    let format = zfs_get_property(&dataset, "keyformat").expect("Failed to get keyformat");
    assert_eq!(format, "raw", "Key format should be changed to raw");

    // Verify property was set
    let value = zfs_get_property(&dataset, "oxide:format").expect("Failed to get property");
    assert_eq!(value, "raw");

    // Verify raw key works
    zfs_unload_key(&dataset).expect("Failed to unload key");
    zfs_load_key_raw(&dataset, &[0xBB; 32]).expect("New raw key should work");

    // Verify old hex key doesn't work
    zfs_unload_key(&dataset).expect("Failed to unload key");
    let old_key = KeyMaterial::hex([0xAA; 32]);
    assert!(
        zfs_load_key(&dataset, &old_key).is_err(),
        "Old hex key should not work"
    );
}

/// Test changing from hex key to passphrase format (direct path, no properties).
///
/// **Note**: Passphrase format only works via the direct path because ZFS
/// channel programs cannot perform PBKDF2 key derivation (requires userspace).
///
/// This verifies that:
/// 1. The key format is correctly changed to "passphrase"
/// 2. The passphrase can be used to unlock the dataset
/// 3. The old hex key no longer works
#[tokio::test]
#[ignore]
async fn test_change_key_to_passphrase_format() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/passphrase_key", pool.name())).unwrap();

    // Create with hex key
    let key1 = KeyMaterial::hex([0xAA; 32]);
    zfs_create_encrypted(&dataset, &key1).expect("Failed to create encrypted dataset");

    // Change to passphrase format (no properties - uses direct path)
    let key2 = KeyMaterial::passphrase("my-secure-passphrase-for-testing").unwrap();
    let options = ChangeKeyOptions::new(key2).build().unwrap();
    let no_props: [(&str, &str); 0] = [];
    with_properties(&dataset, &options, no_props)
        .await
        .expect("Key change to passphrase format should succeed");

    // Verify keyformat changed
    let format = zfs_get_property(&dataset, "keyformat").expect("Failed to get keyformat");
    assert_eq!(
        format, "passphrase",
        "Key format should be changed to passphrase"
    );

    // Verify passphrase works
    zfs_unload_key(&dataset).expect("Failed to unload key");
    zfs_load_key_passphrase(&dataset, "my-secure-passphrase-for-testing")
        .expect("Passphrase should work");

    // Verify old hex key doesn't work
    zfs_unload_key(&dataset).expect("Failed to unload key");
    let old_key = KeyMaterial::hex([0xAA; 32]);
    assert!(
        zfs_load_key(&dataset, &old_key).is_err(),
        "Old hex key should not work"
    );
}

/// Test changing passphrase with custom pbkdf2iters (direct path).
///
/// **Note**: pbkdf2iters only works via the direct path (no properties).
///
/// ZFS allows setting pbkdf2iters to control the computational cost
/// of passphrase-based key derivation.
#[tokio::test]
#[ignore]
async fn test_passphrase_with_pbkdf2iters() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/pbkdf2iters", pool.name())).unwrap();

    // Create with hex key
    let key1 = KeyMaterial::hex([0xAA; 32]);
    zfs_create_encrypted(&dataset, &key1).expect("Failed to create encrypted dataset");

    // Change to passphrase with custom iterations (no properties - uses direct path)
    let key2 = KeyMaterial::passphrase("another-test-passphrase").unwrap();
    let options = ChangeKeyOptions::new(key2)
        .pbkdf2iters(500_000)
        .build()
        .unwrap();
    let no_props: [(&str, &str); 0] = [];
    with_properties(&dataset, &options, no_props)
        .await
        .expect("Key change with pbkdf2iters should succeed");

    // Verify pbkdf2iters was set
    let iters = zfs_get_property(&dataset, "pbkdf2iters").expect("Failed to get pbkdf2iters");
    assert_eq!(iters, "500000", "pbkdf2iters should be set to 500000");

    // Verify passphrase works
    zfs_unload_key(&dataset).expect("Failed to unload key");
    zfs_load_key_passphrase(&dataset, "another-test-passphrase")
        .expect("Passphrase should work");
}

/// Test that pbkdf2iters validation rejects non-passphrase formats.
#[tokio::test]
#[ignore]
async fn test_pbkdf2iters_requires_passphrase_format() {
    // This is a validation test, not a real ZFS test
    let key = KeyMaterial::hex([0xAA; 32]);
    let result = ChangeKeyOptions::new(key).pbkdf2iters(500_000).build();

    assert!(
        result.is_err(),
        "pbkdf2iters with hex format should fail validation"
    );

    let key = KeyMaterial::raw([0xAA; 32]);
    let result = ChangeKeyOptions::new(key).pbkdf2iters(500_000).build();

    assert!(
        result.is_err(),
        "pbkdf2iters with raw format should fail validation"
    );
}

/// Test changing key with keylocation set to a file (direct path).
///
/// **Note**: keylocation only works via the direct path (no properties)
/// because the channel program Lua API doesn't support keylocation.
///
/// This verifies that the keylocation property can be changed
/// along with the key itself.
#[tokio::test]
#[ignore]
async fn test_keylocation_change() {
    use std::fs;

    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/keyloc", pool.name())).unwrap();

    // Create with hex key
    let key1 = KeyMaterial::hex([0xAA; 32]);
    zfs_create_encrypted(&dataset, &key1).expect("Failed to create encrypted dataset");

    // Write new key to a file (use pool name for uniqueness)
    let keyfile = format!("/var/tmp/testkey_{}.hex", pool.name());
    let key_hex = "bb".repeat(32);
    fs::write(&keyfile, &key_hex).expect("Failed to write key file");

    // Change key with keylocation pointing to file (no properties - uses direct path)
    let key2 = KeyMaterial::hex([0xBB; 32]);
    let options = ChangeKeyOptions::new(key2)
        .keylocation(format!("file://{}", keyfile))
        .build()
        .unwrap();
    let no_props: [(&str, &str); 0] = [];
    with_properties(&dataset, &options, no_props)
        .await
        .expect("Key change with keylocation should succeed");

    // Verify keylocation changed
    let loc = zfs_get_property(&dataset, "keylocation").expect("Failed to get keylocation");
    assert_eq!(
        loc,
        format!("file://{}", keyfile),
        "keylocation should point to file"
    );

    // Verify key works
    zfs_unload_key(&dataset).expect("Failed to unload key");
    let key2_for_load = KeyMaterial::hex([0xBB; 32]);
    zfs_load_key(&dataset, &key2_for_load).expect("New key should work");

    // Clean up keyfile
    let _ = fs::remove_file(&keyfile);
}

/// Test round-trip through all key formats (using direct path for passphrase).
///
/// Start with hex, change to raw, then to passphrase, then back to hex.
/// Verifies that the library handles format transitions correctly.
#[tokio::test]
#[ignore]
async fn test_key_format_round_trip() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/round_trip", pool.name())).unwrap();

    let no_props: [(&str, &str); 0] = [];

    // Start with hex
    let key1 = KeyMaterial::hex([0x11; 32]);
    zfs_create_encrypted(&dataset, &key1).expect("Failed to create encrypted dataset");
    assert_eq!(zfs_get_property(&dataset, "keyformat").unwrap(), "hex");

    // Change to raw (can use channel program path)
    let key2 = KeyMaterial::raw([0x22; 32]);
    let options = ChangeKeyOptions::new(key2).build().unwrap();
    with_properties(&dataset, &options, [("oxide:step", "1")])
        .await
        .expect("Change to raw should succeed");
    assert_eq!(zfs_get_property(&dataset, "keyformat").unwrap(), "raw");

    // Change to passphrase (must use direct path)
    let key3 = KeyMaterial::passphrase("round-trip-test-passphrase").unwrap();
    let options = ChangeKeyOptions::new(key3).build().unwrap();
    with_properties(&dataset, &options, no_props)
        .await
        .expect("Change to passphrase should succeed");
    assert_eq!(
        zfs_get_property(&dataset, "keyformat").unwrap(),
        "passphrase"
    );

    // Change back to hex (can use channel program path)
    let key4 = KeyMaterial::hex([0x44; 32]);
    let options = ChangeKeyOptions::new(key4).build().unwrap();
    with_properties(&dataset, &options, [("oxide:step", "3")])
        .await
        .expect("Change back to hex should succeed");
    assert_eq!(zfs_get_property(&dataset, "keyformat").unwrap(), "hex");

    // Verify final key works
    zfs_unload_key(&dataset).expect("Failed to unload key");
    let key4_for_load = KeyMaterial::hex([0x44; 32]);
    zfs_load_key(&dataset, &key4_for_load).expect("Final hex key should work");
}

/// Test passphrase with special characters (direct path).
///
/// Passphrases may contain various characters that need proper handling.
#[tokio::test]
#[ignore]
async fn test_passphrase_with_special_characters() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/special_pass", pool.name())).unwrap();

    // Create with hex key
    let key1 = KeyMaterial::hex([0xAA; 32]);
    zfs_create_encrypted(&dataset, &key1).expect("Failed to create encrypted dataset");

    // Change to passphrase with special characters (no properties - uses direct path)
    // Note: The passphrase validation allows most printable characters
    let passphrase = "P@ssw0rd!With-Special_Chars.123";
    let key2 = KeyMaterial::passphrase(passphrase).unwrap();
    let options = ChangeKeyOptions::new(key2).build().unwrap();
    let no_props: [(&str, &str); 0] = [];
    with_properties(&dataset, &options, no_props)
        .await
        .expect("Key change with special character passphrase should succeed");

    // Verify passphrase works
    zfs_unload_key(&dataset).expect("Failed to unload key");
    zfs_load_key_passphrase(&dataset, passphrase).expect("Special char passphrase should work");
}

/// Test passphrase at minimum length (8 characters).
#[tokio::test]
#[ignore]
async fn test_passphrase_minimum_length() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/min_pass", pool.name())).unwrap();

    // Create with hex key
    let key1 = KeyMaterial::hex([0xAA; 32]);
    zfs_create_encrypted(&dataset, &key1).expect("Failed to create encrypted dataset");

    // Change to minimum length passphrase (no properties - uses direct path)
    let passphrase = "12345678"; // Exactly 8 characters
    let key2 = KeyMaterial::passphrase(passphrase).unwrap();
    let options = ChangeKeyOptions::new(key2).build().unwrap();
    let no_props: [(&str, &str); 0] = [];
    with_properties(&dataset, &options, no_props)
        .await
        .expect("Key change with minimum length passphrase should succeed");

    // Verify passphrase works
    zfs_unload_key(&dataset).expect("Failed to unload key");
    zfs_load_key_passphrase(&dataset, passphrase).expect("Minimum length passphrase should work");
}

/// Test that passphrase shorter than 8 characters is rejected at validation.
#[test]
fn test_passphrase_too_short_rejected() {
    let result = KeyMaterial::passphrase("short");
    assert!(
        result.is_err(),
        "Passphrase shorter than 8 chars should be rejected"
    );

    let result = KeyMaterial::passphrase("1234567"); // 7 characters
    assert!(
        result.is_err(),
        "Passphrase of 7 chars should be rejected"
    );
}

/// Test that passphrase longer than 512 characters is rejected at validation.
#[test]
fn test_passphrase_too_long_rejected() {
    let long_pass = "x".repeat(513);
    let result = KeyMaterial::passphrase(&long_pass);
    assert!(
        result.is_err(),
        "Passphrase longer than 512 chars should be rejected"
    );
}

/// Test that attempting to use passphrase format with properties fails.
///
/// This documents the limitation that passphrase format cannot be used
/// with the channel program path (which is required for atomic property updates).
#[tokio::test]
#[ignore]
async fn test_passphrase_with_properties_fails() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/pass_props", pool.name())).unwrap();

    // Create with hex key
    let key1 = KeyMaterial::hex([0xAA; 32]);
    zfs_create_encrypted(&dataset, &key1).expect("Failed to create encrypted dataset");

    // Attempt to use passphrase format WITH properties - this should fail
    // because the channel program cannot perform PBKDF2 derivation
    let key2 = KeyMaterial::passphrase("test-passphrase").unwrap();
    let options = ChangeKeyOptions::new(key2).build().unwrap();
    let result = with_properties(&dataset, &options, [("oxide:test", "value")]).await;

    assert!(
        result.is_err(),
        "Passphrase format with properties should fail (channel program limitation)"
    );

    // Verify original key still works (nothing changed)
    zfs_unload_key(&dataset).expect("Failed to unload key");
    let key1_for_load = KeyMaterial::hex([0xAA; 32]);
    zfs_load_key(&dataset, &key1_for_load).expect("Original key should still work");
}
