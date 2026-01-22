// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Edge case integration tests.
//!
//! These tests verify behavior in unusual but valid scenarios.
//!
//! Run with: `cargo test --test edge_cases -- --ignored`

mod common;

use common::{zfs_create_encrypted, zfs_get_property, zfs_load_key, zfs_unload_key, TestPool};
use zfs_atomic_change_key::{with_properties, DatasetName, EncryptionKey};

/// Test that property values with special characters are preserved exactly.
///
/// Property values may contain spaces, equals signs, and other characters
/// that could be mishandled by shell escaping or Lua string handling.
#[tokio::test]
#[ignore]
async fn test_property_values_with_special_characters() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/special_chars", pool.name())).unwrap();

    let key1 = EncryptionKey::from_bytes([0xAA; 32]);
    let key2 = EncryptionKey::from_bytes([0xBB; 32]);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // Test various special characters that might cause issues
    let test_values = [
        ("oxide:spaces", "value with spaces"),
        ("oxide:equals", "key=value"),
        ("oxide:colons", "time:12:30:45"),
        ("oxide:slashes", "path/to/something"),
        ("oxide:mixed", "a=b c:d/e"),
    ];

    with_properties(&dataset, &key2, test_values)
        .await
        .expect("Key change with special character values should succeed");

    // Verify all values preserved exactly
    for (name, expected) in test_values {
        let actual = zfs_get_property(&dataset, name).expect(&format!("Failed to get {}", name));
        assert_eq!(
            actual, expected,
            "Property {} value not preserved: expected '{}', got '{}'",
            name, expected, actual
        );
    }

    // Verify key was changed
    zfs_unload_key(&dataset).expect("Failed to unload key");
    zfs_load_key(&dataset, &key2).expect("New key should work");
}

// Note: Atomicity test with many properties is in crash_simulation.rs
