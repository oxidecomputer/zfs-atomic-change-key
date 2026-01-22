// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Edge case integration tests.
//!
//! These tests verify behavior in unusual but valid scenarios.
//!
//! Run with: `cargo test --test edge_cases -- --ignored`

mod common;

use common::{
    zfs_create_encrypted, zfs_get_property, zfs_load_key, zfs_unload_key, TestPool,
    TEST_KEY_CONTRAST,
};
use zfs_atomic_change_key::{Dataset, Key};

/// Test that property values with special characters are preserved exactly.
///
/// Property values may contain spaces, equals signs, and other characters
/// that could be mishandled by shell escaping or Lua string handling.
#[tokio::test]
#[ignore]
async fn test_property_values_with_special_characters() {
    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = Dataset::new(&format!("{}/special_char_properties", pool.name())).unwrap();

    let key1 = Key::hex(TEST_KEY_CONTRAST);
    let key2 = Key::hex([0xBB; 32]);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    let test_values = [
        ("oxide:spaces", "value with spaces"),
        ("oxide:equals", "key=value"),
        ("oxide:colons", "time:12:30:45"),
        ("oxide:slashes", "path/to/something"),
        ("oxide:mixed", "a=b c:d/e"),
    ];

    // --- Action ---
    dataset
        .change_key(key2)
        .properties(test_values)
        .await
        .expect("Key change with special character values should succeed");

    // --- Verify: Values preserved ---
    for (name, expected) in test_values {
        let actual = zfs_get_property(&dataset, name)
            .unwrap_or_else(|_| panic!("Failed to get {}", name));
        assert_eq!(
            actual, expected,
            "Property {} value not preserved: expected '{}', got '{}'",
            name, expected, actual
        );
    }

    // --- Verify: Key changed ---
    zfs_unload_key(&dataset).expect("Failed to unload key");
    let key2_for_load = Key::hex([0xBB; 32]);
    zfs_load_key(&dataset, &key2_for_load).expect("New key should work");
}

/// Test that empty property values are handled correctly.
///
/// ZFS allows empty property values, and they should be preserved exactly.
#[tokio::test]
#[ignore]
async fn test_empty_property_value() {
    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = Dataset::new(&format!("{}/empty_property_value", pool.name())).unwrap();

    let key1 = Key::hex(TEST_KEY_CONTRAST);
    let key2 = Key::hex([0xBB; 32]);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // --- Action ---
    dataset
        .change_key(key2)
        .property("oxide:empty", "")
        .await
        .expect("Key change with empty property value should succeed");

    // --- Verify: Empty value preserved ---
    let actual = zfs_get_property(&dataset, "oxide:empty").expect("Failed to get property");
    assert_eq!(actual, "", "Empty property value should be preserved");

    // --- Verify: Key changed ---
    zfs_unload_key(&dataset).expect("Failed to unload key");
    let key2_for_load = Key::hex([0xBB; 32]);
    zfs_load_key(&dataset, &key2_for_load).expect("New key should work");
}

/// Test key change with exactly one property.
///
/// This tests the boundary case of a single property update.
#[tokio::test]
#[ignore]
async fn test_single_property() {
    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = Dataset::new(&format!("{}/single_property_boundary", pool.name())).unwrap();

    let key1 = Key::hex(TEST_KEY_CONTRAST);
    let key2 = Key::hex([0xBB; 32]);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // --- Action ---
    dataset
        .change_key(key2)
        .property("oxide:only", "single")
        .await
        .expect("Key change with single property should succeed");

    // --- Verify: Property set ---
    let actual = zfs_get_property(&dataset, "oxide:only").expect("Failed to get property");
    assert_eq!(actual, "single");

    // --- Verify: Key changed ---
    zfs_unload_key(&dataset).expect("Failed to unload key");
    let key2_for_load = Key::hex([0xBB; 32]);
    zfs_load_key(&dataset, &key2_for_load).expect("New key should work");
}

/// Test that Unicode property values are handled correctly.
///
/// ZFS and Lua both support UTF-8, so Unicode values should work.
#[tokio::test]
#[ignore]
async fn test_unicode_property_values() {
    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = Dataset::new(&format!("{}/unicode_property_values", pool.name())).unwrap();

    let key1 = Key::hex(TEST_KEY_CONTRAST);
    let key2 = Key::hex([0xBB; 32]);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // Note: We avoid characters like brackets which are rejected by validation
    let test_values = [
        ("oxide:japanese", "日本語テスト"),
        ("oxide:chinese", "中文测试"),
        ("oxide:korean", "한국어 테스트"),
        ("oxide:arabic", "اختبار عربي"),
        ("oxide:math", "∑∏∫∂√∞"),
    ];

    // --- Action ---
    dataset
        .change_key(key2)
        .properties(test_values)
        .await
        .expect("Key change with Unicode values should succeed");

    // --- Verify: Unicode values preserved ---
    for (name, expected) in test_values {
        let actual = zfs_get_property(&dataset, name)
            .unwrap_or_else(|_| panic!("Failed to get {}", name));
        assert_eq!(
            actual, expected,
            "Property {} Unicode value not preserved: expected '{}', got '{}'",
            name, expected, actual
        );
    }

    // --- Verify: Key changed ---
    zfs_unload_key(&dataset).expect("Failed to unload key");
    let key2_for_load = Key::hex([0xBB; 32]);
    zfs_load_key(&dataset, &key2_for_load).expect("New key should work");
}

/// Stress test with maximum inputs to verify channel program resource limits.
///
/// This test verifies the channel program can handle:
/// - MAX_PROPERTIES (4,096) properties
/// - Property names at maximum length (247 chars)
/// - Property values at maximum length (8191 chars)
///
/// With these limits, worst-case memory usage is approximately:
///   4096 × (247 + 8191) ≈ 35MB data + Lua overhead
///
/// This provides a ~50% safety margin under the 100MB channel program limit.
///
/// Note: This test is slow (~15+ seconds) due to the large data volume.
#[tokio::test]
#[ignore]
async fn test_max_properties_max_sizes() {
    use zfs_atomic_change_key::{MAX_PROPERTIES, MAX_PROPERTY_NAME_LEN, MAX_PROPERTY_VALUE_LEN};

    // --- Setup ---
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = Dataset::new(&format!("{}/max_stress", pool.name())).unwrap();

    let key1 = Key::hex([0x11; 32]);
    let key2 = Key::hex([0x22; 32]);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // --- Setup: Generate MAX_PROPERTIES with max-size names and values ---
    // Property name strategy: "test:{index}" prefix + padding 'p' chars to reach 247
    // Property value strategy: repeat 'x' to reach 8191 chars
    let max_value = "x".repeat(MAX_PROPERTY_VALUE_LEN);

    let properties: Vec<(String, String)> = (0..MAX_PROPERTIES)
        .map(|i| {
            // "test:" = 5 chars, index can be up to 5 chars, need padding to reach 247
            let prefix = format!("test:{}", i);
            let padding_len = MAX_PROPERTY_NAME_LEN - prefix.len();
            let name = format!("{}{}", prefix, "p".repeat(padding_len));
            assert_eq!(
                name.len(),
                MAX_PROPERTY_NAME_LEN,
                "Name should be max length"
            );
            (name, max_value.clone())
        })
        .collect();

    assert_eq!(properties.len(), MAX_PROPERTIES);

    let prop_refs: Vec<(&str, &str)> = properties
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_str()))
        .collect();

    println!(
        "Testing with {} properties, each with {}-char name and {}-char value",
        MAX_PROPERTIES, MAX_PROPERTY_NAME_LEN, MAX_PROPERTY_VALUE_LEN
    );
    println!(
        "Total data size: ~{}MB",
        (MAX_PROPERTIES * (MAX_PROPERTY_NAME_LEN + MAX_PROPERTY_VALUE_LEN)) / (1024 * 1024)
    );

    // --- Action ---
    let result = dataset.change_key(key2).properties(prop_refs).await;

    match &result {
        Ok(()) => println!("Success!"),
        Err(e) => println!("Error: {}", e),
    }

    result.expect("Max-size operation should succeed within resource limits");

    // --- Verify: Spot-check properties ---
    for i in [0, MAX_PROPERTIES / 2, MAX_PROPERTIES - 1] {
        let (name, _) = &properties[i];
        let actual = zfs_get_property(&dataset, name)
            .unwrap_or_else(|_| panic!("Failed to get property {}", i));
        assert_eq!(
            actual.len(),
            MAX_PROPERTY_VALUE_LEN,
            "Property {} value should be max length",
            i
        );
    }

    // --- Verify: Key changed ---
    zfs_unload_key(&dataset).expect("Failed to unload key");
    let key2_for_load = Key::hex([0x22; 32]);
    zfs_load_key(&dataset, &key2_for_load).expect("New key should work");
}
