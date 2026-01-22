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
use zfs_atomic_change_key::{with_properties, ChangeKeyOptions, DatasetName, KeyMaterial};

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

    let key1 = KeyMaterial::hex([0xAA; 32]);
    let key2 = KeyMaterial::hex([0xBB; 32]);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // Test various special characters that might cause issues
    let test_values = [
        ("oxide:spaces", "value with spaces"),
        ("oxide:equals", "key=value"),
        ("oxide:colons", "time:12:30:45"),
        ("oxide:slashes", "path/to/something"),
        ("oxide:mixed", "a=b c:d/e"),
    ];

    let options = ChangeKeyOptions::new(key2).build().unwrap();
    with_properties(&dataset, &options, test_values)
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
    let key2_for_load = KeyMaterial::hex([0xBB; 32]);
    zfs_load_key(&dataset, &key2_for_load).expect("New key should work");
}

/// Test that empty property values are handled correctly.
///
/// ZFS allows empty property values, and they should be preserved exactly.
#[tokio::test]
#[ignore]
async fn test_empty_property_value() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/empty_val", pool.name())).unwrap();

    let key1 = KeyMaterial::hex([0xAA; 32]);
    let key2 = KeyMaterial::hex([0xBB; 32]);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // Set a property to empty string
    let options = ChangeKeyOptions::new(key2).build().unwrap();
    with_properties(&dataset, &options, [("oxide:empty", "")])
        .await
        .expect("Key change with empty property value should succeed");

    // Verify empty value is preserved
    let actual = zfs_get_property(&dataset, "oxide:empty").expect("Failed to get property");
    assert_eq!(actual, "", "Empty property value should be preserved");

    // Verify key was changed
    zfs_unload_key(&dataset).expect("Failed to unload key");
    let key2_for_load = KeyMaterial::hex([0xBB; 32]);
    zfs_load_key(&dataset, &key2_for_load).expect("New key should work");
}

/// Test key change with exactly one property.
///
/// This tests the boundary case of a single property update.
#[tokio::test]
#[ignore]
async fn test_single_property() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/single_prop", pool.name())).unwrap();

    let key1 = KeyMaterial::hex([0xAA; 32]);
    let key2 = KeyMaterial::hex([0xBB; 32]);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // Set exactly one property
    let options = ChangeKeyOptions::new(key2).build().unwrap();
    with_properties(&dataset, &options, [("oxide:only", "single")])
        .await
        .expect("Key change with single property should succeed");

    // Verify property was set
    let actual = zfs_get_property(&dataset, "oxide:only").expect("Failed to get property");
    assert_eq!(actual, "single");

    // Verify key was changed
    zfs_unload_key(&dataset).expect("Failed to unload key");
    let key2_for_load = KeyMaterial::hex([0xBB; 32]);
    zfs_load_key(&dataset, &key2_for_load).expect("New key should work");
}

/// Test that Unicode property values are handled correctly.
///
/// ZFS and Lua both support UTF-8, so Unicode values should work.
#[tokio::test]
#[ignore]
async fn test_unicode_property_values() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/unicode", pool.name())).unwrap();

    let key1 = KeyMaterial::hex([0xAA; 32]);
    let key2 = KeyMaterial::hex([0xBB; 32]);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // Test various Unicode strings
    // Note: We avoid characters like brackets which are rejected by validation
    let test_values = [
        ("oxide:japanese", "日本語テスト"),
        ("oxide:chinese", "中文测试"),
        ("oxide:korean", "한국어 테스트"),
        ("oxide:arabic", "اختبار عربي"),
        ("oxide:math", "∑∏∫∂√∞"),
    ];

    let options = ChangeKeyOptions::new(key2).build().unwrap();
    with_properties(&dataset, &options, test_values)
        .await
        .expect("Key change with Unicode values should succeed");

    // Verify all values preserved exactly
    for (name, expected) in test_values {
        let actual = zfs_get_property(&dataset, name).expect(&format!("Failed to get {}", name));
        assert_eq!(
            actual, expected,
            "Property {} Unicode value not preserved: expected '{}', got '{}'",
            name, expected, actual
        );
    }

    // Verify key was changed
    zfs_unload_key(&dataset).expect("Failed to unload key");
    let key2_for_load = KeyMaterial::hex([0xBB; 32]);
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

    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/max_stress", pool.name())).unwrap();

    let key1 = KeyMaterial::hex([0x11; 32]);
    let key2 = KeyMaterial::hex([0x22; 32]);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // Generate MAX_PROPERTIES properties with max-size names and values
    // Property name format: "test:{index}{padding}" to reach 247 chars
    // Property value: 8191 'x' characters
    let max_value = "x".repeat(MAX_PROPERTY_VALUE_LEN);

    let properties: Vec<(String, String)> = (0..MAX_PROPERTIES)
        .map(|i| {
            // "test:" = 5 chars, index can be up to 5 chars, need padding to reach 247
            let prefix = format!("test:{}", i);
            let padding_len = MAX_PROPERTY_NAME_LEN - prefix.len();
            let name = format!("{}{}", prefix, "p".repeat(padding_len));
            assert_eq!(name.len(), MAX_PROPERTY_NAME_LEN, "Name should be max length");
            (name, max_value.clone())
        })
        .collect();

    assert_eq!(properties.len(), MAX_PROPERTIES);

    // Convert to references for with_properties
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

    // This should succeed without hitting resource limits
    let options = ChangeKeyOptions::new(key2).build().unwrap();
    let result = with_properties(&dataset, &options, prop_refs).await;

    match &result {
        Ok(()) => println!("Success!"),
        Err(e) => println!("Error: {}", e),
    }

    result.expect("Max-size operation should succeed within resource limits");

    // Spot-check a few properties to verify they were set correctly
    for i in [0, MAX_PROPERTIES / 2, MAX_PROPERTIES - 1] {
        let (name, _) = &properties[i];
        let actual = zfs_get_property(&dataset, name)
            .expect(&format!("Failed to get property {}", i));
        assert_eq!(
            actual.len(),
            MAX_PROPERTY_VALUE_LEN,
            "Property {} value should be max length",
            i
        );
    }

    // Verify key was changed
    zfs_unload_key(&dataset).expect("Failed to unload key");
    let key2_for_load = KeyMaterial::hex([0x22; 32]);
    zfs_load_key(&dataset, &key2_for_load).expect("New key should work");
}
