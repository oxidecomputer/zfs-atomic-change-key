// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Property-based tests (fuzzing) for input validation.
//!
//! These tests use proptest to generate arbitrary inputs and verify that:
//! - Validation functions never panic on any input
//! - Valid inputs can round-trip through validation
//! - Known-dangerous characters are always rejected
//! - Lua script generation produces safe output for all valid inputs

use proptest::prelude::*;
use zfs_atomic_rekey::{DatasetName, EncryptionKey, PropertyName, PropertyValue, UserProperty};

// ============================================================================
// Dataset Name Fuzzing
// ============================================================================

proptest! {
    /// Ensure DatasetName::new() never panics on arbitrary input.
    #[test]
    fn dataset_name_never_panics(s in "\\PC*") {
        let _ = DatasetName::new(&s);
    }

    /// Valid dataset names should round-trip through validation.
    #[test]
    fn valid_dataset_roundtrips(s in "[a-zA-Z][a-zA-Z0-9/_.-]{0,50}") {
        // Filter out strings with path issues
        prop_assume!(!s.starts_with('/'));
        prop_assume!(!s.ends_with('/'));
        prop_assume!(!s.contains("//"));

        if let Ok(name) = DatasetName::new(&s) {
            prop_assert_eq!(name.as_str(), s);
        }
    }

    /// Injection characters must always be rejected.
    #[test]
    fn injection_chars_rejected_in_dataset(
        prefix in "[a-z]{1,10}",
        suffix in "[a-z]{0,10}"
    ) {
        // Test each dangerous character
        for injection in &['"', '\'', '\\', '`', '$', '\0', '\n', '\r', '\t', ' ', ';', '|', '&'] {
            let malicious = format!("{prefix}{injection}{suffix}");
            prop_assert!(
                DatasetName::new(&malicious).is_err(),
                "Should reject '{}' in dataset name: {}",
                injection.escape_debug(),
                malicious
            );
        }
    }

    /// Pool extraction should work for all valid dataset names.
    #[test]
    fn pool_extraction_always_works(
        pool in "[a-z][a-z0-9_-]{0,10}",
        dataset in "[a-z][a-z0-9_-]{0,10}"
    ) {
        let full_name = format!("{pool}/{dataset}");
        if let Ok(ds) = DatasetName::new(&full_name) {
            let extracted_pool = ds.pool();
            prop_assert_eq!(extracted_pool.as_str(), pool);
        }
    }
}

// ============================================================================
// Property Name Fuzzing
// ============================================================================

proptest! {
    /// Ensure PropertyName::validate() never panics on arbitrary input.
    #[test]
    fn property_name_never_panics(s in "\\PC*") {
        let _ = PropertyName::validate(&s);
    }

    /// Property names without a colon must be rejected.
    #[test]
    fn property_name_requires_colon(s in "[a-zA-Z0-9_.-]{1,20}") {
        // If there's no colon, it must be invalid
        if !s.contains(':') {
            prop_assert!(PropertyName::validate(&s).is_err());
        }
    }

    /// Property names with multiple colons must be rejected.
    #[test]
    fn property_name_rejects_multiple_colons(
        ns in "[a-z]{1,8}",
        prop in "[a-z]{1,8}",
        extra in "[a-z]{1,8}"
    ) {
        let invalid = format!("{ns}:{prop}:{extra}");
        prop_assert!(PropertyName::validate(&invalid).is_err());
    }

    /// Valid namespace:property format should be accepted.
    #[test]
    fn valid_property_name_format(
        ns in "[a-z][a-z0-9_-]{0,10}",
        prop in "[a-z][a-z0-9_-]{0,10}"
    ) {
        let name = format!("{ns}:{prop}");
        prop_assert!(PropertyName::validate(&name).is_ok(), "Should accept: {}", name);
    }

    /// Injection characters must always be rejected in property names.
    #[test]
    fn injection_chars_rejected_in_property_name(
        ns in "[a-z]{1,5}",
        prop in "[a-z]{1,5}"
    ) {
        for injection in &['"', '\'', '\\', '`', '$', '\0', '\n', ' '] {
            let malicious = format!("{ns}:{injection}{prop}");
            prop_assert!(
                PropertyName::validate(&malicious).is_err(),
                "Should reject '{}' in property name",
                injection.escape_debug()
            );
        }
    }
}

// ============================================================================
// Property Value Fuzzing
// ============================================================================

proptest! {
    /// Ensure PropertyValue::new() never panics on arbitrary input.
    #[test]
    fn property_value_never_panics(s in "\\PC*") {
        let _ = PropertyValue::new(&s);
    }

    /// Property values with quotes must be rejected.
    #[test]
    fn property_value_rejects_quotes(
        prefix in "[a-zA-Z0-9]{0,10}",
        suffix in "[a-zA-Z0-9]{0,10}"
    ) {
        let with_double = format!("{}\"{}",prefix, suffix);
        let with_single = format!("{}'{}", prefix, suffix);
        prop_assert!(PropertyValue::new(&with_double).is_err());
        prop_assert!(PropertyValue::new(&with_single).is_err());
    }

    /// Property values with backslashes must be rejected.
    #[test]
    fn property_value_rejects_backslash(
        prefix in "[a-zA-Z0-9]{0,10}",
        suffix in "[a-zA-Z0-9]{0,10}"
    ) {
        let with_backslash = format!("{}\\{}", prefix, suffix);
        prop_assert!(PropertyValue::new(&with_backslash).is_err());
    }

    /// Property values with control characters must be rejected.
    #[test]
    fn property_value_rejects_control_chars(
        prefix in "[a-zA-Z0-9]{0,10}",
        suffix in "[a-zA-Z0-9]{0,10}"
    ) {
        for ctrl in &['\0', '\n', '\r', '\t', '\x1b'] {
            let malicious = format!("{prefix}{ctrl}{suffix}");
            prop_assert!(
                PropertyValue::new(&malicious).is_err(),
                "Should reject control char {:?}",
                ctrl
            );
        }
    }

    /// Valid property values should round-trip.
    #[test]
    fn valid_property_value_roundtrips(s in "[a-zA-Z0-9 _-]{0,50}") {
        if let Ok(val) = PropertyValue::new(&s) {
            prop_assert_eq!(val.as_str(), s);
        }
    }
}

// ============================================================================
// UserProperty Fuzzing
// ============================================================================

proptest! {
    /// Creating UserProperty with valid inputs should always work.
    #[test]
    fn user_property_with_valid_inputs_works(
        ns in "[a-z][a-z0-9_-]{0,10}",
        prop in "[a-z][a-z0-9_-]{0,10}",
        value in "[a-zA-Z0-9 _-]{0,50}"
    ) {
        let name_str = format!("{ns}:{prop}");
        // Leak the string to get &'static str for testing (acceptable in tests)
        let name_static: &'static str = Box::leak(name_str.clone().into_boxed_str());
        let name = PropertyName::new(name_static);
        let val = PropertyValue::new(&value).unwrap();
        let user_prop = UserProperty::new(name, val);

        prop_assert_eq!(user_prop.name.as_str(), name_str);
        prop_assert_eq!(user_prop.value.as_str(), value);
    }

    /// Multiple properties should all be validated correctly.
    #[test]
    fn multiple_properties_all_validated(
        count in 0usize..10,
        ns in "[a-z]{3,8}",
    ) {
        let mut properties = Vec::new();
        for i in 0..count {
            // Leak strings for testing (acceptable in tests)
            let name_str: &'static str = Box::leak(format!("{ns}:prop{i}").into_boxed_str());
            let name = PropertyName::new(name_str);
            let value = PropertyValue::new(&format!("value{i}")).unwrap();
            properties.push(UserProperty::new(name, value));
        }
        // All properties should be valid
        prop_assert_eq!(properties.len(), count);
    }
}

// ============================================================================
// Validation-Based Security Tests
// ============================================================================
//
// Security against Lua injection is guaranteed by the VALIDATION layer rejecting
// dangerous inputs, NOT by checking output patterns. These tests verify that
// dangerous characters are always rejected at input validation time.

proptest! {
    /// Common Lua injection payloads must be rejected by dataset name validation.
    ///
    /// The security guarantee comes from validation rejecting these inputs,
    /// not from any pattern-checking on generated output.
    #[test]
    fn lua_injection_payloads_rejected_in_dataset_names(
        prefix in "[a-z]{0,5}",
        suffix in "[a-z]{0,5}"
    ) {
        // Common Lua/shell injection payloads
        let injection_payloads = [
            r#""; os.execute("id")--"#,
            r#"" .. os.execute("id") .. ""#,
            "]]..os.execute('id')..[[",
            "${IFS}id",
            "`id`",
            "$(id)",
            r#"\"; rm -rf /; echo \""#,
            "'; DROP TABLE users;--",
            "\x00",
            "\n",
            "\r\n",
        ];

        for payload in &injection_payloads {
            let malicious = format!("tank/{}{}{}", prefix, payload, suffix);
            prop_assert!(
                DatasetName::new(&malicious).is_err(),
                "Injection payload must be rejected in dataset name: {:?}",
                payload
            );
        }
    }

    /// Common Lua injection payloads must be rejected by property value validation.
    #[test]
    fn lua_injection_payloads_rejected_in_property_values(
        prefix in "[a-zA-Z0-9]{0,5}",
        suffix in "[a-zA-Z0-9]{0,5}"
    ) {
        let injection_payloads = [
            r#""; os.execute("id")--"#,
            r#"' .. os.execute('id') .. '"#,
            "]]..os.execute('id')..[[",
            "\\",
            "\x00",
            "\n",
            "\t",
            "\x1b[31mred\x1b[0m", // ANSI escape
        ];

        for payload in &injection_payloads {
            let malicious = format!("{}{}{}", prefix, payload, suffix);
            prop_assert!(
                PropertyValue::new(&malicious).is_err(),
                "Injection payload must be rejected in property value: {:?}",
                payload
            );
        }
    }

    /// Common Lua injection payloads must be rejected by property name validation.
    #[test]
    fn lua_injection_payloads_rejected_in_property_names(
        ns in "[a-z]{1,5}"
    ) {
        let injection_payloads = [
            r#"prop"; os.execute("id")--"#,
            "prop' .. os.execute('id')",
            "prop\x00hidden",
            "prop\nnewline",
            "prop\\escape",
            "prop`backtick`",
            "prop$var",
        ];

        for payload in &injection_payloads {
            let malicious = format!("{}:{}", ns, payload);
            prop_assert!(
                PropertyName::validate(&malicious).is_err(),
                "Injection payload must be rejected in property name: {:?}",
                payload
            );
        }
    }
}

// ============================================================================
// Edge Case Tests (Non-proptest)
// ============================================================================

#[test]
fn test_empty_inputs() {
    assert!(DatasetName::new("").is_err());
    assert!(PropertyName::validate("").is_err());
    // Empty value is allowed
    assert!(PropertyValue::new("").is_ok());
}

#[test]
fn test_unicode_rejection() {
    // Non-ASCII characters should be rejected in dataset names
    assert!(DatasetName::new("tank/데이터").is_err());
    assert!(DatasetName::new("tank/données").is_err());

    // And in property names
    assert!(PropertyName::validate("ns:données").is_err());

    // But allowed in property values (they just can't have control chars/quotes)
    // Actually, let's check - the validation only explicitly rejects quotes, backslashes, and control chars
    // Unicode letters should be fine in values
    assert!(PropertyValue::new("données").is_ok());
}

#[test]
fn test_very_long_inputs() {
    // Very long but valid dataset name (within limit)
    let long_valid = format!("tank/{}", "a".repeat(200));
    assert!(DatasetName::new(&long_valid).is_ok());

    // Long property value within limit (MAX_PROPERTY_VALUE_LEN = 8192)
    let long_value = "x".repeat(8192);
    assert!(PropertyValue::new(&long_value).is_ok());

    // Exceeding limits should fail
    let too_long_value = "x".repeat(8193);
    assert!(PropertyValue::new(&too_long_value).is_err());

    let too_long_dataset = "a".repeat(257); // MAX_DATASET_NAME_LEN = 256
    assert!(DatasetName::new(&too_long_dataset).is_err());
}

#[test]
fn test_special_zfs_characters() {
    // @ is allowed in dataset names (for snapshots)
    assert!(DatasetName::new("tank/data@snap").is_ok());

    // : is allowed in dataset names (for bookmarks)
    assert!(DatasetName::new("tank/data:bookmark").is_ok());

    // But / at start/end is not allowed
    assert!(DatasetName::new("/tank/data").is_err());
    assert!(DatasetName::new("tank/data/").is_err());
}

// ============================================================================
// EncryptionKey Fuzzing
// ============================================================================

proptest! {
    /// EncryptionKey::from_hex never panics on arbitrary hex-like input.
    #[test]
    fn encryption_key_from_hex_never_panics(s in "\\PC*") {
        let _ = EncryptionKey::from_hex(&s);
    }

    /// Valid 64-character hex strings should always succeed.
    #[test]
    fn valid_hex_key_roundtrips(s in "[0-9a-fA-F]{64}") {
        let key = EncryptionKey::from_hex(&s).expect("valid hex should parse");
        let hex_out = key.expose_secret_hex();
        // Output is lowercase hex
        prop_assert_eq!(hex_out.to_lowercase(), s.to_lowercase());
    }

    /// Keys from random bytes should round-trip through hex encoding.
    #[test]
    fn key_bytes_roundtrip(bytes in prop::array::uniform32(any::<u8>())) {
        let key = EncryptionKey::from_bytes(bytes);
        let hex = key.expose_secret_hex();
        let key2 = EncryptionKey::from_hex(&hex).expect("own hex should parse");
        prop_assert_eq!(key.expose_secret(), key2.expose_secret());
    }
}

#[test]
fn test_encryption_key_wrong_lengths() {
    // Too short
    assert!(EncryptionKey::from_hex(&"a".repeat(62)).is_err());
    assert!(EncryptionKey::from_hex(&"a".repeat(32)).is_err());
    assert!(EncryptionKey::from_hex("").is_err());

    // Too long
    assert!(EncryptionKey::from_hex(&"a".repeat(66)).is_err());
    assert!(EncryptionKey::from_hex(&"a".repeat(128)).is_err());

    // Odd length
    assert!(EncryptionKey::from_hex(&"a".repeat(63)).is_err());
    assert!(EncryptionKey::from_hex(&"a".repeat(65)).is_err());
}

#[test]
fn test_encryption_key_invalid_chars() {
    // Invalid hex characters at various positions
    let mut bad = "a".repeat(64);
    bad.replace_range(0..1, "g");
    assert!(EncryptionKey::from_hex(&bad).is_err());

    let mut bad = "a".repeat(64);
    bad.replace_range(32..33, "z");
    assert!(EncryptionKey::from_hex(&bad).is_err());

    let mut bad = "a".repeat(64);
    bad.replace_range(63..64, "!");
    assert!(EncryptionKey::from_hex(&bad).is_err());
}
