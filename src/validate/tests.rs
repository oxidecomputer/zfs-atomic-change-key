// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Property-based (fuzz) tests for input validation.
//!
//! These tests use proptest to verify:
//! - Validation functions never panic on arbitrary input
//! - Dangerous characters (injection payloads) are always rejected
//! - Valid input formats are correctly accepted
//!
//! Security against Lua/shell injection is guaranteed by the VALIDATION
//! layer rejecting dangerous inputs, NOT by output escaping. These tests
//! verify that security-critical validation rules hold for all inputs.

use super::*;
use proptest::prelude::*;

// ============================================================================
// Property Name Fuzzing
// ============================================================================

proptest! {
    /// Ensure PropertyName::validate() never panics on arbitrary input.
    #[test]
    fn property_name_never_panics(s in "\\PC*") {
        let _ = Property::validate(&s);
    }

    /// Property names without a colon must be rejected.
    #[test]
    fn property_name_requires_colon(s in "[a-zA-Z0-9_.-]{1,20}") {
        // If there's no colon, it must be invalid
        if !s.contains(':') {
            prop_assert!(Property::validate(&s).is_err());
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
        prop_assert!(Property::validate(&invalid).is_err());
    }

    /// Valid namespace:property format should be accepted.
    #[test]
    fn valid_property_name_format(
        ns in "[a-z][a-z0-9_-]{0,10}",
        prop in "[a-z][a-z0-9_-]{0,10}"
    ) {
        let name = format!("{ns}:{prop}");
        prop_assert!(
            Property::validate(&name).is_ok(),
            "Valid namespace:property format should be accepted: '{}'",
            name
        );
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
                Property::validate(&malicious).is_err(),
                "Security: injection character '{}' must be rejected in property name '{}'",
                injection.escape_debug(),
                malicious.escape_debug()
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
                "Security: control character {:?} (U+{:04X}) must be rejected in property value",
                ctrl,
                *ctrl as u32
            );
        }
    }

    /// Valid property values should round-trip.
    #[test]
    fn valid_property_value_roundtrips(s in "[a-zA-Z0-9 _-]{0,50}") {
        if let Ok(val) = PropertyValue::new(&s) {
            prop_assert_eq!(val.as_ref(), s);
        }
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
                Dataset::new(&malicious).is_err(),
                "Security: Lua/shell injection payload must be rejected in dataset name: {:?}",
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
                "Security: Lua/shell injection payload must be rejected in property value: {:?}",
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
                Property::validate(&malicious).is_err(),
                "Security: Lua/shell injection payload must be rejected in property name: {:?}",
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
    assert!(Dataset::new("").is_err());
    assert!(Property::validate("").is_err());
    // Empty value is allowed
    assert!(PropertyValue::new("").is_ok());
}

#[test]
fn test_unicode_rejection() {
    // Non-ASCII characters should be rejected in dataset names
    assert!(Dataset::new("tank/데이터").is_err());
    assert!(Dataset::new("tank/données").is_err());

    // And in property names
    assert!(Property::validate("ns:données").is_err());

    // But allowed in property values (they just can't have control chars/quotes)
    // Actually, let's check - the validation only explicitly rejects quotes, backslashes, and control chars
    // Unicode letters should be fine in values
    assert!(PropertyValue::new("données").is_ok());
}

#[test]
fn test_very_long_inputs() {
    // Very long but valid dataset name (within limit)
    let long_valid = format!("tank/{}", "a".repeat(200));
    assert!(Dataset::new(&long_valid).is_ok());

    // Long property value within limit (MAX_PROPERTY_VALUE_LEN = 8191)
    let long_value = "x".repeat(8191);
    assert!(PropertyValue::new(&long_value).is_ok());

    // Exceeding limits should fail
    let too_long_value = "x".repeat(8192);
    assert!(PropertyValue::new(&too_long_value).is_err());

    let too_long_dataset = "a".repeat(256); // MAX_DATASET_NAME_LEN = 255
    assert!(Dataset::new(&too_long_dataset).is_err());
}

#[test]
fn test_special_zfs_characters() {
    // @ is NOT allowed - snapshots cannot have their encryption key changed
    assert!(Dataset::new("tank/data@snap").is_err());

    // # is NOT allowed - bookmarks cannot have their encryption key changed
    assert!(Dataset::new("tank/data#bookmark").is_err());

    // : IS allowed in dataset names (valid ZFS character)
    assert!(Dataset::new("tank/data:suffix").is_ok());

    // / at start/end is not allowed
    assert!(Dataset::new("/tank/data").is_err());
    assert!(Dataset::new("tank/data/").is_err());
}
