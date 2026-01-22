// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Unit tests for key material handling and Lua script generation.
//!
//! These tests verify:
//! - Key format creation (hex, raw, passphrase) and validation
//! - Lua string generation for embedding keys in channel programs
//! - ChangeKeyBuilder API correctness
//! - Generated Lua script structure and rollback logic
//!
//! For integration tests that run against real ZFS, see `tests/`.

use super::lua_gen::{generate_change_key_lua, properties_to_lua_table, ValidatedProperty};
use super::*;
use crate::channel_program::{ERROR_MARKER, SUCCESS_MARKER};

// =========================================================================
// Properties-to-Lua Conversion
// =========================================================================

#[test]
fn test_properties_to_lua_table_empty() {
    assert_eq!(properties_to_lua_table(&[]), "{}");
}

#[test]
fn test_properties_to_lua_table_single() {
    let props = vec![ValidatedProperty {
        name: "oxide:epoch".to_string(),
        value: "42".to_string(),
    }];
    let lua = properties_to_lua_table(&props);
    assert!(lua.contains(r#"name = "oxide:epoch""#));
    assert!(lua.contains(r#"value = "42""#));
}

#[test]
fn test_properties_to_lua_table_multiple() {
    let props = vec![
        ValidatedProperty {
            name: "oxide:epoch".to_string(),
            value: "1".to_string(),
        },
        ValidatedProperty {
            name: "oxide:key_id".to_string(),
            value: "abc".to_string(),
        },
    ];
    let lua = properties_to_lua_table(&props);
    assert!(lua.contains(r#"name = "oxide:epoch""#));
    assert!(lua.contains(r#"name = "oxide:key_id""#));
}

// =========================================================================
// Key Material Creation & Validation
// =========================================================================

#[test]
fn test_key_material_hex() {
    let bytes = [0x12; 32];
    let key = Key::hex(bytes);
    assert_eq!(key.expose_secret(), &bytes);
    assert_eq!(key.format(), KeyFormat::Hex);
}

#[test]
fn test_key_material_raw() {
    let bytes = [0x34; 32];
    let key = Key::raw(bytes);
    assert_eq!(key.expose_secret(), &bytes);
    assert_eq!(key.format(), KeyFormat::Raw);
}

#[test]
fn test_key_material_passphrase_valid() {
    let key = Key::passphrase("secure-passphrase").unwrap();
    assert_eq!(key.format(), KeyFormat::Passphrase);
}

#[test]
fn test_key_material_passphrase_too_short() {
    let result = Key::passphrase("short");
    assert!(result.is_err());
}

#[test]
fn test_key_material_passphrase_too_long() {
    let result = Key::passphrase("a".repeat(513));
    assert!(result.is_err());
}

#[test]
fn test_key_material_passphrase_min_length() {
    let key = Key::passphrase("12345678").unwrap(); // exactly 8
    assert_eq!(key.format(), KeyFormat::Passphrase);
}

#[test]
fn test_key_material_passphrase_max_length() {
    let key = Key::passphrase("a".repeat(512)).unwrap();
    assert_eq!(key.format(), KeyFormat::Passphrase);
}

/// Verifies that debug output never leaks secret key material.
///
/// This is a security-critical invariant: if keys appear in logs or
/// debug output, they could be exfiltrated. The [REDACTED] placeholder
/// must appear instead of actual key bytes.
#[test]
fn test_key_material_debug_redacted() {
    let key = Key::hex([0u8; 32]);
    let debug = format!("{:?}", key);
    assert!(debug.contains("REDACTED"));
    assert!(!debug.contains("0000"));

    let key = Key::passphrase("my-secret-pass").unwrap();
    let debug = format!("{:?}", key);
    assert!(debug.contains("REDACTED"));
    assert!(!debug.contains("my-secret-pass"));
}

// =========================================================================
// Key-to-Lua Conversion
// =========================================================================

#[test]
fn test_key_material_to_lua_string_hex() {
    let key = Key::hex([0xAB; 32]);
    let lua = key.to_lua_string();
    // Should be 64 hex characters
    assert_eq!(lua.len(), 64);
    assert_eq!(
        lua,
        "abababababababababababababababababababababababababababababababab"
    );
}

#[test]
fn test_key_material_to_lua_string_raw() {
    let key = Key::raw([
        0x00, 0x01, 0x02, 0xFF, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    let lua = key.to_lua_string();
    // Should be Lua hex escapes
    assert!(lua.starts_with("\\x00\\x01\\x02\\xff\\xfe\\xfd"));
}

#[test]
fn test_key_material_to_lua_string_passphrase() {
    let key = Key::passphrase("my-passphrase").unwrap();
    let lua = key.to_lua_string();
    assert_eq!(lua, "my-passphrase");
}

#[test]
fn test_key_material_to_lua_string_passphrase_escapes() {
    let key = Key::passphrase("pass\"word\\test\n").unwrap();
    let lua = key.to_lua_string();
    assert!(lua.contains("\\\""));
    assert!(lua.contains("\\\\"));
    assert!(lua.contains("\\n"));
}

#[test]
fn test_key_format_as_str() {
    assert_eq!(KeyFormat::Hex.as_str(), "hex");
    assert_eq!(KeyFormat::Raw.as_str(), "raw");
    assert_eq!(KeyFormat::Passphrase.as_str(), "passphrase");
}

// =========================================================================
// ChangeKeyBuilder API
// =========================================================================

#[test]
fn test_change_key_builder_hex() {
    let dataset = Dataset::new("tank/test").unwrap();
    let key = Key::hex([0xAA; 32]);
    let builder = dataset.change_key(key);
    // Builder stores the dataset and key correctly
    let debug = format!("{:?}", builder);
    assert!(debug.contains("tank/test"));
    assert!(debug.contains("Key::Hex"));
}

#[test]
fn test_change_key_builder_with_property() {
    let dataset = Dataset::new("tank/test").unwrap();
    let builder = dataset
        .change_key(Key::hex([0xAA; 32]))
        .property("oxide:epoch", "1");
    let debug = format!("{:?}", builder);
    assert!(debug.contains("oxide:epoch"));
    assert!(debug.contains("\"1\""));
}

#[test]
fn test_change_key_builder_with_properties() {
    let dataset = Dataset::new("tank/test").unwrap();
    let builder = dataset
        .change_key(Key::hex([0xAA; 32]))
        .properties([("oxide:epoch", "1"), ("oxide:key_id", "abc")]);
    let debug = format!("{:?}", builder);
    assert!(debug.contains("oxide:epoch"));
    assert!(debug.contains("oxide:key_id"));
}

#[test]
fn test_change_key_builder_with_keylocation() {
    let dataset = Dataset::new("tank/test").unwrap();
    let builder = dataset
        .change_key(Key::hex([0xAA; 32]))
        .keylocation("file:///path/to/key");
    let debug = format!("{:?}", builder);
    assert!(debug.contains("file:///path/to/key"));
}

#[test]
fn test_change_key_builder_with_pbkdf2iters() {
    let dataset = Dataset::new("tank/test").unwrap();
    let builder = dataset
        .change_key(Key::passphrase("my-passphrase").unwrap())
        .pbkdf2iters(500_000);
    let debug = format!("{:?}", builder);
    assert!(debug.contains("500000"));
}

#[test]
fn test_change_key_builder_with_load_key_first() {
    let dataset = Dataset::new("tank/test").unwrap();
    let builder = dataset.change_key(Key::hex([0xAA; 32])).load_key_first();
    let debug = format!("{:?}", builder);
    assert!(debug.contains("load_key_first: true"));
}

// =========================================================================
// Lua Script Generation
// =========================================================================

#[test]
fn test_generate_lua_script_with_properties() {
    let dataset = Dataset::new("tank/test").unwrap();
    let key = Key::hex([
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
        0xcd, 0xef,
    ]);
    let properties = vec![
        ValidatedProperty {
            name: "oxide:epoch".to_string(),
            value: "42".to_string(),
        },
        ValidatedProperty {
            name: "oxide:updated_at".to_string(),
            value: "2024-01-15".to_string(),
        },
    ];
    let script = generate_change_key_lua(&dataset, &key, &properties);
    assert!(script.contains("tank/test"));
    assert!(script.contains("zfs.sync.change_key"));
    assert!(script.contains("oxide:epoch"));
    assert!(script.contains("42"));
    assert!(script.contains("oxide:updated_at"));
    assert!(script.contains("2024-01-15"));
    // Verify unique markers are used
    assert!(script.contains(SUCCESS_MARKER));
    assert!(script.contains(ERROR_MARKER));
    // Verify keyformat is in the script
    assert!(script.contains("keyformat = \"hex\""));
}

#[test]
fn test_generate_lua_script_with_rollback_structure() {
    let dataset = Dataset::new("tank/rollback_test").unwrap();
    let key = Key::hex([0xAA; 32]);
    let properties = vec![
        ValidatedProperty {
            name: "oxide:epoch".to_string(),
            value: "5".to_string(),
        },
        ValidatedProperty {
            name: "oxide:updated_at".to_string(),
            value: "2024-03-01".to_string(),
        },
    ];
    let script = generate_change_key_lua(&dataset, &key, &properties);

    // Verify saved_props table is present
    assert!(
        script.contains("local saved_props = {}"),
        "Script should contain saved_props table"
    );

    // Verify zfs.get_prop is used to read properties (checking for nil/unset)
    assert!(
        script.contains("zfs.get_prop(dataset,"),
        "Script should use zfs.get_prop for reading properties"
    );
    assert!(
        script.contains("== nil"),
        "Script should check for nil (unset property) from zfs.get_prop"
    );

    // Verify properties are read before being set
    let read_pos = script.find("zfs.get_prop").unwrap();
    let set_pos = script.find("zfs.sync.set_prop").unwrap();
    assert!(
        read_pos < set_pos,
        "Properties should be read before being set"
    );

    // Verify key change happens after property sets
    let key_change_pos = script.find("zfs.sync.change_key").unwrap();
    assert!(
        set_pos < key_change_pos,
        "Properties should be set before key change"
    );

    // Verify rollback function is called in the key change failure section
    let key_section = &script[script.find("Phase 3").unwrap()..];
    assert!(
        key_section.contains("rollback(#props)"),
        "Script should call rollback for key change failure"
    );
}

#[test]
fn test_generate_lua_script_rollback_structure() {
    let dataset = Dataset::new("tank/partial_rollback").unwrap();
    let key = Key::hex([0xBB; 32]);
    let properties = vec![
        ValidatedProperty {
            name: "oxide:prop1".to_string(),
            value: "val1".to_string(),
        },
        ValidatedProperty {
            name: "oxide:prop2".to_string(),
            value: "val2".to_string(),
        },
        ValidatedProperty {
            name: "oxide:prop3".to_string(),
            value: "val3".to_string(),
        },
    ];
    let script = generate_change_key_lua(&dataset, &key, &properties);

    // Verify properties table contains all properties
    assert!(script.contains(r#"name = "oxide:prop1""#));
    assert!(script.contains(r#"name = "oxide:prop2""#));
    assert!(script.contains(r#"name = "oxide:prop3""#));
    assert!(script.contains(r#"value = "val1""#));
    assert!(script.contains(r#"value = "val2""#));
    assert!(script.contains(r#"value = "val3""#));

    // Verify Lua iteration constructs are used
    assert!(script.contains("for _, prop in ipairs(props)"));
    assert!(script.contains("for i, prop in ipairs(props)"));

    // Verify shared rollback function exists
    assert!(script.contains("local function rollback(up_to_index)"));

    // Verify rollback is called for partial failures
    assert!(script.contains("rollback(i - 1)"));

    // Verify rollback is called for key change failure
    assert!(script.contains("rollback(#props)"));
}

#[test]
fn test_generate_lua_script_single_property() {
    let dataset = Dataset::new("tank/single").unwrap();
    let key = Key::hex([0xCC; 32]);
    let properties = vec![ValidatedProperty {
        name: "oxide:single".to_string(),
        value: "value".to_string(),
    }];
    let script = generate_change_key_lua(&dataset, &key, &properties);

    // Verify properties table contains the property
    assert!(script.contains(r#"name = "oxide:single""#));
    assert!(script.contains(r#"value = "value""#));

    // Verify iteration over properties
    assert!(script.contains("for _, prop in ipairs(props)"));
}

#[test]
fn test_generate_lua_script_raw_key_format() {
    let dataset = Dataset::new("tank/raw_key").unwrap();
    let key = Key::raw([0xDD; 32]);
    let properties = vec![ValidatedProperty {
        name: "oxide:epoch".to_string(),
        value: "1".to_string(),
    }];
    let script = generate_change_key_lua(&dataset, &key, &properties);

    // Verify raw keyformat is used
    assert!(script.contains("keyformat = \"raw\""));
    // Verify key is encoded as Lua hex escapes
    assert!(script.contains("\\xdd"));
}

#[test]
fn test_generate_lua_script_passphrase_key_format() {
    let dataset = Dataset::new("tank/passphrase_key").unwrap();
    let key = Key::passphrase("my-secure-passphrase").unwrap();
    let properties = vec![ValidatedProperty {
        name: "oxide:epoch".to_string(),
        value: "1".to_string(),
    }];
    let script = generate_change_key_lua(&dataset, &key, &properties);

    // Verify passphrase keyformat is used
    assert!(script.contains("keyformat = \"passphrase\""));
    // Verify passphrase is in the script
    assert!(script.contains("my-secure-passphrase"));
}

// =========================================================================
// Insta Snapshot Tests for Generated Lua Scripts
// =========================================================================
// These tests use insta to capture the full generated Lua scripts.
// If the script generation changes, run `cargo insta review` to update.
// Note: "snapshot" here refers to insta snapshots, not ZFS snapshots.

#[test]
fn test_insta_snapshot_single_property_script() {
    let dataset = Dataset::new("tank/encrypted").unwrap();
    let key = Key::hex([
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
        0xcd, 0xef,
    ]);
    let properties = vec![ValidatedProperty {
        name: "oxide:epoch".to_string(),
        value: "1".to_string(),
    }];
    let script = generate_change_key_lua(&dataset, &key, &properties);
    insta::assert_snapshot!(script);
}

#[test]
fn test_insta_snapshot_multiple_properties_script() {
    let dataset = Dataset::new("rpool/encrypted/data").unwrap();
    let key = Key::hex([
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
        0xcd, 0xef,
    ]);
    let properties = vec![
        ValidatedProperty {
            name: "oxide:epoch".to_string(),
            value: "42".to_string(),
        },
        ValidatedProperty {
            name: "oxide:key_id".to_string(),
            value: "key-abc-123".to_string(),
        },
        ValidatedProperty {
            name: "oxide:rotated_at".to_string(),
            value: "2024-01-15T12:00:00Z".to_string(),
        },
    ];
    let script = generate_change_key_lua(&dataset, &key, &properties);
    insta::assert_snapshot!(script);
}
