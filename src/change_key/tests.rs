use super::*;
use crate::validate::{PropertyName, PropertyValue};

#[test]
fn test_lua_var_name_replaces_colons() {
    let prop = PropertyName::new("oxide:epoch").unwrap();
    assert_eq!(lua_var_name(&prop), "oxide_epoch");
}

#[test]
fn test_lua_var_name_with_underscores() {
    let prop = PropertyName::new("my_app:key_version").unwrap();
    assert_eq!(lua_var_name(&prop), "my_app_key_version");
}

#[test]
fn test_lua_var_name_long_names() {
    let prop = PropertyName::new("mycompany:encryption_key_rotation_timestamp").unwrap();
    assert_eq!(
        lua_var_name(&prop),
        "mycompany_encryption_key_rotation_timestamp"
    );
}

#[test]
fn test_encryption_key_from_hex() {
    let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let key = EncryptionKey::from_hex(hex).unwrap();
    assert_eq!(key.expose_secret_hex(), hex);
}

#[test]
fn test_encryption_key_invalid_length() {
    let hex = "0123456789abcdef"; // Too short
    assert!(EncryptionKey::from_hex(hex).is_err());
}

#[test]
fn test_encryption_key_debug_redacted() {
    let key = EncryptionKey::from_bytes([0u8; 32]);
    let debug = format!("{:?}", key);
    assert!(debug.contains("REDACTED"));
    assert!(!debug.contains("0000"));
}

#[test]
fn test_key_from_invalid_hex_chars() {
    // Invalid hex characters
    assert!(EncryptionKey::from_hex(&"g".repeat(64)).is_err());
    assert!(EncryptionKey::from_hex(&"G".repeat(64)).is_err());
    assert!(EncryptionKey::from_hex(&"!".repeat(64)).is_err());
}

#[test]
fn test_key_from_odd_length_hex() {
    // Odd length hex string (65 chars)
    let odd_hex = format!("{}0", "a".repeat(64));
    assert!(EncryptionKey::from_hex(&odd_hex).is_err());
}

#[test]
fn test_key_from_empty_hex() {
    assert!(EncryptionKey::from_hex("").is_err());
}

#[test]
fn test_key_from_too_long_hex() {
    // 128 hex chars (64 bytes) - too long
    assert!(EncryptionKey::from_hex(&"a".repeat(128)).is_err());
}

#[test]
fn test_key_expose_secret_returns_correct_bytes() {
    let bytes = [
        0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x07, 0x08,
    ];
    let key = EncryptionKey::from_bytes(bytes);
    assert_eq!(key.expose_secret(), &bytes);
}

#[test]
fn test_key_hex_roundtrip() {
    let original_hex = "deadbeefcafebabe1234567890abcdef0123456789abcdef0123456789abcdef";
    let key = EncryptionKey::from_hex(original_hex).unwrap();
    assert_eq!(key.expose_secret_hex(), original_hex);
}

#[test]
fn test_key_case_insensitive_hex() {
    let lower = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let upper = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    let mixed = "0123456789AbCdEf0123456789aBcDeF0123456789ABcdef0123456789abcDEF";

    let key_lower = EncryptionKey::from_hex(lower).unwrap();
    let key_upper = EncryptionKey::from_hex(upper).unwrap();
    let key_mixed = EncryptionKey::from_hex(mixed).unwrap();

    // All should decode to the same bytes
    assert_eq!(key_lower.expose_secret(), key_upper.expose_secret());
    assert_eq!(key_lower.expose_secret(), key_mixed.expose_secret());
}

#[test]
fn test_generate_lua_script_with_properties() {
    let dataset = DatasetName::new("tank/test").unwrap();
    let properties = vec![
        UserProperty::new(
            PropertyName::new("oxide:epoch").unwrap(),
            PropertyValue::new("42").unwrap(),
        ),
        UserProperty::new(
            PropertyName::new("oxide:updated_at").unwrap(),
            PropertyValue::new("2024-01-15").unwrap(),
        ),
    ];
    let script = generate_change_key_lua(
        &dataset,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        &properties,
    );
    assert!(script.contains("tank/test"));
    assert!(script.contains("zfs.sync.change_key"));
    assert!(script.contains("oxide:epoch"));
    assert!(script.contains("42"));
    assert!(script.contains("oxide:updated_at"));
    assert!(script.contains("2024-01-15"));
    // Verify unique markers are used
    assert!(script.contains(SUCCESS_MARKER));
    assert!(script.contains(ERROR_MARKER));
}

#[test]
fn test_generate_lua_script_no_properties() {
    let dataset = DatasetName::new("tank/test").unwrap();
    let script = generate_change_key_lua(
        &dataset,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        &[],
    );
    assert!(script.contains("tank/test"));
    assert!(script.contains("zfs.sync.change_key"));
    // No properties should be set
    assert!(!script.contains("zfs.sync.set_prop"));
    // Verify unique markers are used
    assert!(script.contains(SUCCESS_MARKER));
    assert!(script.contains(ERROR_MARKER));
    // No rollback logic needed without properties
    assert!(!script.contains("saved_props"));
}

#[test]
fn test_generate_lua_script_with_rollback_structure() {
    let dataset = DatasetName::new("tank/rollback_test").unwrap();
    let properties = vec![
        UserProperty::new(
            PropertyName::new("oxide:epoch").unwrap(),
            PropertyValue::new("5").unwrap(),
        ),
        UserProperty::new(
            PropertyName::new("oxide:updated_at").unwrap(),
            PropertyValue::new("2024-03-01").unwrap(),
        ),
    ];
    let script = generate_change_key_lua(
        &dataset,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        &properties,
    );

    // Verify saved_props table is present
    assert!(
        script.contains("local saved_props = {}"),
        "Script should contain saved_props table"
    );

    // Verify zfs.get_prop is used to read properties (checking for "-" unset marker)
    assert!(
        script.contains("zfs.get_prop(dataset,"),
        "Script should use zfs.get_prop for reading properties"
    );
    assert!(
        script.contains("~= \"-\""),
        "Script should check for unset property marker"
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

    // Verify rollback code is present in the key change failure section
    let key_section = &script[script.find("Phase 3").unwrap()..];
    assert!(
        key_section.contains("zfs.sync.set_prop"),
        "Script should contain rollback code for key change failure"
    );
}

#[test]
fn test_generate_lua_script_rollback_on_property_failure() {
    let dataset = DatasetName::new("tank/partial_rollback").unwrap();
    let properties = vec![
        UserProperty::new(
            PropertyName::new("oxide:prop1").unwrap(),
            PropertyValue::new("val1").unwrap(),
        ),
        UserProperty::new(
            PropertyName::new("oxide:prop2").unwrap(),
            PropertyValue::new("val2").unwrap(),
        ),
        UserProperty::new(
            PropertyName::new("oxide:prop3").unwrap(),
            PropertyValue::new("val3").unwrap(),
        ),
    ];
    let script = generate_change_key_lua(
        &dataset,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        &properties,
    );

    // First property failure has no rollback (nothing set yet)
    assert!(
        script.contains("-- No properties set yet, nothing to rollback"),
        "First property should have no rollback comment"
    );

    // Second property failure should rollback first property
    // Third property failure should rollback first and second properties
    // Verify partial rollback code exists for each property by counting occurrences
    let set_prop_in_error_blocks = script.matches("Failed to set oxide:prop").count();
    assert_eq!(
        set_prop_in_error_blocks, 3,
        "Should have error handling for all 3 properties"
    );

    // Verify rollback for key change failure includes all properties
    // The rollback code appears in the section after "Phase 3"
    let key_change_pos = script.find("Phase 3").unwrap();
    let key_change_section = &script[key_change_pos..];

    // All three properties should be in the rollback section
    assert!(
        key_change_section.contains("saved_props[\"oxide:prop1\"]"),
        "Key change rollback should include prop1"
    );
    assert!(
        key_change_section.contains("saved_props[\"oxide:prop2\"]"),
        "Key change rollback should include prop2"
    );
    assert!(
        key_change_section.contains("saved_props[\"oxide:prop3\"]"),
        "Key change rollback should include prop3"
    );
}

#[test]
fn test_generate_lua_script_single_property_rollback() {
    let dataset = DatasetName::new("tank/single").unwrap();
    let properties = vec![UserProperty::new(
        PropertyName::new("oxide:single").unwrap(),
        PropertyValue::new("value").unwrap(),
    )];
    let script = generate_change_key_lua(
        &dataset,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        &properties,
    );

    // Verify the single property is read
    assert!(script.contains("zfs.get_prop(dataset, \"oxide:single\")"));

    // Verify the single property is set
    assert!(script.contains("zfs.sync.set_prop(dataset, \"oxide:single\", \"value\")"));

    // Verify rollback for key change failure
    assert!(
        script.contains("if saved_props[\"oxide:single\"]"),
        "Key change rollback should check for saved single property"
    );
}

// =========================================================================
// Snapshot tests for generated Lua scripts
// =========================================================================
// These tests use insta to capture the full generated Lua scripts.
// If the script generation changes, run `cargo insta review` to update.

/// Use a fixed key for snapshot tests to ensure reproducibility.
const SNAPSHOT_TEST_KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn test_snapshot_lua_no_properties() {
    let dataset = DatasetName::new("tank/encrypted").unwrap();
    let script = generate_change_key_lua(&dataset, SNAPSHOT_TEST_KEY, &[]);
    insta::assert_snapshot!(script);
}

#[test]
fn test_snapshot_lua_single_property() {
    let dataset = DatasetName::new("tank/encrypted").unwrap();
    let properties = vec![UserProperty::new(
        PropertyName::new("oxide:epoch").unwrap(),
        PropertyValue::new("1").unwrap(),
    )];
    let script = generate_change_key_lua(&dataset, SNAPSHOT_TEST_KEY, &properties);
    insta::assert_snapshot!(script);
}

#[test]
fn test_snapshot_lua_multiple_properties() {
    let dataset = DatasetName::new("rpool/encrypted/data").unwrap();
    let properties = vec![
        UserProperty::new(
            PropertyName::new("oxide:epoch").unwrap(),
            PropertyValue::new("42").unwrap(),
        ),
        UserProperty::new(
            PropertyName::new("oxide:key_id").unwrap(),
            PropertyValue::new("key-abc-123").unwrap(),
        ),
        UserProperty::new(
            PropertyName::new("oxide:rotated_at").unwrap(),
            PropertyValue::new("2024-01-15T12:00:00Z").unwrap(),
        ),
    ];
    let script = generate_change_key_lua(&dataset, SNAPSHOT_TEST_KEY, &properties);
    insta::assert_snapshot!(script);
}
