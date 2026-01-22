// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Lua script generation for ZFS channel programs.

use crate::channel_program::{ERROR_MARKER, SUCCESS_MARKER};
use crate::validate::Dataset;

use super::key::Key;

// =============================================================================
// Validated Property
// =============================================================================

/// A validated (name, value) property pair for internal use.
pub(super) struct ValidatedProperty {
    pub(super) name: String,
    pub(super) value: String,
}

// =============================================================================
// Lua Generation Helpers
// =============================================================================

/// Generate a Lua table literal for the properties array.
///
/// Produces: `{ { name = "foo:bar", value = "baz" }, ... }`
pub(super) fn properties_to_lua_table(properties: &[ValidatedProperty]) -> String {
    if properties.is_empty() {
        return "{}".to_string();
    }

    let entries: Vec<String> = properties
        .iter()
        .map(|prop| format!("{{ name = \"{}\", value = \"{}\" }}", prop.name, prop.value))
        .collect();

    format!("{{\n    {}\n}}", entries.join(",\n    "))
}

// =============================================================================
// Main Lua Generation
// =============================================================================

/// Generate the Lua channel program for atomic key change with property updates.
///
/// The key and other parameters are embedded directly in the script to avoid
/// exposing them in process argument lists.
///
/// # Operation Order (rollback-safe)
///
/// 1. Read current values of all properties (saved for potential rollback)
/// 2. Set all properties to new values
///    - If any fails → rollback all properties set so far, return error
/// 3. Change encryption key (point of no return)
///    - If fails → rollback all properties, return error
/// 4. Return success
///
/// This order ensures properties are set BEFORE the key change, so they can
/// be rolled back if the key change fails. The key change is the final,
/// irreversible operation.
///
/// # Panics
///
/// Panics if `properties` is empty. Callers should use the direct `zfs change-key`
/// path for key-only changes (no properties).
pub(super) fn generate_change_key_lua(
    dataset: &Dataset,
    key: &Key,
    properties: &[ValidatedProperty],
) -> String {
    assert!(
        !properties.is_empty(),
        "Use direct zfs change-key path for key-only changes"
    );

    // Get the Lua string representation of the key
    let key_lua = key.to_lua_string();
    let keyformat = key.format().as_str();

    format!(
        include_str!("../lua/change_key_with_props.lua.template"),
        dataset = dataset.as_str(),
        new_key = key_lua,
        keyformat = keyformat,
        success_marker = SUCCESS_MARKER,
        error_marker = ERROR_MARKER,
        properties_lua = properties_to_lua_table(properties),
    )
}
