// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Atomic key change with property updates via ZFS channel programs.
//!
//! This module provides functions to atomically change a ZFS dataset's encryption
//! key while updating user properties in the same operation. The implementation
//! uses ZFS channel programs to ensure all changes occur within a single
//! transaction group (txg).
//!
//! # Atomicity Guarantees
//!
//! - **Application-level rollback**: If any operation fails (property set or key
//!   change), all property changes are rolled back to their original values.
//! - **Crash atomicity**: If the system crashes before the txg commits, no changes
//!   persist (guaranteed by ZFS).
//! - **Isolation**: No other admin operations can interfere during execution
//!   (guaranteed by ZFS channel programs).
//!
//! # Security
//!
//! The encryption key is never exposed in process argument lists. It is embedded
//! in a dynamically-generated Lua script and piped via stdin. All inputs are
//! validated to prevent Lua injection attacks.

use crate::channel_program::{parse_channel_program_output, ERROR_MARKER, SUCCESS_MARKER};
use crate::error::ChangeKeyError;
use crate::execute::{execute_with_stdin, zfs_program_command};
use crate::validate::{DatasetName, UserProperty};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A 256-bit encryption key.
///
/// This type ensures the key material is securely zeroed when dropped,
/// using the `zeroize` crate with volatile writes and memory barriers.
///
/// Note: `Clone` is intentionally not derived to prevent accidental
/// key duplication. If you need to duplicate a key (rare), use:
/// `EncryptionKey::from_bytes(*original.expose_secret())`
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EncryptionKey([u8; 32]);

impl EncryptionKey {
    /// Create an encryption key from raw bytes.
    ///
    /// Use this when you have key material from a secure source like a KMS or
    /// key derivation function. For keys stored as hex strings, use [`from_hex`]
    /// instead.
    ///
    /// [`from_hex`]: Self::from_hex
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Create an encryption key from a hex string.
    ///
    /// The string must be exactly 64 hex characters (32 bytes).
    pub fn from_hex(hex_str: &str) -> Result<Self, hex::FromHexError> {
        let bytes = hex::decode(hex_str)?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| hex::FromHexError::InvalidStringLength)?;
        Ok(Self(arr))
    }

    /// Expose the key as a hex string.
    ///
    /// # Security
    ///
    /// This method exposes the secret key material. The returned `String`
    /// should be zeroized after use to prevent key material from lingering
    /// in memory.
    pub fn expose_secret_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Expose the raw bytes of the key.
    ///
    /// # Security
    ///
    /// This method exposes the secret key material directly.
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the actual key
        f.debug_struct("EncryptionKey")
            .field("value", &"[REDACTED]")
            .finish()
    }
}

// =============================================================================
// Lua Template Constants
// =============================================================================

/// Lua script header with variable declarations (no properties version).
const LUA_HEADER_NO_PROPS: &str = r#"-- Dynamically generated change-key script (no properties)
-- Parameters are embedded to avoid exposing key in process arguments

local dataset = "{dataset}"
local new_key = "{hex_key}"
local SUCCESS = "{success_marker}"
local ERROR = "{error_marker}"
local err
"#;

/// Lua script header with variable declarations (with properties version).
const LUA_HEADER_WITH_PROPS: &str = r#"
-- Dynamically generated change-key script with rollback support
-- Parameters are embedded to avoid exposing key in process arguments

local dataset = "{dataset}"
local new_key = "{hex_key}"
local SUCCESS = "{success_marker}"
local ERROR = "{error_marker}"
local err
"#;

/// Lua code to verify dataset exists.
const LUA_VERIFY_EXISTS: &str = r#"
-- Verify dataset exists
if not zfs.exists(dataset) then
    return {
        [ERROR] = "Dataset does not exist: " .. dataset
    }
end
"#;

/// Lua code to change the encryption key.
const LUA_CHANGE_KEY: &str = r#"
-- Change the encryption key (format is "hex" for hex-encoded key)
err = zfs.sync.change_key(dataset, new_key, "hex")
if err ~= 0 then
    return {
        [ERROR] = "Failed to change key",
        error_code = err
    }
end
"#;

/// Lua code for successful return.
const LUA_RETURN_SUCCESS: &str = r#"
return {
    [SUCCESS] = true,
    dataset = dataset
}
"#;

// =============================================================================
// Lua Generation Helpers
// =============================================================================

use crate::validate::PropertyName;

/// Convert a property name to a safe Lua variable name.
///
/// Replaces `:` with `_` since colons aren't valid in Lua identifiers.
fn lua_var_name(prop: &PropertyName) -> String {
    prop.as_str().replace(':', "_")
}

/// Generate Lua code to read current property values into `saved_props`.
///
/// The `zfs.get_prop` function returns "-" for unset user properties,
/// so we only store actual values.
fn build_read_properties_lua(properties: &[UserProperty]) -> String {
    properties
        .iter()
        .map(|prop| {
            let name = prop.name.as_str();
            let var = lua_var_name(&prop.name);
            format!(
                r#"
-- Read current value of {name}
local val_{var} = zfs.get_prop(dataset, "{name}")
if val_{var} ~= "-" then
    saved_props["{name}"] = val_{var}
end
"#
            )
        })
        .collect()
}

/// Generate Lua code to rollback a slice of properties.
///
/// Used for partial rollback when a property set fails.
fn build_partial_rollback_lua(properties: &[UserProperty], indent: &str) -> String {
    properties
        .iter()
        .map(|prop| {
            let name = prop.name.as_str();
            format!(
                r#"{indent}if saved_props["{name}"] then
{indent}    zfs.sync.set_prop(dataset, "{name}", saved_props["{name}"])
{indent}end
"#
            )
        })
        .collect()
}

/// Generate Lua code to set properties with partial rollback on failure.
///
/// Each property set includes rollback code for all properties set before it.
fn build_set_properties_lua(properties: &[UserProperty]) -> String {
    properties
        .iter()
        .enumerate()
        .map(|(i, prop)| {
            let name = prop.name.as_str();
            let value = prop.value.as_str();

            // Generate rollback code for properties set so far (0..i)
            let rollback_already_set = if i == 0 {
                "    -- No properties set yet, nothing to rollback".to_string()
            } else {
                build_partial_rollback_lua(&properties[..i], "    ")
            };

            format!(
                r#"
-- Set property: {name}
err = zfs.sync.set_prop(dataset, "{name}", "{value}")
if err ~= 0 then
    -- Rollback properties set so far (best effort)
{rollback_already_set}
    return {{ [ERROR] = "Failed to set {name}", error_code = err }}
end
"#
            )
        })
        .collect()
}

/// Generate Lua code to rollback all properties.
///
/// Used when the key change fails after all properties have been set.
fn build_rollback_lua(properties: &[UserProperty]) -> String {
    build_partial_rollback_lua(properties, "    ")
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
fn generate_change_key_lua(
    dataset: &DatasetName,
    hex_key: &str,
    properties: &[UserProperty],
) -> String {
    // If no properties, generate a simpler script without rollback logic
    if properties.is_empty() {
        let header = LUA_HEADER_NO_PROPS
            .replace("{dataset}", dataset.as_str())
            .replace("{hex_key}", hex_key)
            .replace("{success_marker}", SUCCESS_MARKER)
            .replace("{error_marker}", ERROR_MARKER);

        return format!("{header}{LUA_VERIFY_EXISTS}{LUA_CHANGE_KEY}{LUA_RETURN_SUCCESS}");
    }

    // Build header
    let header = LUA_HEADER_WITH_PROPS
        .replace("{dataset}", dataset.as_str())
        .replace("{hex_key}", hex_key)
        .replace("{success_marker}", SUCCESS_MARKER)
        .replace("{error_marker}", ERROR_MARKER);

    // Build property handling sections
    let read_properties_code = build_read_properties_lua(properties);
    let set_properties_code = build_set_properties_lua(properties);
    let rollback_code = build_rollback_lua(properties);

    format!(
        r#"{header}{LUA_VERIFY_EXISTS}
-- Phase 1: Read current property values for potential rollback
local saved_props = {{}}
{read_properties_code}
-- Phase 2: Set all properties to new values
{set_properties_code}
-- Phase 3: Change the encryption key (point of no return)
err = zfs.sync.change_key(dataset, new_key, "hex")
if err ~= 0 then
    -- Key change failed - rollback all properties (best effort)
{rollback_code}
    return {{
        [ERROR] = "Failed to change key",
        error_code = err
    }}
end
{LUA_RETURN_SUCCESS}"#
    )
}

/// Atomically change the encryption key and set user properties.
///
/// This operation uses a ZFS channel program to ensure the key change and all
/// property updates occur in the same transaction group (txg), providing
/// atomicity guarantees.
///
/// # Operation Order
///
/// Properties are set BEFORE the key change to enable application-level rollback:
///
/// 1. Read current values of all properties (saved for potential rollback)
/// 2. Set all properties to new values
///    - If any property set fails → rollback all properties set so far, return error
/// 3. Change encryption key (point of no return)
///    - If key change fails → rollback all properties, return error
/// 4. Return success
///
/// This ensures that if any operation fails, properties are restored to their
/// original values. The key change is the final, irreversible operation.
///
/// # Atomicity Guarantees
///
/// - **Application-level rollback**: If any operation fails, all property changes
///   are rolled back to their original values (best effort).
/// - **Crash atomicity**: If the system crashes before the transaction group (txg)
///   commits, no changes persist. This is guaranteed by ZFS.
/// - **Isolation**: No other admin operations can interfere during execution.
///   This is guaranteed by ZFS channel programs.
///
/// Note: The key change itself cannot be rolled back once it succeeds.
///
/// # Arguments
///
/// * `dataset` - A validated dataset name
/// * `new_key` - The new 256-bit encryption key
/// * `properties` - User properties to set atomically with the key change
///
/// # Errors
///
/// Returns [`ChangeKeyError`] if:
/// - The `zfs program` command fails to execute
/// - The dataset does not exist
/// - The dataset is not encrypted
/// - Any property fails to be set (properties set before the failure are rolled back)
/// - The key change operation fails (all properties are rolled back)
///
/// # Security
///
/// The key is embedded in a dynamically-generated Lua script and piped to
/// `zfs program` via stdin. The key never appears in process argument lists.
/// The dataset name and property names/values are validated to prevent Lua
/// injection attacks.
///
/// # Example
///
/// ```no_run
/// use zfs_atomic_rekey::{
///     change_key_with_properties, EncryptionKey, DatasetName,
///     PropertyName, PropertyValue, UserProperty,
/// };
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let key = EncryptionKey::from_hex(
///     "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
/// )?;
/// let dataset = DatasetName::new("tank/encrypted")?;
///
/// let properties = vec![
///     UserProperty::new(
///         PropertyName::new("oxide:epoch")?,
///         PropertyValue::new("2")?,
///     ),
///     UserProperty::new(
///         PropertyName::new("oxide:updated_at")?,
///         PropertyValue::new("2024-01-15T12:00:00Z")?,
///     ),
/// ];
///
/// change_key_with_properties(&dataset, &key, &properties).await?;
/// # Ok(())
/// # }
/// ```
pub async fn change_key_with_properties(
    dataset: &DatasetName,
    new_key: &EncryptionKey,
    properties: &[UserProperty],
) -> Result<(), ChangeKeyError> {
    // Extract pool name from validated dataset path
    let pool = dataset.pool();

    // Generate the Lua script with embedded key
    let mut lua_script = generate_change_key_lua(dataset, &new_key.expose_secret_hex(), properties);

    // Execute the channel program
    let mut cmd = zfs_program_command(pool.as_str());
    let output = execute_with_stdin(&mut cmd, lua_script.as_bytes()).await;

    // Zeroize the script immediately after use to clear key material from memory
    lua_script.zeroize();

    let output = output.map_err(|e| ChangeKeyError::execution(dataset.as_str(), e))?;

    // Parse the output for errors
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    parse_channel_program_output(&stdout, &stderr)
        .map_err(|msg| ChangeKeyError::channel_program(dataset.as_str(), msg))?;

    Ok(())
}

#[cfg(test)]
mod tests;
