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
use crate::error::{ChangeKeyError, ValidationError, MAX_PROPERTIES};
use crate::execute::{execute_with_stdin, zfs_change_key_command, zfs_program_command};
use crate::validate::DatasetName;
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
// Lua Generation Helpers
// =============================================================================

/// A validated (name, value) property pair for internal use.
struct ValidatedProperty {
    name: String,
    value: String,
}

/// Generate a Lua table literal for the properties array.
///
/// Produces: `{ { name = "foo:bar", value = "baz" }, ... }`
fn properties_to_lua_table(properties: &[ValidatedProperty]) -> String {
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
fn generate_change_key_lua(
    dataset: &DatasetName,
    hex_key: &str,
    properties: &[ValidatedProperty],
) -> String {
    assert!(
        !properties.is_empty(),
        "Use direct zfs change-key path for key-only changes"
    );

    format!(
        include_str!("lua/change_key_with_props.lua"),
        dataset = dataset.as_str(),
        hex_key = hex_key,
        success_marker = SUCCESS_MARKER,
        error_marker = ERROR_MARKER,
        properties_lua = properties_to_lua_table(properties),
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
/// * `properties` - Iterator of `(name, value)` tuples for properties to set.
///   Names must be static strings in `namespace:property` format.
///   Values can be any string type.
///
/// # Errors
///
/// Returns [`ChangeKeyError`] if:
/// - A property name or value is invalid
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
/// use zfs_atomic_change_key::{DatasetName, EncryptionKey};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let key = EncryptionKey::from_hex(
///     "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
/// )?;
/// let dataset = DatasetName::new("tank/encrypted")?;
///
/// zfs_atomic_change_key::with_properties(&dataset, &key, [
///     ("oxide:epoch", "2"),
///     ("oxide:rotated_at", "2024-01-15T12:00:00Z"),
/// ]).await?;
/// # Ok(())
/// # }
/// ```
pub async fn with_properties<I, K, V>(
    dataset: &DatasetName,
    new_key: &EncryptionKey,
    properties: I,
) -> Result<(), ChangeKeyError>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    use crate::validate::{PropertyName, PropertyValue};

    // Validate and collect properties
    let properties: Vec<ValidatedProperty> = properties
        .into_iter()
        .map(|(name, value)| {
            let name_str = name.as_ref();
            PropertyName::validate(name_str).map_err(|e| {
                ChangeKeyError::validation(ValidationError::PropertyName {
                    name: name_str.to_string(),
                    source: e,
                })
            })?;
            let value_str = value.as_ref();
            PropertyValue::new(value_str).map_err(|e| {
                ChangeKeyError::validation(ValidationError::PropertyValue {
                    value: value_str.to_string(),
                    source: e,
                })
            })?;
            Ok(ValidatedProperty {
                name: name_str.to_string(),
                value: value_str.to_string(),
            })
        })
        .collect::<Result<Vec<_>, ChangeKeyError>>()?;

    // Check property count limit to ensure channel program stays within resource limits
    if properties.len() > MAX_PROPERTIES {
        return Err(ChangeKeyError::validation(ValidationError::TooManyProperties {
            count: properties.len(),
            max: MAX_PROPERTIES,
        }));
    }

    // If no properties, use direct `zfs change-key` (simpler, no channel program overhead)
    if properties.is_empty() {
        return change_key_direct(dataset, new_key).await;
    }

    // With properties, use channel program for atomic key+properties update
    change_key_with_channel_program(dataset, new_key, &properties).await
}

/// Change encryption key directly via `zfs change-key` command.
///
/// This is the fast path when no properties need to be updated atomically.
/// The key is piped via stdin to avoid exposure in process arguments.
async fn change_key_direct(
    dataset: &DatasetName,
    new_key: &EncryptionKey,
) -> Result<(), ChangeKeyError> {
    let mut hex_key = new_key.expose_secret_hex();

    // zfs change-key expects the key followed by a newline
    let mut stdin_data = hex_key.clone();
    stdin_data.push('\n');

    let mut cmd = zfs_change_key_command(dataset.as_str());
    let result = execute_with_stdin(&mut cmd, stdin_data.as_bytes()).await;

    // Zeroize key material immediately
    hex_key.zeroize();
    stdin_data.zeroize();

    result.map_err(|e| ChangeKeyError::execution(dataset.as_str(), e))?;
    Ok(())
}

/// Change encryption key with property updates via ZFS channel program.
///
/// This path is used when properties need to be updated atomically with the key change.
async fn change_key_with_channel_program(
    dataset: &DatasetName,
    new_key: &EncryptionKey,
    properties: &[ValidatedProperty],
) -> Result<(), ChangeKeyError> {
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

// =============================================================================
// Test Helpers (for integration tests)
// =============================================================================

/// Test utilities for integration tests that need to verify rollback behavior.
///
/// This module is intentionally `#[doc(hidden)]` as it bypasses validation
/// and should only be used in tests.
#[doc(hidden)]
pub mod test_helpers {
    use super::*;

    /// Generate a Lua channel program script with arbitrary properties.
    ///
    /// **WARNING**: This bypasses all validation and is only for testing.
    /// Property names and values are embedded directly into Lua - callers
    /// must ensure they don't break Lua syntax (no unescaped quotes, etc.)
    ///
    /// # Arguments
    /// * `dataset` - Dataset name (must be valid)
    /// * `hex_key` - Hex-encoded 32-byte key
    /// * `properties` - List of (name, value) pairs - NOT validated
    pub fn generate_lua_script_unchecked(
        dataset: &str,
        hex_key: &str,
        properties: &[(&str, &str)],
    ) -> String {
        // Build properties table manually
        let props_lua = if properties.is_empty() {
            "{}".to_string()
        } else {
            let entries: Vec<String> = properties
                .iter()
                .map(|(name, value)| format!("{{ name = \"{}\", value = \"{}\" }}", name, value))
                .collect();
            format!("{{\n    {}\n}}", entries.join(",\n    "))
        };

        format!(
            include_str!("lua/change_key_with_props.lua"),
            dataset = dataset,
            hex_key = hex_key,
            success_marker = SUCCESS_MARKER,
            error_marker = ERROR_MARKER,
            properties_lua = props_lua,
        )
    }
}
