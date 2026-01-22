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
use crate::execute::{
    execute_with_stdin, format_key_for_stdin, zfs_change_key_command, zfs_program_command,
};
use crate::validate::DatasetName;
use zeroize::{Zeroize, ZeroizeOnDrop};

// =============================================================================
// Key Format Types
// =============================================================================

/// The format of encryption key material.
///
/// ZFS supports three key formats that determine how key material is
/// interpreted when loading or changing encryption keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFormat {
    /// Hexadecimal encoding: 64 hex characters representing 32 bytes.
    Hex,
    /// Raw binary: exactly 32 bytes of key material.
    Raw,
    /// Passphrase: 8-512 byte string processed through PBKDF2.
    Passphrase,
}

impl KeyFormat {
    /// Return the ZFS property value for this key format.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Hex => "hex",
            Self::Raw => "raw",
            Self::Passphrase => "passphrase",
        }
    }
}

impl std::fmt::Display for KeyFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// =============================================================================
// Key Material
// =============================================================================

/// Key material with automatic secure zeroing on drop.
///
/// Uses the `zeroize` crate for all variants to ensure key material
/// is securely cleared from memory using volatile writes and memory barriers.
///
/// Note: `Clone` is intentionally not derived to prevent accidental
/// key duplication. If you need to duplicate a key (rare), explicitly
/// extract and re-wrap the key material.
#[derive(Zeroize, ZeroizeOnDrop)]
pub enum KeyMaterial {
    /// 32 raw bytes (keyformat=raw).
    Raw([u8; 32]),
    /// 32 bytes stored internally, encoded as 64 hex chars (keyformat=hex).
    Hex([u8; 32]),
    /// 8-512 byte passphrase (keyformat=passphrase, PBKDF2 processed).
    /// Note: zeroize crate supports String natively.
    Passphrase(String),
}

impl KeyMaterial {
    /// Create hex-format key material from 32 bytes.
    ///
    /// The bytes will be hex-encoded when passed to ZFS.
    pub fn hex(bytes: [u8; 32]) -> Self {
        Self::Hex(bytes)
    }

    /// Create raw-format key material from 32 bytes.
    ///
    /// The bytes will be passed directly to ZFS without encoding.
    pub fn raw(bytes: [u8; 32]) -> Self {
        Self::Raw(bytes)
    }

    /// Create passphrase key material.
    ///
    /// The passphrase must be 8-512 bytes. ZFS processes it through PBKDF2
    /// with the dataset's configured iteration count.
    pub fn passphrase(s: impl Into<String>) -> Result<Self, ValidationError> {
        let s = s.into();
        if s.len() < 8 || s.len() > 512 {
            return Err(ValidationError::PassphraseLengthInvalid { len: s.len() });
        }
        Ok(Self::Passphrase(s))
    }

    /// Return the ZFS keyformat for this key material.
    pub fn format(&self) -> KeyFormat {
        match self {
            Self::Raw(_) => KeyFormat::Raw,
            Self::Hex(_) => KeyFormat::Hex,
            Self::Passphrase(_) => KeyFormat::Passphrase,
        }
    }

    /// Expose the raw bytes of the key (for Raw and Hex variants).
    ///
    /// # Security
    ///
    /// This method exposes the secret key material directly.
    ///
    /// # Panics
    ///
    /// Panics if called on a Passphrase variant.
    pub fn expose_secret(&self) -> &[u8; 32] {
        match self {
            Self::Raw(bytes) | Self::Hex(bytes) => bytes,
            Self::Passphrase(_) => panic!("expose_secret() not available for Passphrase"),
        }
    }

    /// Encode key material as a Lua string literal (without quotes).
    ///
    /// # Security
    ///
    /// The returned string contains key material and MUST be zeroized after use.
    fn to_lua_string(&self) -> String {
        match self {
            Self::Hex(bytes) => {
                // 64 hex characters, safe for Lua strings
                hex::encode(bytes)
            }
            Self::Raw(bytes) => {
                // Encode as Lua hex escapes: \xAA\xBB\xCC...
                // This ensures binary data is safely embedded in Lua strings
                bytes.iter().map(|b| format!("\\x{:02x}", b)).collect()
            }
            Self::Passphrase(s) => {
                // Escape special Lua characters
                escape_lua_string(s)
            }
        }
    }
}

impl std::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print actual key material
        match self {
            Self::Raw(_) => f.write_str("KeyMaterial::Raw([REDACTED])"),
            Self::Hex(_) => f.write_str("KeyMaterial::Hex([REDACTED])"),
            Self::Passphrase(_) => f.write_str("KeyMaterial::Passphrase([REDACTED])"),
        }
    }
}

/// Escape a string for safe embedding in a Lua double-quoted string.
fn escape_lua_string(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => result.push_str("\\\\"),
            '"' => result.push_str("\\\""),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            '\0' => result.push_str("\\0"),
            c if c.is_control() => {
                // Escape other control chars as \xNN
                for byte in c.to_string().bytes() {
                    result.push_str(&format!("\\x{:02x}", byte));
                }
            }
            c => result.push(c),
        }
    }
    result
}

// =============================================================================
// Change Key Options
// =============================================================================

/// Options for a ZFS change-key operation.
///
/// Use [`ChangeKeyOptions::new`] to create options with the new key material,
/// then chain builder methods to configure additional options.
///
/// # Example
///
/// ```
/// use zfs_atomic_change_key::{KeyMaterial, ChangeKeyOptions};
///
/// // Simple key change
/// let key = KeyMaterial::hex([0xAA; 32]);
/// let options = ChangeKeyOptions::new(key).build().unwrap();
///
/// // Passphrase with custom PBKDF2 iterations
/// let key = KeyMaterial::passphrase("my-secure-passphrase").unwrap();
/// let options = ChangeKeyOptions::new(key)
///     .pbkdf2iters(500_000)
///     .build()
///     .unwrap();
/// ```
pub struct ChangeKeyOptions {
    key: KeyMaterial,
    keylocation: Option<String>,
    pbkdf2iters: Option<u32>,
    load_key_first: bool,
}

impl ChangeKeyOptions {
    /// Create options for changing to a new encryption key.
    pub fn new(key: KeyMaterial) -> ChangeKeyOptionsBuilder {
        ChangeKeyOptionsBuilder {
            key,
            keylocation: None,
            pbkdf2iters: None,
            load_key_first: false,
        }
    }

    /// Get the key material.
    pub fn key(&self) -> &KeyMaterial {
        &self.key
    }

    /// Get the keylocation setting, if specified.
    pub fn keylocation(&self) -> Option<&str> {
        self.keylocation.as_deref()
    }

    /// Get the PBKDF2 iteration count, if specified.
    pub fn pbkdf2iters(&self) -> Option<u32> {
        self.pbkdf2iters
    }

    /// Whether to load the key before changing (-l flag).
    pub fn load_key_first(&self) -> bool {
        self.load_key_first
    }
}

impl std::fmt::Debug for ChangeKeyOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangeKeyOptions")
            .field("key", &self.key)
            .field("keylocation", &self.keylocation)
            .field("pbkdf2iters", &self.pbkdf2iters)
            .field("load_key_first", &self.load_key_first)
            .finish()
    }
}

/// Builder for [`ChangeKeyOptions`].
pub struct ChangeKeyOptionsBuilder {
    key: KeyMaterial,
    keylocation: Option<String>,
    pbkdf2iters: Option<u32>,
    load_key_first: bool,
}

impl ChangeKeyOptionsBuilder {
    /// Set the key location (e.g., "prompt", "file:///path/to/key", "https://...").
    ///
    /// Valid values:
    /// - `"prompt"` - prompt for key on stdin
    /// - `"file:///path/to/keyfile"` - read key from file
    /// - `"https://..."` - fetch key from URL
    pub fn keylocation(mut self, loc: impl Into<String>) -> Self {
        self.keylocation = Some(loc.into());
        self
    }

    /// Set the PBKDF2 iteration count for passphrase keys.
    ///
    /// Only valid when using `KeyMaterial::Passphrase`. The default is 350,000.
    /// Higher values increase security but slow down key derivation.
    pub fn pbkdf2iters(mut self, iters: u32) -> Self {
        self.pbkdf2iters = Some(iters);
        self
    }

    /// Load the encryption key before changing (-l flag).
    ///
    /// Use this when the key is not currently loaded and the dataset has
    /// a keylocation that can provide the old key (e.g., file://).
    pub fn load_key_first(mut self) -> Self {
        self.load_key_first = true;
        self
    }

    /// Build the options, validating all settings.
    pub fn build(self) -> Result<ChangeKeyOptions, ValidationError> {
        // Validate keylocation format if specified
        if let Some(ref loc) = self.keylocation {
            if !is_valid_keylocation(loc) {
                return Err(ValidationError::InvalidKeylocation {
                    value: loc.clone(),
                });
            }
        }

        // Validate pbkdf2iters is only used with passphrase
        if self.pbkdf2iters.is_some() {
            if !matches!(self.key, KeyMaterial::Passphrase(_)) {
                return Err(ValidationError::Pbkdf2ItersRequiresPassphrase);
            }
        }

        Ok(ChangeKeyOptions {
            key: self.key,
            keylocation: self.keylocation,
            pbkdf2iters: self.pbkdf2iters,
            load_key_first: self.load_key_first,
        })
    }
}

/// Validate that a keylocation value is valid.
fn is_valid_keylocation(loc: &str) -> bool {
    loc == "prompt" || loc.starts_with("file://") || loc.starts_with("https://")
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
    key: &KeyMaterial,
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
        include_str!("lua/change_key_with_props.lua"),
        dataset = dataset.as_str(),
        new_key = key_lua,
        keyformat = keyformat,
        success_marker = SUCCESS_MARKER,
        error_marker = ERROR_MARKER,
        properties_lua = properties_to_lua_table(properties),
    )
}

// =============================================================================
// Public API
// =============================================================================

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
/// * `options` - Key change options (key material, keylocation, pbkdf2iters, etc.)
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
/// use zfs_atomic_change_key::{DatasetName, KeyMaterial, ChangeKeyOptions};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let key = KeyMaterial::hex([0x01; 32]);
/// let options = ChangeKeyOptions::new_key(key).build()?;
/// let dataset = DatasetName::new("tank/encrypted")?;
///
/// zfs_atomic_change_key::with_properties(&dataset, &options, [
///     ("oxide:epoch", "2"),
///     ("oxide:rotated_at", "2024-01-15T12:00:00Z"),
/// ]).await?;
/// # Ok(())
/// # }
/// ```
pub async fn with_properties<I, K, V>(
    dataset: &DatasetName,
    options: &ChangeKeyOptions,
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
        return change_key_direct(dataset, options).await;
    }

    // With properties, use channel program for atomic key+properties update
    change_key_with_channel_program(dataset, options, &properties).await
}

/// Change encryption key directly via `zfs change-key` command.
///
/// This is the fast path when no properties need to be updated atomically.
/// The key is piped via stdin to avoid exposure in process arguments.
async fn change_key_direct(
    dataset: &DatasetName,
    options: &ChangeKeyOptions,
) -> Result<(), ChangeKeyError> {
    // Format the key for stdin
    let mut stdin_data = format_key_for_stdin(options.key());

    let mut cmd = zfs_change_key_command(dataset.as_str(), options);
    let result = execute_with_stdin(&mut cmd, &stdin_data).await;

    // Zeroize stdin data immediately after use
    stdin_data.zeroize();

    result.map_err(|e| ChangeKeyError::execution(dataset.as_str(), e))?;
    Ok(())
}

/// Change encryption key with property updates via ZFS channel program.
///
/// This path is used when properties need to be updated atomically with the key change.
async fn change_key_with_channel_program(
    dataset: &DatasetName,
    options: &ChangeKeyOptions,
    properties: &[ValidatedProperty],
) -> Result<(), ChangeKeyError> {
    let key = options.key();
    let pool = dataset.pool();

    // Generate the Lua script with embedded key
    let mut lua_script = generate_change_key_lua(dataset, key, properties);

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
            new_key = hex_key,
            keyformat = "hex",
            success_marker = SUCCESS_MARKER,
            error_marker = ERROR_MARKER,
            properties_lua = props_lua,
        )
    }
}
