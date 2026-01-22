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

// =============================================================================
// Change Key Builder (Fluent API)
// =============================================================================

/// Builder for atomic key change operations with optional property updates.
///
/// Created by calling [`DatasetName::change_key`]. Supports a fluent API for
/// configuring the key change operation, then awaited to execute.
///
/// # Example
///
/// ```no_run
/// use zfs_atomic_change_key::{DatasetName, KeyMaterial};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let dataset = DatasetName::new("tank/encrypted")?;
///
/// // Simple key change
/// dataset.change_key(KeyMaterial::hex([0xAA; 32])).await?;
///
/// // Key change with properties
/// dataset.change_key(KeyMaterial::hex([0xBB; 32]))
///     .property("oxide:epoch", "2")
///     .property("oxide:rotated_at", "2024-01-15")
///     .await?;
///
/// // Passphrase with custom PBKDF2 iterations
/// dataset.change_key(KeyMaterial::passphrase("secure-passphrase")?)
///     .pbkdf2iters(500_000)
///     .await?;
/// # Ok(())
/// # }
/// ```
pub struct ChangeKeyBuilder<'a> {
    dataset: &'a DatasetName,
    key: KeyMaterial,
    keylocation: Option<String>,
    pbkdf2iters: Option<u32>,
    load_key_first: bool,
    properties: Vec<(String, String)>,
}

impl<'a> ChangeKeyBuilder<'a> {
    /// Create a new builder for changing a dataset's encryption key.
    fn new(dataset: &'a DatasetName, key: KeyMaterial) -> Self {
        Self {
            dataset,
            key,
            keylocation: None,
            pbkdf2iters: None,
            load_key_first: false,
            properties: Vec::new(),
        }
    }

    /// Add a single property to set atomically with the key change.
    ///
    /// Property names must be in `namespace:property` format (e.g., `oxide:epoch`).
    ///
    /// Can be chained multiple times:
    /// ```no_run
    /// # use zfs_atomic_change_key::{DatasetName, KeyMaterial};
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// # let dataset = DatasetName::new("tank/test")?;
    /// dataset.change_key(KeyMaterial::hex([0xAA; 32]))
    ///     .property("oxide:epoch", "2")
    ///     .property("oxide:rotated_at", "2024-01-15")
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn property(mut self, name: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        self.properties
            .push((name.as_ref().to_string(), value.as_ref().to_string()));
        self
    }

    /// Add multiple properties to set atomically with the key change.
    ///
    /// Accepts any iterator of `(name, value)` pairs:
    /// ```no_run
    /// # use zfs_atomic_change_key::{DatasetName, KeyMaterial};
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// # let dataset = DatasetName::new("tank/test")?;
    /// dataset.change_key(KeyMaterial::hex([0xAA; 32]))
    ///     .properties([
    ///         ("oxide:epoch", "2"),
    ///         ("oxide:rotated_at", "2024-01-15"),
    ///     ])
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn properties<I, K, V>(mut self, props: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        for (name, value) in props {
            self.properties
                .push((name.as_ref().to_string(), value.as_ref().to_string()));
        }
        self
    }

    /// Set the key location (e.g., "prompt", "file:///path/to/key", "https://...").
    ///
    /// Valid values:
    /// - `"prompt"` - prompt for key on stdin
    /// - `"file:///path/to/keyfile"` - read key from file
    /// - `"https://..."` - fetch key from URL
    ///
    /// **Note**: keylocation only works via the direct path (no properties).
    /// If properties are specified, keylocation will be silently ignored.
    pub fn keylocation(mut self, loc: impl Into<String>) -> Self {
        self.keylocation = Some(loc.into());
        self
    }

    /// Set the PBKDF2 iteration count for passphrase keys.
    ///
    /// Only valid when using `KeyMaterial::Passphrase`. The default is 350,000.
    /// Higher values increase security but slow down key derivation.
    ///
    /// **Note**: pbkdf2iters only works via the direct path (no properties).
    /// Passphrase format cannot be used with the channel program path.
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

    /// Execute the key change operation.
    ///
    /// This validates all options and performs the key change atomically.
    /// If properties are specified, they are set in the same transaction
    /// as the key change via a ZFS channel program.
    pub async fn execute(self) -> Result<(), ChangeKeyError> {
        use crate::validate::{PropertyName, PropertyValue};

        // Validate keylocation format if specified
        if let Some(ref loc) = self.keylocation {
            if !is_valid_keylocation(loc) {
                return Err(ChangeKeyError::validation(
                    ValidationError::InvalidKeylocation { value: loc.clone() },
                ));
            }
        }

        // Validate pbkdf2iters is only used with passphrase
        if self.pbkdf2iters.is_some() && !matches!(self.key, KeyMaterial::Passphrase(_)) {
            return Err(ChangeKeyError::validation(
                ValidationError::Pbkdf2ItersRequiresPassphrase,
            ));
        }

        // Validate and collect properties
        let properties: Vec<ValidatedProperty> = self
            .properties
            .into_iter()
            .map(|(name, value)| {
                PropertyName::validate(&name).map_err(|e| {
                    ChangeKeyError::validation(ValidationError::PropertyName {
                        name: name.clone(),
                        source: e,
                    })
                })?;
                PropertyValue::new(&value).map_err(|e| {
                    ChangeKeyError::validation(ValidationError::PropertyValue {
                        value: value.clone(),
                        source: e,
                    })
                })?;
                Ok(ValidatedProperty { name, value })
            })
            .collect::<Result<Vec<_>, ChangeKeyError>>()?;

        // Check property count limit to ensure channel program stays within resource limits
        if properties.len() > MAX_PROPERTIES {
            return Err(ChangeKeyError::validation(
                ValidationError::TooManyProperties {
                    count: properties.len(),
                    max: MAX_PROPERTIES,
                },
            ));
        }

        // If no properties, use direct `zfs change-key` (simpler, no channel program overhead)
        if properties.is_empty() {
            return change_key_direct(
                self.dataset,
                &self.key,
                self.keylocation.as_deref(),
                self.pbkdf2iters,
                self.load_key_first,
            )
            .await;
        }

        // With properties, use channel program for atomic key+properties update
        change_key_with_channel_program(self.dataset, &self.key, &properties).await
    }
}

impl<'a> std::future::IntoFuture for ChangeKeyBuilder<'a> {
    type Output = Result<(), ChangeKeyError>;
    type IntoFuture =
        std::pin::Pin<Box<dyn std::future::Future<Output = Self::Output> + Send + 'a>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.execute())
    }
}

impl std::fmt::Debug for ChangeKeyBuilder<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangeKeyBuilder")
            .field("dataset", &self.dataset)
            .field("key", &self.key)
            .field("keylocation", &self.keylocation)
            .field("pbkdf2iters", &self.pbkdf2iters)
            .field("load_key_first", &self.load_key_first)
            .field("properties", &self.properties)
            .finish()
    }
}

// =============================================================================
// DatasetName Extension for Fluent API
// =============================================================================

impl DatasetName {
    /// Start building a key change operation for this dataset.
    ///
    /// Returns a [`ChangeKeyBuilder`] that can be configured with properties
    /// and options, then awaited to execute.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use zfs_atomic_change_key::{DatasetName, KeyMaterial};
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let dataset = DatasetName::new("tank/encrypted")?;
    ///
    /// // Simple key change
    /// dataset.change_key(KeyMaterial::hex([0xAA; 32])).await?;
    ///
    /// // With properties
    /// dataset.change_key(KeyMaterial::hex([0xBB; 32]))
    ///     .property("oxide:epoch", "2")
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn change_key(&self, key: KeyMaterial) -> ChangeKeyBuilder<'_> {
        ChangeKeyBuilder::new(self, key)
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
// Internal Implementation Functions
// =============================================================================

/// Change encryption key directly via `zfs change-key` command.
///
/// This is the fast path when no properties need to be updated atomically.
/// The key is piped via stdin to avoid exposure in process arguments.
async fn change_key_direct(
    dataset: &DatasetName,
    key: &KeyMaterial,
    keylocation: Option<&str>,
    pbkdf2iters: Option<u32>,
    load_key_first: bool,
) -> Result<(), ChangeKeyError> {
    // Format the key for stdin
    let mut stdin_data = format_key_for_stdin(key);

    let mut cmd = zfs_change_key_command(
        dataset.as_str(),
        key,
        keylocation,
        pbkdf2iters,
        load_key_first,
    );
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
    key: &KeyMaterial,
    properties: &[ValidatedProperty],
) -> Result<(), ChangeKeyError> {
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
