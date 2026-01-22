// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Key material types for ZFS encryption operations.

use crate::error::ValidationError;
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

/// Encryption key material with automatic secure zeroing on drop.
///
/// Used with [`Dataset::change_key`](crate::Dataset::change_key) to rotate
/// ZFS encryption keys. Supports three formats matching ZFS keyformat options.
///
/// # Security
///
/// - Memory is securely zeroed on drop via [`zeroize`]
/// - `Clone` is intentionally not derived to prevent accidental duplication
/// - `Debug` output is redacted to prevent accidental logging
///
/// # Example
///
/// ```
/// use zfs_atomic_change_key::Key;
///
/// // From raw bytes
/// let key = Key::hex([0xAA; 32]);
///
/// // From passphrase (8-512 bytes)
/// let key = Key::passphrase("my-secure-passphrase")?;
/// # Ok::<(), zfs_atomic_change_key::ValidationError>(())
/// ```
#[derive(Zeroize, ZeroizeOnDrop)]
pub enum Key {
    /// 32 raw bytes (keyformat=raw).
    Raw([u8; 32]),
    /// 32 bytes stored internally, encoded as 64 hex chars (keyformat=hex).
    Hex([u8; 32]),
    /// 8-512 byte passphrase (keyformat=passphrase, PBKDF2 processed).
    /// Note: zeroize crate supports String natively.
    Passphrase(String),
}

impl Key {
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
    /// with the dataset's configured iteration count (default 350,000).
    ///
    /// Use [`ChangeKey::pbkdf2iters`](crate::ChangeKey::pbkdf2iters) to customize
    /// the iteration count when changing keys.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError::PassphraseLengthInvalid`] if the passphrase
    /// is shorter than 8 bytes or longer than 512 bytes.
    pub fn passphrase(s: impl Into<String>) -> Result<Self, ValidationError> {
        let s = s.into();
        if s.len() < 8 || s.len() > 512 {
            return Err(ValidationError::PassphraseLengthInvalid { len: s.len() });
        }
        Ok(Self::Passphrase(s))
    }

    /// Return the [`KeyFormat`] for this key material.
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
    pub(super) fn to_lua_string(&self) -> String {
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

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print actual key material
        match self {
            Self::Raw(_) => f.write_str("Key::Raw([REDACTED])"),
            Self::Hex(_) => f.write_str("Key::Hex([REDACTED])"),
            Self::Passphrase(_) => f.write_str("Key::Passphrase([REDACTED])"),
        }
    }
}

// =============================================================================
// Lua String Escaping
// =============================================================================

/// Escape a string for safe embedding in a Lua double-quoted string.
pub(super) fn escape_lua_string(s: &str) -> String {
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
