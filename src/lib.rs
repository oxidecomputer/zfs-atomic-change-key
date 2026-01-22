// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Atomic ZFS encryption key changes with property updates.
//!
//! This crate provides [`Dataset::change_key`] for atomically rotating ZFS
//! encryption keys while updating user properties (like `oxide:epoch` for
//! key versioning). When properties are included, the operation uses a ZFS
//! channel program to ensure all changes occur within a single transaction
//! group (txg).
//!
//! # Quick Start
//!
//! ```no_run
//! use zfs_atomic_change_key::{Dataset, Key};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let dataset = Dataset::new("tank/secure-data")?;
//!
//! // Key change with property updates (atomic via channel program)
//! dataset.change_key(Key::hex([0x01; 32]))
//!     .property("oxide:epoch", "2")
//!     .property("oxide:rotated_at", "2024-01-15")
//!     .await?;
//!
//! // Key-only change (direct zfs change-key, faster)
//! dataset.change_key(Key::hex([0xAA; 32])).await?;
//! # Ok(())
//! # }
//! ```
//!
//! # Key Formats
//!
//! Three key formats are supported via the [`Key`] enum:
//!
//! - [`Key::hex`] - 32 bytes encoded as 64 hex characters
//! - [`Key::raw`] - 32 raw bytes (binary)
//! - [`Key::passphrase`] - 8-512 byte string processed through PBKDF2
//!
//! # Atomicity
//!
//! With properties, the crate generates a Lua channel program that:
//! 1. Saves current property values (for rollback)
//! 2. Sets all properties to new values
//! 3. Changes the encryption key (point of no return)
//!
//! If any step fails before the key change, properties are rolled back.
//! The key change is the final, irreversible commit point.
//!
//! # Security
//!
//! - Keys are never passed as command-line arguments (`ps`-safe)
//! - Key material is embedded in Lua scripts piped via stdin
//! - [`Key`] uses `zeroize` for secure memory clearing on drop
//! - All inputs are validated to prevent Lua injection
//!
//! # Requirements
//!
//! - ZFS with channel program support (illumos, ZFS 0.7.0+)
//! - Root privileges (`pfexec` on illumos)
//! - Dataset must be an encryption root with key loaded
//!
//! # Error Handling
//!
//! All operations return [`Error`], which wraps:
//! - [`ValidationError`] - invalid inputs (dataset name, property name/value)
//! - [`CommandError`] - `zfs` command execution failures
//! - [`error::ChannelProgramError`] - Lua script execution failures

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod change_key;
mod channel_program;
pub mod error;
mod execute;
mod validate;

pub use change_key::{ChangeKey, Key, KeyFormat};
pub use error::{
    CommandError, CommandFailureInfo, Error, InvalidDataset, InvalidProperty, InvalidPropertyValue,
    ValidationError, MAX_DATASET_NAME_LEN, MAX_PROPERTIES, MAX_PROPERTY_NAME_LEN,
    MAX_PROPERTY_VALUE_LEN,
};
pub use validate::Dataset;

/// Test helpers for integration tests. Not for public use.
#[doc(hidden)]
pub use change_key::test_helpers;
