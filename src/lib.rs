// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Atomic ZFS encryption operations via channel programs.
//!
//! This crate provides functions for performing atomic encryption operations
//! on ZFS datasets using channel programs (Lua scripts that execute in the
//! ZFS kernel context).
//!
//! # Features
//!
//! - **Atomic key rotation**: Change encryption keys and update user properties
//!   (like `oxide:epoch`) in a single transaction via ZFS channel programs.
//! - **Secure key handling**: Keys are never exposed in process argument lists;
//!   they're embedded in Lua scripts piped via stdin.
//!
//! # Example
//!
//! ```no_run
//! use zfs_atomic_rekey::{
//!     change_key_with_properties,
//!     DatasetName, EncryptionKey, PropertyName, PropertyValue, UserProperty,
//! };
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let dataset = DatasetName::new("tank/secure-data")?;
//! let new_key = EncryptionKey::from_hex(
//!     "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
//! )?;
//!
//! // Rotate the key atomically with property updates
//! let properties = vec![
//!     UserProperty::new(
//!         PropertyName::new("oxide:epoch")?,
//!         PropertyValue::new("2")?,
//!     ),
//!     UserProperty::new(
//!         PropertyName::new("oxide:rotated_at")?,
//!         PropertyValue::new("2024-01-15T12:00:00Z")?,
//!     ),
//! ];
//! change_key_with_properties(&dataset, &new_key, &properties).await?;
//! # Ok(())
//! # }
//! ```
//!
//! # Security
//!
//! Keys are handled securely:
//! - Never passed as command-line arguments (which would be visible in `ps`)
//! - Embedded in dynamically-generated Lua scripts piped to `zfs program` via stdin
//! - Zeroed on drop via the [`EncryptionKey`] type
//!
//! # Requirements
//!
//! - ZFS with channel program support (ZFS 0.7.0+)
//! - Root privileges (channel programs run in kernel context)

mod change_key;
mod channel_program;
pub mod error;
mod execute;
mod validate;

pub use change_key::{change_key_with_properties, EncryptionKey};
pub use error::{
    ChangeKeyError, CommandFailureInfo, ExecutionError, InvalidDatasetName, InvalidPropertyName,
    InvalidPropertyValue, MAX_DATASET_NAME_LEN, MAX_PROPERTY_NAME_LEN, MAX_PROPERTY_VALUE_LEN,
};
pub use validate::{DatasetName, PropertyName, PropertyValue, UserProperty};
