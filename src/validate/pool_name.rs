// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Validated ZFS pool name.

use std::fmt;

/// A validated ZFS pool name.
///
/// Pool names are extracted from dataset names and used for ZFS channel program
/// execution. This type provides access to the pool name string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolName(pub(crate) String);

impl PoolName {
    /// Get the pool name as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PoolName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl AsRef<str> for PoolName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}
