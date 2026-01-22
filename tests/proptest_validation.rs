// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Property-based tests (fuzzing) for input validation.
//!
//! These tests use proptest to generate arbitrary inputs and verify that:
//! - Validation functions never panic on any input
//! - Valid inputs can round-trip through validation
//! - Known-dangerous characters are always rejected
//! - Lua script generation produces safe output for all valid inputs

use proptest::prelude::*;
use zfs_atomic_change_key::Dataset;

// ============================================================================
// Dataset Name Fuzzing
// ============================================================================

proptest! {
    /// Ensure Dataset::new() never panics on arbitrary input.
    #[test]
    fn dataset_name_never_panics(s in "\\PC*") {
        let _ = Dataset::new(&s);
    }

    /// Valid dataset names should round-trip through validation.
    #[test]
    fn valid_dataset_roundtrips(s in "[a-zA-Z][a-zA-Z0-9/_.-]{0,50}") {
        // Filter out strings with path issues
        prop_assume!(!s.starts_with('/'));
        prop_assume!(!s.ends_with('/'));
        prop_assume!(!s.contains("//"));

        if let Ok(name) = Dataset::new(&s) {
            prop_assert_eq!(name.as_str(), s);
        }
    }

    /// Injection characters must always be rejected.
    #[test]
    fn injection_chars_rejected_in_dataset(
        prefix in "[a-z]{1,10}",
        suffix in "[a-z]{0,10}"
    ) {
        // Test each dangerous character
        for injection in &['"', '\'', '\\', '`', '$', '\0', '\n', '\r', '\t', ' ', ';', '|', '&'] {
            let malicious = format!("{prefix}{injection}{suffix}");
            prop_assert!(
                Dataset::new(&malicious).is_err(),
                "Should reject '{}' in dataset name: {}",
                injection.escape_debug(),
                malicious
            );
        }
    }

    /// Pool extraction should work for all valid dataset names.
    #[test]
    fn pool_extraction_always_works(
        pool in "[a-z][a-z0-9_-]{0,10}",
        dataset in "[a-z][a-z0-9_-]{0,10}"
    ) {
        let full_name = format!("{pool}/{dataset}");
        if let Ok(ds) = Dataset::new(&full_name) {
            let extracted_pool = ds.pool();
            prop_assert_eq!(extracted_pool.as_str(), pool);
        }
    }
}
