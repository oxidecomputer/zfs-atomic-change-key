// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! ZFS behavior documentation tests.
//!
//! These tests document important ZFS channel program behaviors that our
//! library relies on or must work around. They test ZFS itself, not our
//! library directly.
//!
//! Run with: `cargo test --test zfs_behavior -- --ignored`

mod common;

use common::{
    dataset_has_property, execute_channel_program, zfs_create_encrypted, zfs_load_key, zfs_mount,
    zfs_unload_key, TestPool,
};
use zfs_atomic_change_key::{DatasetName, KeyMaterial};

/// **ZFS BEHAVIOR DOCUMENTATION TEST**
///
/// This test documents an important ZFS channel program behavior, NOT library behavior.
/// It uses hand-written Lua to demonstrate that sync operations commit immediately
/// within channel programs - Lua errors after a sync operation do NOT roll back.
///
/// Our library handles this by ensuring scripts never error after the key change -
/// we always check error codes and return properly rather than throwing Lua errors.
#[tokio::test]
#[ignore]
async fn test_sync_operations_commit_immediately() {
    let pool = TestPool::create()
        .await
        .expect("Failed to create test pool");
    let dataset = DatasetName::new(&format!("{}/txg_test", pool.name())).unwrap();
    let original_key = KeyMaterial::hex([0x11; 32]);
    let new_key = KeyMaterial::hex([0x22; 32]);

    // Create dataset with original key
    zfs_create_encrypted(&dataset, &original_key).expect("Failed to create dataset");

    // Generate a Lua script that changes the key, sets a property, then fails.
    // This demonstrates that sync operations commit immediately.
    let failing_script = format!(
        r#"
local dataset = "{dataset}"
local new_key = "{new_key}"
local err

-- Change the encryption key
err = zfs.sync.change_key(dataset, new_key, "hex")
if err ~= 0 then
    return {{ error = "Failed to change key", code = err }}
end

-- Set a property (this also commits immediately)
err = zfs.sync.set_prop(dataset, "test:marker", "key_changed")
if err ~= 0 then
    return {{ error = "Failed to set marker", code = err }}
end

-- NOW DELIBERATELY FAIL - this does NOT roll back the above operations
nonexistent_function_that_causes_error()

return {{ success = true }}
"#,
        dataset = dataset.as_str(),
        new_key = hex::encode(new_key.expose_secret()),
    );

    // Execute the failing script - it fails due to undefined function
    let result = execute_channel_program(pool.name(), &failing_script);
    assert!(
        result.is_err(),
        "Script with deliberate failure should fail"
    );

    // The property WAS set (sync operations commit immediately)
    let marker_result = dataset_has_property(&dataset, "test:marker", "key_changed");
    assert!(
        marker_result.is_ok() && marker_result.unwrap(),
        "Sync operations commit immediately - property should be set"
    );

    // The key change WAS committed (sync operations commit immediately)
    zfs_unload_key(&dataset).expect("Failed to unload key");

    // Original key should NOT work - key was changed
    let original_key_result = zfs_load_key(&dataset, &original_key);
    assert!(
        original_key_result.is_err(),
        "Original key should not work - key change was committed"
    );

    // New key SHOULD work - key change was committed
    zfs_load_key(&dataset, &new_key).expect("New key should work - key change was committed");
    zfs_mount(&dataset).expect("Failed to mount");
}
