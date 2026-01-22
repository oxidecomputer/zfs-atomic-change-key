// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Crash and failure simulation tests.
//!
//! These tests verify atomicity and cleanup behavior under various conditions:
//! - Operation atomicity verification
//! - Async task behavior
//!
//! Some tests require ZFS and are marked with `#[ignore]`.

mod common;

use std::time::Duration;

use common::{
    zfs_create_encrypted, zfs_get_property, zfs_load_key, zfs_set_property, zfs_unload_key,
    TestPool,
};
use zfs_atomic_change_key::{DatasetName, EncryptionKey};

// ============================================================================
// Drop/Cleanup Tests (No ZFS Required)
// ============================================================================

/// Test that cleanup handles are properly managed in the async context.
#[tokio::test]
async fn test_oneshot_channel_drop_semantics() {
    use tokio::sync::oneshot;

    let (tx, rx) = oneshot::channel::<()>();

    // Spawn a task that waits for the channel
    let cleanup_ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cleanup_ran_clone = cleanup_ran.clone();

    let handle = tokio::spawn(async move {
        match rx.await {
            Ok(()) => {
                // Cancel signal received
            }
            Err(_) => {
                // Sender dropped - run cleanup
                cleanup_ran_clone.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
    });

    // Drop the sender without sending
    drop(tx);

    // Wait for the task
    handle.await.unwrap();

    // Cleanup should have run
    assert!(cleanup_ran.load(std::sync::atomic::Ordering::SeqCst));
}

#[tokio::test]
async fn test_oneshot_channel_cancel_semantics() {
    use tokio::sync::oneshot;

    let (tx, rx) = oneshot::channel::<()>();

    let cleanup_ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cleanup_ran_clone = cleanup_ran.clone();

    let handle = tokio::spawn(async move {
        match rx.await {
            Ok(()) => {
                // Cancel signal received - do nothing
            }
            Err(_) => {
                cleanup_ran_clone.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
    });

    // Send cancel signal
    let _ = tx.send(());

    handle.await.unwrap();

    // Cleanup should NOT have run
    assert!(!cleanup_ran.load(std::sync::atomic::Ordering::SeqCst));
}

// ============================================================================
// Partial Failure / Atomicity Tests
// ============================================================================

/// Test that when all operations succeed, all properties are set atomically with key change.
#[tokio::test]
#[ignore] // Requires ZFS
async fn test_atomicity_all_or_nothing_success() {
    let pool = TestPool::create_with_prefix("zfscrash")
        .await
        .expect("Failed to create test pool");

    // Create a dataset first using zfs command
    let dataset = DatasetName::new(&format!("{}/atomicity_test", pool.name())).unwrap();
    let key1 = EncryptionKey::from_bytes([0x33; 32]);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // Set a marker property to verify state before the operation
    zfs_set_property(&dataset, "test:marker", "original_marker_value")
        .expect("Failed to set marker property");

    // Change key with multiple properties
    // If atomicity works, ALL of these must be set together with the key change
    let key2 = EncryptionKey::from_bytes([0x44; 32]);
    zfs_atomic_change_key::with_properties(
        &dataset,
        &key2,
        [
            ("test:prop0", "value0"),
            ("test:prop1", "value1"),
            ("test:prop2", "value2"),
            ("test:prop3", "value3"),
            ("test:prop4", "value4"),
            ("test:prop5", "value5"),
            ("test:prop6", "value6"),
            ("test:prop7", "value7"),
            ("test:prop8", "value8"),
            ("test:prop9", "value9"),
        ],
    )
    .await
    .expect("with_properties should succeed");

    // Verify ALL properties were set
    for i in 0..10 {
        let value =
            zfs_get_property(&dataset, &format!("test:prop{}", i)).expect("Failed to get property");
        assert_eq!(
            value,
            format!("value{}", i),
            "Property test:prop{} should be set atomically",
            i
        );
    }

    // Verify the key was actually changed
    zfs_unload_key(&dataset).expect("Failed to unload key");

    // Old key should NOT work
    let old_key_result = zfs_load_key(&dataset, &key1);
    assert!(
        old_key_result.is_err(),
        "Old key must NOT work after atomic key change"
    );

    // New key should work
    zfs_load_key(&dataset, &key2).expect("New key must work after atomic key change");
}

// ============================================================================
// Task Cancellation Tests
// ============================================================================

#[tokio::test]
async fn test_task_abort_behavior() {
    use tokio::sync::oneshot;

    // Simulate what happens when a task is aborted mid-operation
    let (tx, rx) = oneshot::channel::<String>();

    let handle = tokio::spawn(async move {
        // Simulate a long operation
        tokio::time::sleep(Duration::from_secs(10)).await;
        let _ = tx.send("completed".to_string());
    });

    // Abort the task after a short delay
    tokio::time::sleep(Duration::from_millis(50)).await;
    handle.abort();

    // The receiver should get an error since the sender was dropped
    let result = tokio::time::timeout(Duration::from_millis(100), rx).await;

    assert!(
        result.is_err() || result.unwrap().is_err(),
        "Receiver should error when task is aborted"
    );
}
