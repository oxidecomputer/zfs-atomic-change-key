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

use std::process::Command;
use std::time::Duration;

use tempfile::TempDir;
use zfs_atomic_rekey::{DatasetName, EncryptionKey, PropertyName, PropertyValue, UserProperty};

// ============================================================================
// Test Pool Helper (same as integration tests)
// ============================================================================

struct TestPool {
    name: String,
    _backing_dir: TempDir,
}

impl TestPool {
    async fn create() -> Result<Self, Box<dyn std::error::Error>> {
        let backing_dir = TempDir::new()?;
        let backing_file = backing_dir.path().join("test_pool.img");

        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id();
        let random: u32 = rand::random();
        let name = format!("zfscrash_{}_{:x}_{:x}", timestamp, pid, random);

        Command::new("truncate")
            .args(["-s", "1G", backing_file.to_str().unwrap()])
            .output()?;

        let output = Command::new("pfexec")
            .args(["zpool", "create", "-f", &name, backing_file.to_str().unwrap()])
            .output()?;

        if !output.status.success() {
            return Err(format!(
                "Failed to create pool: {}",
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }

        Ok(Self {
            name,
            _backing_dir: backing_dir,
        })
    }

    fn name(&self) -> &str {
        &self.name
    }
}

impl Drop for TestPool {
    fn drop(&mut self) {
        let _ = Command::new("pfexec")
            .args(["zpool", "destroy", "-f", &self.name])
            .output();
    }
}

fn list_datasets(pool: &str) -> Vec<String> {
    Command::new("pfexec")
        .args(["zfs", "list", "-H", "-r", "-o", "name", pool])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

/// Create an encrypted dataset manually via zfs command.
fn zfs_create_encrypted(dataset: &DatasetName, key: &EncryptionKey) -> Result<(), String> {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = Command::new("pfexec")
        .args([
            "zfs",
            "create",
            "-o",
            "encryption=aes-256-gcm",
            "-o",
            "keyformat=hex",
            "-o",
            "keylocation=prompt",
            dataset.as_str(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn zfs create: {}", e))?;

    if let Some(mut stdin) = child.stdin.take() {
        let hex_key = hex::encode(key.expose_secret());
        writeln!(stdin, "{}", hex_key).map_err(|e| format!("Failed to write key: {}", e))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("Failed to wait: {}", e))?;

    if !output.status.success() {
        return Err(format!(
            "zfs create failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

/// Helper to get a property value from a dataset.
fn get_property(dataset: &DatasetName, property: &str) -> Result<String, String> {
    let output = Command::new("pfexec")
        .args(["zfs", "get", "-H", "-o", "value", property, dataset.as_str()])
        .output()
        .map_err(|e| format!("Failed to run 'zfs get': {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "'zfs get {} {}' failed: {}",
            property,
            dataset.as_str(),
            stderr.trim()
        ));
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Helper to set a property on a dataset.
fn set_property(dataset: &DatasetName, property: &str, value: &str) -> Result<(), String> {
    let output = Command::new("pfexec")
        .args(["zfs", "set", &format!("{}={}", property, value), dataset.as_str()])
        .output()
        .map_err(|e| format!("Failed to run 'zfs set': {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "'zfs set {}={} {}' failed: {}",
            property,
            value,
            dataset.as_str(),
            stderr.trim()
        ));
    }
    Ok(())
}

/// Helper to unmount a dataset.
fn zfs_unmount(dataset: &DatasetName) -> Result<(), String> {
    let output = Command::new("pfexec")
        .args(["zfs", "unmount", dataset.as_str()])
        .output()
        .map_err(|e| format!("Failed to run 'zfs unmount': {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !stderr.contains("not currently mounted") {
            return Err(format!(
                "'zfs unmount {}' failed: {}",
                dataset.as_str(),
                stderr.trim()
            ));
        }
    }
    Ok(())
}

/// Helper to unload an encryption key from a dataset.
fn zfs_unload_key(dataset: &DatasetName) -> Result<(), String> {
    zfs_unmount(dataset)?;

    let output = Command::new("pfexec")
        .args(["zfs", "unload-key", dataset.as_str()])
        .output()
        .map_err(|e| format!("Failed to run 'zfs unload-key': {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "'zfs unload-key {}' failed: {}",
            dataset.as_str(),
            stderr.trim()
        ));
    }
    Ok(())
}

/// Helper to load an encryption key for a dataset.
fn zfs_load_key(dataset: &DatasetName, key: &EncryptionKey) -> Result<(), String> {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = Command::new("pfexec")
        .args(["zfs", "load-key", "-L", "prompt", dataset.as_str()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn 'zfs load-key': {}", e))?;

    if let Some(mut stdin) = child.stdin.take() {
        let hex_key = hex::encode(key.expose_secret());
        stdin
            .write_all(hex_key.as_bytes())
            .map_err(|e| format!("Failed to write key to stdin: {}", e))?;
        stdin
            .write_all(b"\n")
            .map_err(|e| format!("Failed to write newline to stdin: {}", e))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("Failed to wait for 'zfs load-key': {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "'zfs load-key {}' failed: {}",
            dataset.as_str(),
            stderr.trim()
        ));
    }
    Ok(())
}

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

#[tokio::test]
#[ignore] // Requires ZFS
async fn test_atomicity_all_or_nothing_success() {
    let pool = TestPool::create().await.expect("Failed to create test pool");

    // Create a dataset first using zfs command
    let dataset = DatasetName::new(&format!("{}/atomicity_test", pool.name())).unwrap();
    let key1 = EncryptionKey::from_bytes([0x33; 32]);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // Set a marker property to verify state before the operation
    set_property(&dataset, "test:marker", "original").expect("Failed to set marker property");

    // Change key with multiple properties
    // If atomicity works, ALL of these must be set together with the key change
    const PROP_NAMES: &[&str] = &[
        "test:prop0", "test:prop1", "test:prop2", "test:prop3", "test:prop4",
        "test:prop5", "test:prop6", "test:prop7", "test:prop8", "test:prop9",
    ];
    let properties: Vec<UserProperty> = PROP_NAMES
        .iter()
        .enumerate()
        .map(|(i, &name)| {
            UserProperty::new(
                PropertyName::new(name),
                PropertyValue::new(&format!("value{}", i)).unwrap(),
            )
        })
        .collect();

    let key2 = EncryptionKey::from_bytes([0x44; 32]);
    zfs_atomic_rekey::change_key_with_properties(&dataset, &key2, &properties)
        .await
        .expect("change_key_with_properties should succeed");

    // Verify ALL properties were set
    for i in 0..10 {
        let value =
            get_property(&dataset, &format!("test:prop{}", i)).expect("Failed to get property");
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

#[tokio::test]
#[ignore] // Requires ZFS
async fn test_atomicity_preserves_state_on_invalid_operation() {
    let pool = TestPool::create().await.expect("Failed to create test pool");

    // Create a dataset first using zfs command
    let dataset = DatasetName::new(&format!("{}/atomicity_failure", pool.name())).unwrap();
    let key1 = EncryptionKey::from_bytes([0x55; 32]);

    zfs_create_encrypted(&dataset, &key1).expect("Failed to create dataset");

    // Set initial properties we can check later
    set_property(&dataset, "test:marker_before", "original").expect("Failed to set marker");

    // Record initial datasets in pool
    let datasets_before = list_datasets(pool.name());

    // Try to change key on a DIFFERENT, non-existent dataset (this will fail)
    // This tests that the library correctly handles failures
    let nonexistent = DatasetName::new(&format!("{}/does_not_exist", pool.name())).unwrap();
    let key2 = EncryptionKey::from_bytes([0x66; 32]);
    let properties = vec![UserProperty::new(
        PropertyName::new("test:should_not_exist"),
        PropertyValue::new("failure_value").unwrap(),
    )];

    let result = zfs_atomic_rekey::change_key_with_properties(&nonexistent, &key2, &properties).await;
    assert!(
        result.is_err(),
        "Operation on non-existent dataset should fail"
    );

    // Verify original dataset is completely unchanged
    let marker = get_property(&dataset, "test:marker_before").expect("Failed to get marker");
    assert_eq!(
        marker, "original",
        "Marker should be unchanged after failed operation"
    );

    // Original key should still work
    zfs_unload_key(&dataset).expect("Failed to unload key");
    zfs_load_key(&dataset, &key1).expect("Original key should still work after failed operation");

    // No new datasets should have been created
    let datasets_after = list_datasets(pool.name());
    assert_eq!(
        datasets_before, datasets_after,
        "No datasets should be created/removed on failed operation"
    );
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
