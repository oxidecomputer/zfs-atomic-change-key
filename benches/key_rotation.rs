// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Benchmarks for ZFS key rotation operations.
//!
//! Run with: `cargo bench` (on a system with ZFS and root privileges)
//!
//! These benchmarks measure:
//! 1. Key rotation latency with varying numbers of properties
//! 2. Direct path (no properties) vs channel program path (with properties)

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use std::error::Error;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::runtime::Runtime;
use zfs_atomic_rekey::{change_key_with_properties, DatasetName, EncryptionKey};

/// Test pool that cleans up on drop.
struct BenchPool {
    name: String,
    _backing_dir: TempDir,
}

impl BenchPool {
    fn create() -> Result<Self, Box<dyn Error>> {
        let backing_dir = TempDir::new()?;
        let backing_file = backing_dir.path().join("bench_pool.img");

        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id();
        let random: u32 = rand::random();
        let name = format!("benchpool_{}_{:x}_{:x}", timestamp, pid, random);

        // Create sparse file (1GB)
        let output = Command::new("truncate")
            .args(["-s", "1G", backing_file.to_str().unwrap()])
            .output()?;
        if !output.status.success() {
            return Err(format!(
                "Failed to create backing file: {}",
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }

        // Create pool
        let output = Command::new("pfexec")
            .args([
                "zpool",
                "create",
                "-f",
                &name,
                backing_file.to_str().unwrap(),
            ])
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

impl Drop for BenchPool {
    fn drop(&mut self) {
        let _ = Command::new("pfexec")
            .args(["zpool", "destroy", "-f", &self.name])
            .output();
    }
}

/// Create an encrypted dataset.
fn create_encrypted_dataset(dataset: &str, key: &EncryptionKey) -> Result<(), Box<dyn Error>> {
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
            dataset,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        writeln!(stdin, "{}", hex::encode(key.expose_secret()))?;
    }

    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(format!(
            "zfs create failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(())
}

/// Destroy a dataset.
fn destroy_dataset(dataset: &str) {
    let _ = Command::new("pfexec")
        .args(["zfs", "destroy", "-f", dataset])
        .output();
}

/// Static property names for benchmarking (API requires 'static).
const BENCH_PROPS: [&str; 20] = [
    "bench:p0",
    "bench:p1",
    "bench:p2",
    "bench:p3",
    "bench:p4",
    "bench:p5",
    "bench:p6",
    "bench:p7",
    "bench:p8",
    "bench:p9",
    "bench:p10",
    "bench:p11",
    "bench:p12",
    "bench:p13",
    "bench:p14",
    "bench:p15",
    "bench:p16",
    "bench:p17",
    "bench:p18",
    "bench:p19",
];

fn bench_key_rotation_by_property_count(c: &mut Criterion) {
    let rt = Runtime::new().expect("Failed to create runtime");

    // Create pool once for all benchmarks in this group
    let pool = rt
        .block_on(async { BenchPool::create() })
        .expect("Failed to create benchmark pool");

    let mut group = c.benchmark_group("key_rotation_by_property_count");

    // Reduce sample size since ZFS operations are slow
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(30));

    for prop_count in [0, 1, 5, 10, 20] {
        group.throughput(Throughput::Elements(1));
        group.bench_with_input(
            BenchmarkId::new("properties", prop_count),
            &prop_count,
            |b, &prop_count| {
                let initial_key = EncryptionKey::from_bytes([0x00; 32]);
                let new_key = EncryptionKey::from_bytes([0xFF; 32]);

                // Build property list
                let properties: Vec<(&'static str, &'static str)> = BENCH_PROPS[..prop_count]
                    .iter()
                    .map(|name| (*name, "value"))
                    .collect();

                b.iter_custom(|iters| {
                    let mut total = Duration::ZERO;

                    for i in 0..iters {
                        // Setup: create dataset
                        let dataset_name = format!("{}/bench_{}", pool.name(), i);
                        create_encrypted_dataset(&dataset_name, &initial_key)
                            .expect("Failed to create dataset");

                        let dataset = DatasetName::new(&dataset_name).unwrap();

                        // Timed: key rotation
                        let start = Instant::now();
                        rt.block_on(async {
                            change_key_with_properties(&dataset, &new_key, properties.clone())
                                .await
                                .expect("Key rotation failed");
                        });
                        total += start.elapsed();

                        // Teardown: destroy dataset
                        destroy_dataset(&dataset_name);
                    }

                    total
                });
            },
        );
    }

    group.finish();
}

fn bench_direct_vs_channel_program(c: &mut Criterion) {
    let rt = Runtime::new().expect("Failed to create runtime");

    let pool = rt
        .block_on(async { BenchPool::create() })
        .expect("Failed to create benchmark pool");

    let mut group = c.benchmark_group("direct_vs_channel_program");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(20));

    // Direct path: no properties (uses `zfs change-key` directly)
    group.bench_function("direct_path_no_properties", |b| {
        let initial_key = EncryptionKey::from_bytes([0x11; 32]);
        let new_key = EncryptionKey::from_bytes([0x22; 32]);

        b.iter_custom(|iters| {
            let mut total = Duration::ZERO;

            for i in 0..iters {
                let dataset_name = format!("{}/direct_{}", pool.name(), i);
                create_encrypted_dataset(&dataset_name, &initial_key)
                    .expect("Failed to create dataset");

                let dataset = DatasetName::new(&dataset_name).unwrap();

                let start = Instant::now();
                rt.block_on(async {
                    change_key_with_properties::<[(&str, &str); 0], &str, &str>(
                        &dataset,
                        &new_key,
                        [],
                    )
                    .await
                    .expect("Key rotation failed");
                });
                total += start.elapsed();

                destroy_dataset(&dataset_name);
            }

            total
        });
    });

    // Channel program path: with 1 property (uses ZFS channel program)
    group.bench_function("channel_program_1_property", |b| {
        let initial_key = EncryptionKey::from_bytes([0x33; 32]);
        let new_key = EncryptionKey::from_bytes([0x44; 32]);

        b.iter_custom(|iters| {
            let mut total = Duration::ZERO;

            for i in 0..iters {
                let dataset_name = format!("{}/chanprog_{}", pool.name(), i);
                create_encrypted_dataset(&dataset_name, &initial_key)
                    .expect("Failed to create dataset");

                let dataset = DatasetName::new(&dataset_name).unwrap();

                let start = Instant::now();
                rt.block_on(async {
                    change_key_with_properties(&dataset, &new_key, [("bench:epoch", "1")])
                        .await
                        .expect("Key rotation failed");
                });
                total += start.elapsed();

                destroy_dataset(&dataset_name);
            }

            total
        });
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_key_rotation_by_property_count,
    bench_direct_vs_channel_program
);
criterion_main!(benches);
