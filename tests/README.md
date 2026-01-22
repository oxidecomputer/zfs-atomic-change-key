# Integration Tests

This directory contains integration tests for the `zfs-atomic-change-key` crate.

## Test Categories

### Unit-Like Tests (run without ZFS)

These tests run without requiring a ZFS system:

- **proptest_validation.rs** - Property-based tests for validation logic (dataset names, etc.)
- **key_formats.rs** (partial) - Some tests for key format validation that don't need ZFS

### Integration Tests (require ZFS + pfexec)

These tests are marked `#[ignore]` and require:
- A system with ZFS (illumos/Helios)
- `pfexec` privileges to create/destroy pools and datasets

Run with:
```bash
cargo test --test <name> -- --ignored
```

| File | Purpose |
|------|---------|
| **happy_path.rs** | Basic key rotation scenarios that should succeed |
| **error_handling.rs** | Error conditions (nonexistent dataset, unencrypted, etc.) |
| **rollback.rs** | Property rollback on key change failure |
| **inherited_property_rollback.rs** | Rollback behavior with inherited properties |
| **edge_cases.rs** | Boundary conditions (empty values, max sizes, etc.) |
| **key_formats.rs** | Different key formats (hex, raw, passphrase) |
| **zfs_behavior.rs** | Tests documenting ZFS behavior (sync operations, etc.) |
| **proptest_integration.rs** | Property-based tests requiring ZFS |

## Test Helpers

The `common/` module provides shared utilities:

| Function | Description |
|----------|-------------|
| `TestPool::create()` | Create a temporary ZFS pool (auto-destroyed on drop) |
| `zfs_create_encrypted()` | Create an encrypted dataset with a key |
| `zfs_get_property()` | Get a property value |
| `zfs_get_property_with_source()` | Get property value and source (local/inherited) |
| `zfs_set_property()` | Set a property on a dataset |
| `zfs_load_key()` | Load an encryption key |
| `zfs_unload_key()` | Unload an encryption key |
| `zfs_mount()` / `zfs_unmount()` | Mount/unmount a dataset |
| `execute_channel_program()` | Run a raw Lua channel program |

## Running Integration Tests

```bash
# Run all tests (unit tests only, integration tests are ignored by default)
cargo test

# Run a specific integration test file
cargo test --test happy_path -- --ignored

# Run all integration tests
cargo test -- --ignored

# Run with output visible
cargo test --test rollback -- --ignored --nocapture
```

## Requirements

- **illumos/Helios**: Tests use illumos-specific features (pfexec, ZFS channel programs)
- **pfexec privileges**: Required for pool/dataset creation
- **Sufficient disk space**: Tests create temporary pools using sparse files
