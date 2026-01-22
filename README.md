# zfs-atomic-change-key

Atomically change ZFS encryption keys with user properties via channel programs.

## Overview

This crate provides a secure, atomic way to rotate ZFS dataset encryption keys
while simultaneously updating user properties (like `oxide:epoch` for key
versioning). It uses ZFS channel programs to ensure all changes occur within a
single transaction group (txg).

## Features

- **Atomic operations**: Key change and property updates happen in the same ZFS transaction
- **Application-level rollback**: If any operation fails, properties are restored to their original values
- **Crash-safe**: If the system crashes before the txg commits, no partial changes persist
- **Secure key handling**: Keys are never exposed in process argument lists (`ps`-safe)
- **Input validation**: All inputs are validated to prevent Lua injection attacks

## Usage

```rust
use zfs_atomic_change_key::{DatasetName, EncryptionKey};

async fn rotate_key() -> Result<(), Box<dyn std::error::Error>> {
    let dataset = DatasetName::new("tank/secure-data")?;
    let new_key = EncryptionKey::from_hex(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    )?;

    // Rotate the key atomically with property updates
    zfs_atomic_change_key::with_properties(&dataset, &new_key, [
        ("oxide:epoch", "2"),
        ("oxide:rotated_at", "2024-01-15T12:00:00Z"),
    ]).await?;
    Ok(())
}
```

### Key-only rotation (no properties)

```rust
// Pass an empty array if you only want to change the key
let no_props: [(&str, &str); 0] = [];
zfs_atomic_change_key::with_properties(&dataset, &new_key, no_props).await?;
```

When no properties are provided, the crate uses a direct `zfs change-key`
command instead of a channel program, which is simpler and faster.

## How It Works

When properties are included, the crate generates a Lua channel program that
executes in the ZFS kernel context:

1. **Read phase**: Save current property values for potential rollback
2. **Set phase**: Update all properties to new values (with partial rollback on failure)
3. **Key change**: Change the encryption key (point of no return)
4. **Success**: Return success if all operations complete

If any step fails, previously-set properties are rolled back to their original
values. Note that the key change itself cannot be rolled back once it
succeeds—it is the final, atomic commit point.

## Security

### Key Protection

- Keys are embedded in dynamically-generated Lua scripts
- Scripts are piped to `zfs program` via stdin (never in argv)
- The `EncryptionKey` type uses `zeroize` to securely clear memory on drop
- `Clone` is intentionally not derived to prevent accidental key duplication

### Input Validation

All inputs are validated before being embedded in Lua scripts:

- **Dataset names**: Must match ZFS naming rules, no snapshots (`@`) or
  bookmarks (`#`), max 255 bytes
- **Property names**: Must be in `namespace:property` format, max 247 bytes
- **Property values**: No quotes, backslashes, brackets, or control characters;
  UTF-8 supported; max 8191 bytes
- **Property count**: Maximum 4096 properties per operation (ensures channel
  program stays within 100MB memory limit)

## Requirements

- ZFS with channel program support (ZFS 0.7.0+ / illumos)
- Root privileges (or `pfexec` on illumos)
- Dataset must be an encryption root with its key loaded

Note: This crate always uses `keyformat=hex` for the new key. If the dataset was
originally created with a different keyformat (e.g., `passphrase`), the keyformat
will be changed to `hex` as part of the operation.

## Testing

```bash
# Run unit tests
cargo test

# Run integration tests (requires ZFS and root privileges)
cargo test -- --ignored

# On illumos with pfexec
pfexec cargo test -- --ignored
```

## License

This project is licensed under the Mozilla Public License 2.0 (MPL-2.0).
