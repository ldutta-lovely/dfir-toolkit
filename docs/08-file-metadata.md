# Day 5 – File Metadata Extraction

## 1. Overview

The File Metadata module collects filesystem metadata for digital forensic investigations.

It provides a read-only interface for examining files and directories without modifying their contents intentionally.

The module is located at:

`dfir_toolkit/file_forensics/metadata.py`

It reuses the SHA-256 hashing functionality from:

`dfir_toolkit/evidence/hashing.py`

## 2. Metadata Collected

For each filesystem entry, the module collects:

| Field | Description |
|---|---|
| `name` | Entry name |
| `path` | Absolute filesystem path |
| `file_type` | File, directory, symlink, FIFO, socket, device, or unknown |
| `size_bytes` | Entry size in bytes |
| `mode_octal` | Permission bits in octal notation |
| `mode_symbolic` | Symbolic permission representation |
| `owner_uid` | Owner user ID |
| `owner_gid` | Owner group ID |
| `owner_name` | Resolved user and group names when available |
| `mtime` | Last modification timestamp in UTC |
| `atime` | Last access timestamp in UTC |
| `ctime` | Metadata change timestamp in UTC |
| `birth_time` | Creation timestamp when supported by the operating system |
| `sha256` | SHA-256 digest for regular files when hashing is enabled |
| `flags` | Interesting filesystem attributes |
| `error` | Error encountered during collection or hashing |

Timestamps use ISO 8601 format with UTC timezone information.

## 3. Filesystem Flags

The collector identifies the following attributes:

- `hidden`: Entry name begins with a dot.
- `executable`: Regular file or directory has the owner execute bit.
- `world_writable`: Regular file or directory has the world-write bit.
- `setuid`: Set-user-ID permission is present.
- `setgid`: Set-group-ID permission is present.
- `symlink`: Entry is a symbolic link.
- `orphaned_owner`: POSIX user or group information could not be resolved.

Permission-related flags are not inferred from symbolic-link permission bits.

## 4. Public API

### Collect metadata for one entry

```python
from dfir_toolkit.file_forensics import collect_file_metadata

result = collect_file_metadata(
    "/path/to/evidence.txt",
    compute_hash=True,
)
```

### Collect metadata for a directory

```python
from dfir_toolkit.file_forensics import collect_metadata

results = collect_metadata(
    "/path/to/evidence",
    recursive=True,
    compute_hash=True,
    max_files=100000,
)
```

### Disable hashing

```python
results = collect_metadata(
    "/path/to/evidence",
    recursive=True,
    compute_hash=False,
)
```

### Public parameters

| Parameter | Default | Description |
|---|---|---|
| `path` | Required | File or directory to examine |
| `recursive` | `False` | Include nested directory entries |
| `compute_hash` | `True` | Calculate SHA-256 for regular files |
| `chunk_size` | `DEFAULT_CHUNK_SIZE` | Number of bytes read per hashing operation |
| `max_files` | `100000` | Maximum number of directory entries collected |

Invalid non-positive chunk sizes and entry limits are rejected.

The `max_files` safety limit counts collected directory entries, including subdirectories.

## 5. CLI Usage

The module is available through the `file-meta` CLI command.

### Single file

```bash
python -m dfir_toolkit file-meta /path/to/evidence.txt
```

### Directory scan

```bash
python -m dfir_toolkit file-meta /path/to/evidence
```

### Recursive scan

```bash
python -m dfir_toolkit file-meta /path/to/evidence -r
```

### Disable hashing

```bash
python -m dfir_toolkit file-meta /path/to/evidence --no-hash
```

### JSON output

```bash
python -m dfir_toolkit file-meta /path/to/evidence -r --json
```

### Command help

```bash
python -m dfir_toolkit file-meta --help
```

The command returns an error exit status when one or more collected records contain errors.

## 6. Forensic Safety Controls

The module implements several safety controls:

1. Uses `os.lstat()` to inspect filesystem entries without following symbolic links.
2. Hashes only regular files.
3. Does not intentionally open directories, symbolic links, FIFOs, sockets, or device files for hashing.
4. Uses the shared chunked SHA-256 implementation.
5. Uses `O_NOFOLLOW` and `O_NONBLOCK` where supported, and validates the opened file descriptor.
6. Compares filesystem identity before and after hashing to detect common file-replacement cases.
7. Does not recursively traverse symbolic-link directories.
8. Sorts directory entries for deterministic output.
9. Enforces a maximum directory-entry limit.
10. Handles individual metadata and hashing errors without aborting the entire collection.

### Important forensic considerations

This is a read-only collection feature, not a guarantee of zero filesystem side effects.

Reading a file can update its access time (`atime`), depending on filesystem and mount settings.

For stronger evidence preservation, perform collection against a properly acquired forensic image or a read-only mounted source whenever possible.

File identity checks detect common replacement scenarios but cannot prove that a file's contents remained unchanged throughout every possible concurrent modification.

The `ctime` field represents metadata change time on POSIX systems, not necessarily file creation time. Creation time is reported separately as `birth_time` only when the operating system exposes it.

## 7. Error Handling

The module defines:

`MetadataError(DFIRError)`

Expected error scenarios include:

- Missing or inaccessible paths.
- Invalid chunk sizes.
- Invalid directory-entry limits.
- Hashing failures.
- File replacement detected during metadata collection.
- Maximum directory-entry limit exceeded.

Directory traversal errors are logged, and inaccessible subdirectories are skipped without terminating the entire scan.

Individual file errors are recorded in the corresponding `FileMetadata.error` field.

## 8. Testing

Run the focused tests:

```bash
python -m pytest -q tests/unit/test_file_metadata.py
```

Run the complete project test suite:

```bash
python -m pytest -q
```

The tests cover metadata extraction, hashing, directory traversal, symlink protection, special files, permission flags, input validation, and file replacement detection.

## 9. Limitations

- Owner-name resolution depends on operating-system support.
- Birth time is not available on every filesystem.
- Permission semantics differ across operating systems.
- Filesystem metadata can change while collection is running.
- Hashing may affect access timestamps.
- The module does not interpret file contents or determine whether an artifact is malicious.

## 10. Forensic Interpretation

Collected metadata and hashes are investigative evidence and supporting indicators.

A suspicious permission, timestamp, filename, or hash does not independently prove malicious activity.

Findings must be correlated with other artifacts, system context, and the chain of custody.

**Forensic principle: Findings are leads, not proof.**
