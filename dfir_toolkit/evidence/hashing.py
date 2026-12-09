
"""SHA-256 hashing for evidence integrity (read-only, chunked)."""

import hashlib
import hmac
import logging
from pathlib import Path
from dfir_toolkit.exceptions import DFIRError

log = logging.getLogger(__name__)

DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MB

class HashingError(DFIRError):
    """Raised when a file cannot be safely hashed."""

def sha256_bytes(data: bytes) -> str:
    """Return the SHA-256 hex digest of in-memory bytes."""
    return hashlib.sha256(data).hexdigest()

def sha256_file(
    path: str | Path,
    chunk_size: int = DEFAULT_CHUNK_SIZE
) -> str:
    """Return the SHA-256 hex digest of a file, reading it in chunks."""

    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")

    file_path = Path(path)

    if file_path.is_symlink():
        raise HashingError(
            f"Refusing to hash a symbolic link: {file_path}"
        )

    if not file_path.exists():
        raise HashingError(f"File not found: {file_path}")

    if not file_path.is_file():
        raise HashingError(f"Not a regular file: {file_path}")

    digest = hashlib.sha256()

    try:
        with open(file_path, "rb") as handle:
            for chunk in iter(
                lambda: handle.read(chunk_size), b""
            ):
                digest.update(chunk)

    except PermissionError as exc:
        raise HashingError(
            f"Permission denied: {file_path}"
        ) from exc

    except OSError as exc:
        raise HashingError(
            f"Cannot read {file_path}: {exc}"
        ) from exc

    result = digest.hexdigest()

    log.debug("Hashed %s -> %s", file_path, result)

    return result

def verify_file_hash(
    path: str | Path,
    expected_sha256: str
) -> bool:
    """Return True if the file's SHA-256 matches the expected value."""

    actual = sha256_file(path)

    return hmac.compare_digest(
        actual,
        expected_sha256.strip().lower()
    )
