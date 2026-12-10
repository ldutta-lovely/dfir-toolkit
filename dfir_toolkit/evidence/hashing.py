
"""SHA-256 hashing for evidence integrity (read-only, chunked)."""

import hashlib
import os
import stat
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
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> str:
    """Safely calculate a file's SHA-256 hash in chunks."""

    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")

    file_path = Path(path)

    try:
        # Inspect the entry without following symbolic links.
        initial_stat = os.lstat(file_path)

        if not stat.S_ISREG(initial_stat.st_mode):
            raise HashingError(
                f"Not a regular file: {file_path}"
            )

        # Prevent symlink following on platforms that support it.
        flags = (
            os.O_RDONLY
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )

        file_descriptor = os.open(file_path, flags)

        try:
            opened_stat = os.fstat(file_descriptor)

            if not stat.S_ISREG(opened_stat.st_mode):
                raise HashingError(
                    f"Opened entry is not a regular file: {file_path}"
                )

            # Confirm that the opened file is the original entry.
            if (
                initial_stat.st_dev != opened_stat.st_dev
                or initial_stat.st_ino != opened_stat.st_ino
            ):
                raise HashingError(
                    f"File changed during hashing: {file_path}"
                )

            digest = hashlib.sha256()

            with os.fdopen(file_descriptor, "rb") as handle:
                file_descriptor = -1

                for chunk in iter(
                    lambda: handle.read(chunk_size),
                    b"",
                ):
                    digest.update(chunk)

            result = digest.hexdigest()

        finally:
            if file_descriptor >= 0:
                os.close(file_descriptor)

    except HashingError:
        raise

    except FileNotFoundError as exc:
        raise HashingError(
            f"File not found: {file_path}"
        ) from exc

    except PermissionError as exc:
        raise HashingError(
            f"Permission denied: {file_path}"
        ) from exc

    except OSError as exc:
        raise HashingError(
            f"Cannot safely read {file_path}: {exc}"
        ) from exc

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
