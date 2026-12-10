
"""Read-only file metadata collection for forensic analysis."""

import logging
import os
import stat
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

try:
    import pwd
    import grp
except ImportError:  # Windows does not provide pwd/grp.
    pwd = None
    grp = None

from dfir_toolkit.evidence.hashing import (
    DEFAULT_CHUNK_SIZE,
    sha256_file,
)
from dfir_toolkit.exceptions import DFIRError

log = logging.getLogger(__name__)


class MetadataError(DFIRError):
    """Raised when metadata collection cannot be performed."""


@dataclass
class FileMetadata:
    """Metadata collected for one filesystem entry."""

    name: str
    path: str
    file_type: str = "unknown"
    size_bytes: int = 0
    mode_octal: str | None = None
    mode_symbolic: str | None = None
    owner_uid: int | None = None
    owner_gid: int | None = None
    owner_name: str | None = None
    mtime: str | None = None
    atime: str | None = None
    ctime: str | None = None
    birth_time: str | None = None
    sha256: str | None = None
    flags: list[str] = field(default_factory=list)
    error: str | None = None


def _utc_timestamp(timestamp: float) -> str:
    """Convert a Unix timestamp to a UTC ISO-8601 string."""

    return datetime.fromtimestamp(
        timestamp,
        tz=timezone.utc,
    ).isoformat()


def _identify_file_type(mode: int) -> str:
    """Identify the filesystem entry type from its mode."""

    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "directory"
    if stat.S_ISLNK(mode):
        return "symlink"
    if stat.S_ISFIFO(mode):
        return "fifo"
    if stat.S_ISSOCK(mode):
        return "socket"
    if stat.S_ISCHR(mode):
        return "character_device"
    if stat.S_ISBLK(mode):
        return "block_device"

    return "unknown"


def _get_owner_name(uid: int, gid: int) -> str | None:
    """Resolve a POSIX user and group name when available."""

    if pwd is None or grp is None:
        return None

    try:
        username = pwd.getpwuid(uid).pw_name
        groupname = grp.getgrgid(gid).gr_name
        return f"{username}:{groupname}"
    except KeyError:
        return None


def _collect_flags(mode: int, name: str, file_type: str) -> list[str]:
    """Identify potentially interesting filesystem attributes."""

    flags = []

    if name.startswith("."):
        flags.append("hidden")

    if file_type == "symlink":
        flags.append("symlink")

    elif file_type in {"file", "directory"}:
        if mode & stat.S_IXUSR:
            flags.append("executable")

        if mode & stat.S_IWOTH:
            flags.append("world_writable")

        if mode & stat.S_ISUID:
            flags.append("setuid")

        if mode & stat.S_ISGID:
            flags.append("setgid")

    return flags


def collect_file_metadata(
    path: str | Path,
    compute_hash: bool = True,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> FileMetadata:
    """Collect metadata without following symbolic links."""

    file_path = Path(path)

    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")

    try:
        # lstat examines the entry itself, not its symlink target.
        file_stat = os.lstat(file_path)
    except OSError as exc:
        return FileMetadata(
            name=file_path.name or str(file_path),
            path=str(file_path.absolute()),
            error=str(exc),
        )

    file_type = _identify_file_type(file_stat.st_mode)

    metadata = FileMetadata(
        name=file_path.name or str(file_path),
        path=str(file_path.absolute()),
        file_type=file_type,
        size_bytes=file_stat.st_size,
        mode_octal=oct(stat.S_IMODE(file_stat.st_mode)),
        mode_symbolic=stat.filemode(file_stat.st_mode),
        owner_uid=file_stat.st_uid,
        owner_gid=file_stat.st_gid,
        owner_name=_get_owner_name(
            file_stat.st_uid,
            file_stat.st_gid,
        ),
        mtime=_utc_timestamp(file_stat.st_mtime),
        atime=_utc_timestamp(file_stat.st_atime),
        ctime=_utc_timestamp(file_stat.st_ctime),
        birth_time=(
            _utc_timestamp(file_stat.st_birthtime)
            if hasattr(file_stat, "st_birthtime")
            else None
        ),
        flags=_collect_flags(
            file_stat.st_mode,
            file_path.name,
            file_type,
        ),
    )

    if metadata.owner_name is None and (
        pwd is not None and grp is not None
    ):
        metadata.flags.append("orphaned_owner")

    # Only regular files are eligible for hashing.
    # Directories, symlinks, FIFOs and devices are never opened.
    if compute_hash and file_type == "file":
        try:
            metadata.sha256 = sha256_file(
                file_path,
                chunk_size=chunk_size,
            )

            # Confirm the path still identifies the original file.
            final_stat = os.lstat(file_path)

            if (
                not stat.S_ISREG(final_stat.st_mode)
                or file_stat.st_dev != final_stat.st_dev
                or file_stat.st_ino != final_stat.st_ino
            ):
                metadata.sha256 = None
                metadata.error = (
                    "File changed during metadata collection"
                )

        except (DFIRError, OSError, ValueError) as exc:
            metadata.sha256 = None
            metadata.error = str(exc)
            log.warning(
                "Could not hash %s: %s",
                file_path,
                exc,
            )

    return metadata


def collect_metadata(
    path: str | Path,
    recursive: bool = False,
    compute_hash: bool = True,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    max_files: int = 100000,
) -> list[FileMetadata]:
    """Collect metadata for one path or directory contents."""

    if max_files <= 0:
        raise ValueError("max_files must be positive")

    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")

    root = Path(path)

    try:
        root_stat = os.lstat(root)
    except OSError:
        return [
            collect_file_metadata(
                root,
                compute_hash=compute_hash,
                chunk_size=chunk_size,
            )
        ]

    if not stat.S_ISDIR(root_stat.st_mode):
        return [
            collect_file_metadata(
                root,
                compute_hash=compute_hash,
                chunk_size=chunk_size,
            )
        ]

    paths = []

    if recursive:
        def on_walk_error(exc):
            log.warning("Directory traversal error: %s", exc)

        for current_root, dirnames, filenames in os.walk(
            root,
            topdown=True,
            followlinks=False,
            onerror=on_walk_error,
        ):
            dirnames.sort()
            filenames.sort()

            current = Path(current_root)

            # Include directories as entries, but never traverse
            # symbolic-link directories.
            for dirname in dirnames:
                paths.append(current / dirname)

            for filename in filenames:
                paths.append(current / filename)

            if len(paths) > max_files:
                raise MetadataError(
                    f"Maximum file limit exceeded: {max_files}"
                )
    else:
        try:
            paths = sorted(root.iterdir(), key=lambda item: item.name)
        except OSError as exc:
            raise MetadataError(
                f"Cannot list directory {root}: {exc}"
            ) from exc

        if len(paths) > max_files:
            raise MetadataError(
                f"Maximum file limit exceeded: {max_files}"
            )

    return [
        collect_file_metadata(
            item,
            compute_hash=compute_hash,
            chunk_size=chunk_size,
        )
        for item in paths
    ]
