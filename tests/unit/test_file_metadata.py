
"""Tests for read-only file metadata collection."""

import hashlib
import os
import stat

import pytest

from dfir_toolkit.file_forensics import (
    MetadataError,
    collect_file_metadata,
    collect_metadata,
)


def test_collect_regular_file_metadata(tmp_path):
    sample = tmp_path / "evidence.txt"
    sample.write_text("Synthetic forensic evidence")

    result = collect_file_metadata(sample)

    expected_hash = hashlib.sha256(
        sample.read_bytes()
    ).hexdigest()

    assert result.name == "evidence.txt"
    assert result.file_type == "file"
    assert result.size_bytes == len(
        b"Synthetic forensic evidence"
    )
    assert result.sha256 == expected_hash
    assert result.error is None
    assert result.owner_uid is not None
    assert result.owner_gid is not None
    assert result.mtime is not None
    assert result.atime is not None
    assert result.ctime is not None


def test_hash_can_be_disabled(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_text("No hash")

    result = collect_file_metadata(
        sample,
        compute_hash=False,
    )

    assert result.sha256 is None
    assert result.error is None


def test_missing_file_returns_error_record(tmp_path):
    result = collect_file_metadata(
        tmp_path / "missing.txt"
    )

    assert result.error is not None
    assert result.sha256 is None


def test_hidden_file_flag(tmp_path):
    sample = tmp_path / ".hidden"
    sample.write_text("hidden")

    result = collect_file_metadata(sample)

    assert "hidden" in result.flags


def test_executable_flag(tmp_path):
    sample = tmp_path / "script.sh"
    sample.write_text("#!/bin/sh\n")

    sample.chmod(0o755)

    result = collect_file_metadata(sample)

    assert "executable" in result.flags


def test_world_writable_flag(tmp_path):
    sample = tmp_path / "public.txt"
    sample.write_text("test")

    sample.chmod(0o666)

    result = collect_file_metadata(sample)

    assert "world_writable" in result.flags


def test_empty_file_hash(tmp_path):
    sample = tmp_path / "empty.bin"
    sample.write_bytes(b"")

    result = collect_file_metadata(sample)

    assert result.sha256 == hashlib.sha256(b"").hexdigest()
    assert result.size_bytes == 0


def test_non_recursive_directory_collection(tmp_path):
    (tmp_path / "b.txt").write_text("b")
    (tmp_path / "a.txt").write_text("a")

    result = collect_metadata(
        tmp_path,
        recursive=False,
        compute_hash=False,
    )

    assert [item.name for item in result] == [
        "a.txt",
        "b.txt",
    ]


def test_recursive_directory_collection(tmp_path):
    nested = tmp_path / "nested"
    nested.mkdir()

    (tmp_path / "root.txt").write_text("root")
    (nested / "child.txt").write_text("child")

    result = collect_metadata(
        tmp_path,
        recursive=True,
        compute_hash=False,
    )

    names = {item.name for item in result}

    assert "root.txt" in names
    assert "nested" in names
    assert "child.txt" in names


def test_directory_limit_is_enforced(tmp_path):
    for index in range(4):
        (tmp_path / f"{index}.txt").write_text("test")

    with pytest.raises(MetadataError):
        collect_metadata(
            tmp_path,
            max_files=2,
        )


def test_invalid_chunk_size_rejected(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_text("test")

    with pytest.raises(ValueError):
        collect_file_metadata(
            sample,
            chunk_size=0,
        )


def test_invalid_max_files_rejected(tmp_path):
    with pytest.raises(ValueError):
        collect_metadata(
            tmp_path,
            max_files=0,
        )


@pytest.mark.skipif(
    os.name != "posix",
    reason="POSIX permissions required",
)
def test_setuid_flag(tmp_path):
    sample = tmp_path / "setuid.bin"
    sample.write_text("test")
    sample.chmod(0o4755)

    result = collect_file_metadata(
        sample,
        compute_hash=False,
    )

    assert "setuid" in result.flags


def test_symlink_is_not_hashed(tmp_path):
    target = tmp_path / "target.txt"
    target.write_text("secret target")

    link = tmp_path / "link.txt"

    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks unavailable")

    result = collect_file_metadata(link)

    assert result.file_type == "symlink"
    assert "symlink" in result.flags
    assert result.sha256 is None

    # Symlink permission bits must not produce misleading flags.
    assert "executable" not in result.flags
    assert "world_writable" not in result.flags
    assert "setuid" not in result.flags
    assert "setgid" not in result.flags

def test_symlinked_directory_is_not_traversed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("secret")

    root = tmp_path / "root"
    root.mkdir()

    try:
        (root / "linked").symlink_to(
            outside,
            target_is_directory=True,
        )
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks unavailable")

    result = collect_metadata(
        root,
        recursive=True,
        compute_hash=False,
    )

    paths = [item.path for item in result]

    assert any(path.endswith("linked") for path in paths)
    assert not any(path.endswith("secret.txt") for path in paths)


def test_collection_does_not_modify_mtime(tmp_path):
    sample = tmp_path / "evidence.log"
    sample.write_text("preserve timestamp")

    before = os.stat(sample).st_mtime_ns

    collect_file_metadata(sample)

    after = os.stat(sample).st_mtime_ns

    assert before == after


def test_directory_itself_is_not_hashed(tmp_path):
    result = collect_file_metadata(
        tmp_path,
    )

    assert result.file_type == "directory"
    assert result.sha256 is None


@pytest.mark.skipif(
    os.name != "posix",
    reason="FIFO requires POSIX",
)
def test_fifo_is_never_opened(tmp_path):
    fifo = tmp_path / "pipe"

    os.mkfifo(fifo)

    result = collect_file_metadata(fifo)

    assert result.file_type == "fifo"
    assert result.sha256 is None
    assert result.error is None

def test_collect_metadata_rejects_invalid_chunk_size(
    tmp_path,
):
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()

    with pytest.raises(
        ValueError,
        match="chunk_size must be positive",
    ):
        collect_metadata(
            empty_dir,
            compute_hash=False,
            chunk_size=0,
        )

def test_file_replacement_during_hash_is_detected(
    tmp_path,
    monkeypatch,
):
    import dfir_toolkit.file_forensics.metadata as metadata_module

    original_file = tmp_path / "evidence.txt"
    original_file.write_text("original evidence")

    replacement_file = tmp_path / "replacement.txt"
    replacement_file.write_text("replacement evidence")

    original_hash_function = metadata_module.sha256_file

    def replace_during_hash(path, chunk_size):
        result = original_hash_function(path, chunk_size)

        replacement_file.replace(original_file)

        return result

    monkeypatch.setattr(
        metadata_module,
        "sha256_file",
        replace_during_hash,
    )

    result = metadata_module.collect_file_metadata(
        original_file,
        compute_hash=True,
    )

    assert result.error == (
        "File changed during metadata collection"
    )
    assert result.sha256 is None
