
import hashlib
import os

import pytest

from dfir_toolkit.evidence import (
    HashingError,
    sha256_bytes,
    sha256_file,
    verify_file_hash,
)

ABC_HASH = (
    "ba7816bf8f01cfea414140de5dae2223"
    "b00361a396177a9cb410ff61f20015ad"
)

EMPTY_HASH = (
    "e3b0c44298fc1c149afbf4c8996fb924"
    "27ae41e4649b934ca495991b7852b855"
)


def test_known_vector(tmp_path):
    f = tmp_path / "abc.txt"
    f.write_bytes(b"abc")

    assert sha256_file(f) == ABC_HASH
    assert sha256_bytes(b"abc") == ABC_HASH


def test_empty_file(tmp_path):
    f = tmp_path / "empty.bin"
    f.write_bytes(b"")

    assert sha256_file(f) == EMPTY_HASH


def test_chunk_size_does_not_change_result(tmp_path):
    data = os.urandom(300_000)
    f = tmp_path / "big.bin"
    f.write_bytes(data)

    expected = hashlib.sha256(data).hexdigest()

    assert sha256_file(f) == expected
    assert sha256_file(f, chunk_size=7) == expected


def test_missing_file_raises(tmp_path):
    with pytest.raises(HashingError):
        sha256_file(tmp_path / "nope.txt")


def test_directory_raises(tmp_path):
    with pytest.raises(HashingError):
        sha256_file(tmp_path)


def test_invalid_chunk_size(tmp_path):
    f = tmp_path / "a.txt"
    f.write_bytes(b"x")

    with pytest.raises(ValueError):
        sha256_file(f, chunk_size=0)


def test_symlink_rejected(tmp_path):
    target = tmp_path / "real.txt"
    target.write_bytes(b"data")

    link = tmp_path / "link.txt"

    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks not available on this system")

    with pytest.raises(HashingError):
        sha256_file(link)


def test_verify_file_hash(tmp_path):
    f = tmp_path / "abc.txt"
    f.write_bytes(b"abc")

    assert verify_file_hash(f, ABC_HASH)
    assert verify_file_hash(f, ABC_HASH.upper())
    assert not verify_file_hash(f, EMPTY_HASH)


def test_tampering_changes_hash(tmp_path):
    f = tmp_path / "log.txt"
    f.write_bytes(b"login ok")

    before = sha256_file(f)

    f.write_bytes(b"login oK")

    assert sha256_file(f) != before
