"""Shared fixtures for unit tests."""

import pytest


@pytest.fixture
def clean_dfir_environment(monkeypatch):
    """Remove DFIR environment variables for isolated tests."""

    names = [
        "DFIR_LOG_LEVEL",
        "DFIR_LOG_FILE",
        "DFIR_EVIDENCE_STORE",
        "DFIR_DEFAULT_HANDLER",
        "DFIR_CHUNK_SIZE",
    ]

    for name in names:
        monkeypatch.delenv(name, raising=False)

    return monkeypatch
