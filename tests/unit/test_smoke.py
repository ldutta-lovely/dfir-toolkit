"""Smoke tests: confirm the project skeleton and environment are healthy."""

import importlib
import sys
from pathlib import Path

import pytest

PACKAGES = [
    "evidence",
    "auth",
    "process",
    "file_forensics",
    "persistence",
    "windows_events",
    "yara_scanner",
    "memory",
    "timeline",
    "correlation",
    "cases",
    "reporting",
]

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def test_python_version():
    assert sys.version_info >= (3, 11), "Python 3.11+ is required"


def test_package_imports():
    import dfir_toolkit

    assert dfir_toolkit.__version__ == "0.1.0"


@pytest.mark.parametrize("name", PACKAGES)
def test_subpackage_imports(name):
    module = importlib.import_module(f"dfir_toolkit.{name}")
    assert module is not None


@pytest.mark.parametrize("name", ["cli", "config"])
def test_top_level_modules(name):
    assert importlib.import_module(f"dfir_toolkit.{name}") is not None


def test_psutil_available():
    import psutil

    assert psutil.pid_exists(1) or psutil.cpu_count() >= 1


@pytest.mark.parametrize(
    "folder",
    [
        "config",
        "rules/yara",
        "reports",
        "examples/sample_case",
        "tests/fixtures",
        "tests/unit",
        "tests/integration",
        "docs",
    ],
)
def test_required_folders_exist(folder):
    assert (PROJECT_ROOT / folder).is_dir()
