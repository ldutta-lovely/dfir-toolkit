"""Tests for secure logging configuration."""

import logging
import re
import stat

import pytest

from dfir_toolkit.config import Config
from dfir_toolkit.exceptions import ConfigError
from dfir_toolkit.logging_config import setup_logging


@pytest.fixture
def clean_logger():
    """Provide a clean application logger and close its handlers."""

    logger = logging.getLogger("dfir_toolkit")

    for handler in logger.handlers[:]:
        logger.removeHandler(handler)
        handler.close()

    yield logger

    for handler in logger.handlers[:]:
        logger.removeHandler(handler)
        handler.close()


def test_console_logging_uses_stderr(clean_logger, capsys):
    logger = setup_logging(Config())

    logger.info("Test console message")

    captured = capsys.readouterr()

    assert "Test console message" in captured.err
    assert captured.out == ""


def test_logging_uses_utc_timestamp(clean_logger, capsys):
    logger = setup_logging(Config())

    logger.info("UTC test")

    captured = capsys.readouterr()

    pattern = (
        r"\d{4}-\d{2}-\d{2}T"
        r"\d{2}:\d{2}:\d{2}Z INFO dfir_toolkit: UTC test"
    )

    assert re.search(pattern, captured.err)


def test_newlines_are_escaped(clean_logger, capsys):
    logger = setup_logging(Config())

    logger.warning("First line\nFORGED WARNING: injected entry")

    captured = capsys.readouterr()

    assert "First line\\nFORGED WARNING: injected entry" in captured.err
    assert captured.err.count("\n") == 1


def test_file_logging_creates_file_with_0600_permissions(
    clean_logger,
    tmp_path,
):
    log_path = tmp_path / "secure.log"

    logger = setup_logging(Config(log_file=str(log_path)))
    logger.info("Secure file logging test")

    for handler in logger.handlers:
        handler.flush()

    assert log_path.exists()
    assert "Secure file logging test" in log_path.read_text()

    permissions = stat.S_IMODE(log_path.stat().st_mode)
    assert permissions == 0o600


def test_file_logging_escapes_newlines(clean_logger, tmp_path):
    log_path = tmp_path / "secure.log"

    logger = setup_logging(Config(log_file=str(log_path)))
    logger.warning("Normal entry\nFORGED ENTRY")

    for handler in logger.handlers:
        handler.flush()

    content = log_path.read_text()

    assert "Normal entry\\nFORGED ENTRY" in content
    assert content.count("\n") == 1


def test_symlink_log_path_is_rejected(clean_logger, tmp_path):
    target = tmp_path / "target.log"
    target.write_text("Existing content")

    link = tmp_path / "linked.log"

    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks are not available on this system")

    with pytest.raises(ConfigError, match="Symbolic-link"):
        setup_logging(Config(log_file=str(link)))

    assert target.read_text() == "Existing content"


def test_log_file_parent_must_exist(clean_logger, tmp_path):
    log_path = tmp_path / "missing-directory" / "application.log"

    with pytest.raises(ConfigError, match="Cannot safely open"):
        setup_logging(Config(log_file=str(log_path)))

    assert not log_path.parent.exists()

def test_failed_file_logging_does_not_leave_console_handler(
    clean_logger,
    tmp_path,
):
    log_path = tmp_path / "missing-directory" / "application.log"

    with pytest.raises(ConfigError):
        setup_logging(Config(log_file=str(log_path)))

    assert clean_logger.handlers == []
