"""Secure centralized logging configuration."""

import logging
import os
import sys
import time
from pathlib import Path

from dfir_toolkit.config import Config
from dfir_toolkit.exceptions import ConfigError


class UTCFormatter(logging.Formatter):
    """Formatter that uses UTC timestamps and escapes newlines."""

    converter = time.gmtime

    def format(self, record: logging.LogRecord) -> str:
        formatted = super().format(record)
        return formatted.replace("\r", "\\r").replace("\n", "\\n")


def _create_secure_file_handler(log_path: str) -> logging.StreamHandler:
    """Create a log file securely with permissions 0600."""

    path = Path(log_path)

    try:
        if path.is_symlink():
            raise ConfigError(
                f"Symbolic-link log paths are not allowed: {path}"
            )

        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND

        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW

        fd = os.open(path, flags, 0o600)

        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)

            stream = os.fdopen(fd, "a", encoding="utf-8")
        except Exception:
            os.close(fd)
            raise

        return logging.StreamHandler(stream)

    except ConfigError:
        raise
    except OSError as exc:
        raise ConfigError(
            f"Cannot safely open log file {path}: {exc}"
        ) from exc


def setup_logging(config: Config) -> logging.Logger:
    """Configure and return the application logger safely."""

    logger = logging.getLogger("dfir_toolkit")
    logger.setLevel(getattr(logging, config.log_level))
    logger.propagate = False

    for old_handler in logger.handlers[:]:
        logger.removeHandler(old_handler)
        old_handler.close()

    formatter = UTCFormatter(
        fmt="%(asctime)sZ %(levelname)s %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )

    new_handlers = []

    try:
        console_handler = logging.StreamHandler(sys.stderr)
        console_handler.setFormatter(formatter)
        new_handlers.append(console_handler)

        if config.log_file is not None:
            file_handler = _create_secure_file_handler(config.log_file)
            new_handlers.append(file_handler)
            file_handler.setFormatter(formatter)

    except Exception:
        for handler in new_handlers:
            handler.close()
        raise

    for handler in new_handlers:
        logger.addHandler(handler)

    return logger
