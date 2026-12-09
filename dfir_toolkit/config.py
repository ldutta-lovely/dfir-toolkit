
"""Validated configuration management for DFIR Toolkit."""

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dfir_toolkit.exceptions import ConfigError


@dataclass(frozen=True)
class Config:
    """Validated application configuration."""

    log_level: str = "INFO"
    log_file: str | None = None
    evidence_store: str = "evidence_store"
    default_handler: str = ""
    chunk_size: int = 1048576


DEFAULT_CONFIG_PATH = Path("config/default.json")

ENVIRONMENT_VARIABLES = {
    "DFIR_LOG_LEVEL": "log_level",
    "DFIR_LOG_FILE": "log_file",
    "DFIR_EVIDENCE_STORE": "evidence_store",
    "DFIR_DEFAULT_HANDLER": "default_handler",
    "DFIR_CHUNK_SIZE": "chunk_size",
}

VALID_LOG_LEVELS = {
    "DEBUG",
    "INFO",
    "WARNING",
    "ERROR",
    "CRITICAL",
}


def _validate_config(values: dict[str, Any]) -> Config:
    """Validate configuration values and return an immutable Config."""

    allowed_keys = set(Config.__dataclass_fields__)
    unknown_keys = set(values) - allowed_keys

    if unknown_keys:
        raise ConfigError(
            f"Unknown configuration keys: {', '.join(sorted(unknown_keys))}"
        )

    log_level = values["log_level"]
    if not isinstance(log_level, str):
        raise ConfigError("log_level must be a string")

    log_level = log_level.upper()
    if log_level not in VALID_LOG_LEVELS:
        raise ConfigError(f"Invalid log_level: {log_level}")

    log_file = values["log_file"]
    if log_file is not None:
        if not isinstance(log_file, str) or not log_file.strip():
            raise ConfigError("log_file must be null or a non-empty string")

    evidence_store = values["evidence_store"]
    if not isinstance(evidence_store, str) or not evidence_store.strip():
        raise ConfigError("evidence_store must be a non-empty string")

    default_handler = values["default_handler"]
    if not isinstance(default_handler, str):
        raise ConfigError("default_handler must be a string")

    chunk_size = values["chunk_size"]
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int):
        raise ConfigError("chunk_size must be an integer")

    if chunk_size <= 0:
        raise ConfigError("chunk_size must be greater than zero")

    return Config(
        log_level=log_level,
        log_file=log_file,
        evidence_store=evidence_store,
        default_handler=default_handler,
        chunk_size=chunk_size,
    )


def load_config(
    config_path: str | Path | None = None,
    cli_overrides: Mapping[str, Any] | None = None,
    environ: Mapping[str, str] | None = None,
) -> Config:
    """
    Load configuration using this precedence:

    built-in defaults < JSON file < environment < CLI overrides.
    """

    values = {
        "log_level": "INFO",
        "log_file": None,
        "evidence_store": "evidence_store",
        "default_handler": "",
        "chunk_size": 1048576,
    }

    # 1. Load JSON configuration.
    explicit_path = config_path is not None
    path = Path(config_path) if explicit_path else DEFAULT_CONFIG_PATH

    if path.exists():
        try:
            with path.open("r", encoding="utf-8") as config_file:
                file_values = json.load(config_file)
        except (OSError, json.JSONDecodeError) as exc:
            raise ConfigError(
                f"Cannot read configuration file {path}: {exc}"
            ) from exc

        if not isinstance(file_values, dict):
            raise ConfigError("Configuration file must contain a JSON object")

        unknown = set(file_values) - set(values)
        if unknown:
            raise ConfigError(
                f"Unknown configuration keys: {', '.join(sorted(unknown))}"
            )

        values.update(file_values)

    elif explicit_path:
        raise ConfigError(f"Configuration file does not exist: {path}")

    # 2. Apply environment variables.
    environment = os.environ if environ is None else environ

    for env_name, config_name in ENVIRONMENT_VARIABLES.items():
        if env_name not in environment:
            continue

        raw_value = environment[env_name]

        if config_name == "chunk_size":
            try:
                values[config_name] = int(raw_value)
            except (TypeError, ValueError) as exc:
                raise ConfigError(
                    f"{env_name} must contain an integer"
                ) from exc
        else:
            values[config_name] = raw_value

    # 3. Apply CLI overrides. None means no override was supplied.
    if cli_overrides is not None:
        if not isinstance(cli_overrides, Mapping):
            raise ConfigError("CLI overrides must be a mapping")

        unknown = set(cli_overrides) - set(values)
        if unknown:
            raise ConfigError(
                f"Unknown CLI configuration keys: {', '.join(sorted(unknown))}"
            )

        for key, value in cli_overrides.items():
            if value is not None:
                values[key] = value

    # 4. Validate the final merged configuration.
    return _validate_config(values)
