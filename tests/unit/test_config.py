"""Tests for configuration loading, precedence, and validation."""

import json

import pytest

from dfir_toolkit.config import Config, load_config
from dfir_toolkit.exceptions import ConfigError


def test_default_configuration(clean_dfir_environment):
    config = load_config(environ={})

    assert config == Config(
        log_level="INFO",
        log_file=None,
        evidence_store="evidence_store",
        default_handler="",
        chunk_size=1048576,
    )


def test_load_configuration_from_json(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({
        "log_level": "DEBUG",
        "evidence_store": "custom_evidence",
        "chunk_size": 2048,
    }))

    config = load_config(config_path=path, environ={})

    assert config.log_level == "DEBUG"
    assert config.evidence_store == "custom_evidence"
    assert config.chunk_size == 2048


def test_environment_overrides_json(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({
        "log_level": "INFO",
        "chunk_size": 1024,
    }))

    config = load_config(
        config_path=path,
        environ={
            "DFIR_LOG_LEVEL": "WARNING",
            "DFIR_CHUNK_SIZE": "4096",
        },
    )

    assert config.log_level == "WARNING"
    assert config.chunk_size == 4096


def test_cli_overrides_environment_and_json(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({
        "log_level": "INFO",
        "chunk_size": 1024,
    }))

    config = load_config(
        config_path=path,
        environ={
            "DFIR_LOG_LEVEL": "WARNING",
            "DFIR_CHUNK_SIZE": "4096",
        },
        cli_overrides={
            "log_level": "DEBUG",
            "chunk_size": 8192,
        },
    )

    assert config.log_level == "DEBUG"
    assert config.chunk_size == 8192


def test_none_cli_override_does_not_replace_value():
    config = load_config(
        environ={"DFIR_LOG_LEVEL": "ERROR"},
        cli_overrides={"log_level": None},
    )

    assert config.log_level == "ERROR"


def test_log_level_is_normalized():
    config = load_config(
        environ={"DFIR_LOG_LEVEL": "debug"},
    )

    assert config.log_level == "DEBUG"


def test_missing_explicit_config_file_raises(tmp_path):
    with pytest.raises(ConfigError, match="does not exist"):
        load_config(
            config_path=tmp_path / "missing.json",
            environ={},
        )


def test_invalid_json_raises(tmp_path):
    path = tmp_path / "invalid.json"
    path.write_text("{invalid json")

    with pytest.raises(ConfigError, match="Cannot read"):
        load_config(config_path=path, environ={})


def test_non_object_json_raises(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps(["invalid"]))

    with pytest.raises(ConfigError, match="JSON object"):
        load_config(config_path=path, environ={})


def test_unknown_configuration_key_raises(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"unknown_option": True}))

    with pytest.raises(ConfigError, match="Unknown"):
        load_config(config_path=path, environ={})


@pytest.mark.parametrize(
    "values",
    [
        {"log_level": "INVALID"},
        {"log_level": 123},
        {"log_file": ""},
        {"evidence_store": ""},
        {"default_handler": 123},
        {"chunk_size": 0},
        {"chunk_size": -1},
        {"chunk_size": True},
        {"unknown_option": "value"},
    ],
)
def test_invalid_cli_overrides_raise(values):
    with pytest.raises(ConfigError):
        load_config(environ={}, cli_overrides=values)


def test_invalid_environment_chunk_size_raises():
    with pytest.raises(ConfigError, match="DFIR_CHUNK_SIZE"):
        load_config(environ={"DFIR_CHUNK_SIZE": "not-a-number"})


def test_invalid_environment_log_level_raises():
    with pytest.raises(ConfigError, match="Invalid log_level"):
        load_config(environ={"DFIR_LOG_LEVEL": "TRACE"})


def test_configuration_is_immutable():
    config = load_config(environ={})

    with pytest.raises(AttributeError):
        config.log_level = "DEBUG"
