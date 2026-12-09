"""Tests for the DFIR Toolkit command-line interface."""

import json

import pytest

from dfir_toolkit.cli import (
    EXIT_ERROR,
    EXIT_INTEGRITY_FAILURE,
    EXIT_SUCCESS,
    EXIT_USAGE,
    main,
)


def test_show_config_outputs_json(clean_dfir_environment, capsys):
    result = main(["show-config"])

    captured = capsys.readouterr()

    assert result == EXIT_SUCCESS

    config = json.loads(captured.out)
    assert config["log_level"] == "INFO"
    assert config["chunk_size"] == 1048576


def test_hash_command_returns_correct_digest(
    clean_dfir_environment,
    tmp_path,
    capsys,
):
    evidence = tmp_path / "sample.txt"
    evidence.write_text("Synthetic evidence")

    result = main(["hash", str(evidence)])

    captured = capsys.readouterr()

    assert result == EXIT_SUCCESS

    output = json.loads(captured.out)
    assert output["file"] == str(evidence)
    assert len(output["sha256"]) == 64
    assert "Hash calculation completed" in captured.err


def test_hash_missing_file_returns_error(
    clean_dfir_environment,
    tmp_path,
    capsys,
):
    missing = tmp_path / "missing.txt"

    result = main(["hash", str(missing)])

    captured = capsys.readouterr()

    assert result == EXIT_ERROR
    assert "File not found" in captured.err
    assert captured.out == ""


def test_missing_required_argument_returns_usage_error(
    clean_dfir_environment,
):
    with pytest.raises(SystemExit) as exc:
        main(["hash"])

    assert exc.value.code == EXIT_USAGE


def test_invalid_configuration_returns_error(
    clean_dfir_environment,
    capsys,
):
    result = main(["--chunk-size", "0", "show-config"])

    captured = capsys.readouterr()

    assert result == EXIT_ERROR
    assert "chunk_size must be greater than zero" in captured.err


def test_manifest_create_and_verify(
    clean_dfir_environment,
    tmp_path,
    capsys,
):
    evidence = tmp_path / "evidence.log"
    evidence.write_text("Synthetic forensic evidence")

    manifest_path = tmp_path / "manifest.json"

    create_result = main([
        "manifest",
        "create",
        str(evidence),
        "--case-label",
        "CLI-TEST",
        "--handler",
        "Test Analyst",
        "--output",
        str(manifest_path),
    ])

    create_output = capsys.readouterr()

    assert create_result == EXIT_SUCCESS
    assert manifest_path.exists()

    creation_data = json.loads(create_output.out)
    assert creation_data["case_label"] == "CLI-TEST"
    assert creation_data["items"] == 1

    verify_result = main([
        "manifest",
        "verify",
        str(manifest_path),
    ])

    verify_output = capsys.readouterr()

    assert verify_result == EXIT_SUCCESS

    verification_data = json.loads(verify_output.out)
    assert verification_data[0]["status"] == "OK"


def test_manifest_verify_detects_tampering(
    clean_dfir_environment,
    tmp_path,
    capsys,
):
    evidence = tmp_path / "evidence.log"
    evidence.write_text("Original evidence")

    manifest_path = tmp_path / "manifest.json"

    create_result = main([
        "manifest",
        "create",
        str(evidence),
        "--case-label",
        "TAMPER-TEST",
        "--handler",
        "Test Analyst",
        "--output",
        str(manifest_path),
    ])

    capsys.readouterr()
    assert create_result == EXIT_SUCCESS

    evidence.write_text("Modified evidence")

    verify_result = main([
        "manifest",
        "verify",
        str(manifest_path),
    ])

    captured = capsys.readouterr()

    assert verify_result == EXIT_INTEGRITY_FAILURE

    verification_data = json.loads(captured.out)
    assert verification_data[0]["status"] == "MODIFIED"


def test_manifest_create_requires_handler(
    clean_dfir_environment,
    tmp_path,
    capsys,
):
    evidence = tmp_path / "evidence.log"
    evidence.write_text("Synthetic evidence")

    result = main([
        "manifest",
        "create",
        str(evidence),
        "--case-label",
        "HANDLER-TEST",
        "--output",
        str(tmp_path / "manifest.json"),
    ])

    captured = capsys.readouterr()

    assert result == EXIT_ERROR
    assert "A handler is required" in captured.err
