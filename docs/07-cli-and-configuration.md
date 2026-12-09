# CLI and Configuration

## Overview

The DFIR Toolkit provides a command-line interface for evidence hashing, manifest creation, manifest verification, and configuration inspection.

Start the CLI with:

    python -m dfir_toolkit --help

## Available Commands

### 1. Calculate a SHA-256 hash

    python -m dfir_toolkit hash /path/to/evidence.log

Calculates the SHA-256 digest of the specified file and displays the result as JSON.

### 2. Create an evidence manifest

    python -m dfir_toolkit manifest create /path/to/evidence.log --case-label CASE-001 --handler "Analyst Name" --output manifest.json

Creates a manifest containing evidence metadata, SHA-256 hashes, and initial chain-of-custody information.

The output manifest is not overwritten if it already exists.

### 3. Verify an evidence manifest

    python -m dfir_toolkit manifest verify manifest.json

Possible verification statuses:

- OK: Evidence hash matches the manifest.
- MODIFIED: Evidence content has changed.
- MISSING: Evidence file cannot be found.
- ERROR: Evidence could not be checked.

An integrity failure returns exit code 3.

### 4. Display effective configuration

    python -m dfir_toolkit show-config

Displays the effective configuration as JSON.

## Configuration

Configuration precedence, from lowest to highest:

1. Built-in defaults.
2. config/default.json.
3. Environment variables.
4. Explicit CLI options.


The default `config/default.json` path is resolved relative to the current working directory. When running the CLI outside the project directory, the default JSON file is not automatically discovered and built-in defaults are used. Use `--config /path/to/config.json` to load a configuration file explicitly.

### Configuration fields

| Setting | Default | Description |
|---|---|---|
| log_level | INFO | Logging verbosity |
| log_file | null | Optional log file path |
| evidence_store | evidence_store | Reserved evidence-store setting |
| default_handler | Empty | Default manifest handler |
| chunk_size | 1048576 | Hashing read size in bytes |

The evidence_store setting is reserved for future functionality and is not currently used by the available commands.

The configured chunk size is used by the hash command. Manifest hashing currently uses the evidence module's default chunk size.

### Environment variables

| Environment variable | Configuration field |
|---|---|
| DFIR_LOG_LEVEL | log_level |
| DFIR_LOG_FILE | log_file |
| DFIR_EVIDENCE_STORE | evidence_store |
| DFIR_DEFAULT_HANDLER | default_handler |
| DFIR_CHUNK_SIZE | chunk_size |

Example:

    export DFIR_LOG_LEVEL=DEBUG
    export DFIR_CHUNK_SIZE=2097152
    export DFIR_DEFAULT_HANDLER="DFIR Analyst"

### CLI configuration options

Configuration options must appear before the subcommand.

Example:

    python -m dfir_toolkit --log-level DEBUG --chunk-size 2048 hash sample.txt

Available options:

- --config
- --log-level
- --log-file
- --evidence-store
- --default-handler
- --chunk-size

An explicitly supplied configuration file that does not exist or contains invalid configuration causes an error.

## Logging and Security

The logging system provides:

- Console logging to stderr.
- Optional file logging.
- UTC timestamps.
- Newline escaping to prevent forged log entries.
- File permissions restricted to 0600.
- Symbolic-link rejection for log-file paths.

Command results are written to stdout. Diagnostic messages are written to stderr.

## Exit Codes

| Exit code | Meaning |
|---|---|
| 0 | Successful execution |
| 1 | Expected operational or configuration error |
| 2 | Invalid command-line usage |
| 3 | Evidence integrity failure |
| 4 | Unexpected internal error |

## Safety Notes

- Use only on authorized systems and lawfully obtained evidence.
- Perform testing with synthetic evidence.
- Do not modify original forensic evidence.
- Store generated manifests and logs securely.
- An integrity result is an investigative finding, not proof of compromise.

## Current Limitations

- No separate evidence-preservation or copying command is implemented yet.
- The configured evidence-store path is reserved for future functionality.
- Manifest hashing currently uses the evidence module's default chunk size.
- The CLI does not perform automated remediation or modify evidence.
