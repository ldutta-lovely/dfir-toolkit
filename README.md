# DFIR Toolkit

Automated Digital Forensics & Incident Response Toolkit built with Python.

**Status:** Day 4 complete: CLI foundation, configuration management, secure logging, and exception handling.

## Features

- SHA-256 evidence hashing.
- Evidence manifest creation.
- Evidence integrity verification.
- Chain-of-custody records.
- Configuration through JSON, environment variables, and CLI options.
- Centralized secure logging.
- Structured command output and exit codes.

## Quick Start

Activate the virtual environment:

    source .venv/bin/activate

Display CLI help:

    python -m dfir_toolkit --help

Calculate an evidence hash:

    python -m dfir_toolkit hash /path/to/evidence.log

Create a manifest:

    python -m dfir_toolkit manifest create /path/to/evidence.log --case-label CASE-001 --handler "DFIR Analyst" --output manifest.json

Verify a manifest:

    python -m dfir_toolkit manifest verify manifest.json

Display effective configuration:

    python -m dfir_toolkit show-config

## Running Tests

    python -m pytest -v

## Documentation

- [DFIR Concepts](docs/01-dfir-concepts.md)
- [Project Scope](docs/02-project-scope.md)
- [Requirements](docs/03-requirements.md)
- [Safety Boundaries](docs/04-safety-boundaries.md)
- [Environment Setup](docs/05-environment-setup.md)
- [CLI and Configuration](docs/07-cli-and-configuration.md)

## Safety

Use only on authorized lab systems with synthetic or lawfully obtained evidence.

The toolkit is read-only by default. Never use test procedures on original forensic evidence.

Detections are investigative leads, not proof of compromise.
