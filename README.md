# DFIR Toolkit

Automated Digital Forensics & Incident Response Toolkit built with Python.

**Status:** Day 5 complete: CLI foundation, configuration management, secure logging, exception handling, and file metadata extraction.

## Features

- SHA-256 evidence hashing.
- Evidence manifest creation.
- Evidence integrity verification.
- Chain-of-custody records.
- File metadata extraction, including permissions, ownership, timestamps, and SHA-256 hashes.
- Safe directory traversal without following symbolic links.
- Configuration through JSON, environment variables, and CLI options.
- Centralized secure logging.
- Structured command output and exit codes.

## Quick Start

Activate the virtual environment:

```bash
source .venv/bin/activate
```

Display CLI help:

```bash
python -m dfir_toolkit --help
```

Calculate an evidence hash:

```bash
python -m dfir_toolkit hash /path/to/evidence.log
```

Extract file metadata:

```bash
python -m dfir_toolkit file-meta /path/to/evidence.log
```

Extract metadata recursively in JSON format:

```bash
python -m dfir_toolkit file-meta /path/to/evidence -r --json
```

Create a manifest:

```bash
python -m dfir_toolkit manifest create /path/to/evidence.log --case-label CASE-001 --handler "DFIR Analyst" --output manifest.json
```

Verify a manifest:

```bash
python -m dfir_toolkit manifest verify manifest.json
```

Display effective configuration:

```bash
python -m dfir_toolkit show-config
```

## Running Tests

```bash
python -m pytest -v
```

## Documentation

- [DFIR Concepts](docs/01-dfir-concepts.md)
- [Project Scope](docs/02-project-scope.md)
- [Requirements](docs/03-requirements.md)
- [Safety Boundaries](docs/04-safety-boundaries.md)
- [Environment Setup](docs/05-environment-setup.md)
- [CLI and Configuration](docs/07-cli-and-configuration.md)
- [File Metadata Extraction](docs/08-file-metadata.md)

## Safety

Use only on authorized lab systems with synthetic or lawfully obtained evidence.

The toolkit is read-only by default. Never use test procedures on original forensic evidence.

Detections are investigative leads, not proof of compromise.

**Forensic principle: Findings are leads, not proof.**
