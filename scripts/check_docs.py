#!/usr/bin/env python3
"""Validate required DFIR Toolkit documentation."""

import logging
import sys
from pathlib import Path

logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s: %(message)s",
)
log = logging.getLogger("check_docs")

PROJECT_ROOT = Path(__file__).resolve().parent.parent

REQUIRED_DOCS = {
    "README.md": [
        "DFIR Toolkit",
        "authorized",
        "CLI and Configuration",
        "Day 5 complete",
        "file-meta",
        "08-file-metadata.md",
    ],
    "docs/01-dfir-concepts.md": [
        "What is DFIR?",
        "Chain of custody",
        "Incident Response Lifecycle",
    ],
    "docs/02-project-scope.md": [
        "In Scope",
        "Out of Scope",
        "Success Criteria",
    ],
    "docs/03-requirements.md": [
        "Functional Requirements",
        "Non-Functional Requirements",
        "FR-01",
    ],
    "docs/04-safety-boundaries.md": [
        "Authorization",
        "Read-only by default",
        "not proof",
    ],
    "docs/05-environment-setup.md": [
        "Requirements",
        "venv",
        "pytest",
    ],
    "docs/07-cli-and-configuration.md": [
        "Available Commands",
        "Configuration",
        "Environment variables",
        "Exit Codes",
        "Safety Notes",
    ],
    "docs/08-file-metadata.md": [
        "Metadata Collected",
        "Filesystem Flags",
        "Public API",
        "Forensic Safety Controls",
        "Findings are leads, not proof.",
    ],
    ".gitignore": [
        "*.mem",
        "*.evtx",
        ".env",
    ],
}


def check_file(relative_path: str, required_text: list[str]) -> bool:
    """Check file existence, content, and required text."""

    path = PROJECT_ROOT / relative_path

    if not path.is_file():
        log.error("MISSING file: %s", relative_path)
        return False

    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        log.error("Cannot read %s: %s", relative_path, exc)
        return False

    if not content.strip():
        log.error("EMPTY file: %s", relative_path)
        return False

    success = True

    for required in required_text:
        if required.lower() not in content.lower():
            log.error(
                "%s is missing required text: %r",
                relative_path,
                required,
            )
            success = False

    if success:
        log.info("OK      %s", relative_path)

    return success


def main() -> int:
    """Run all documentation checks."""

    results = [
        check_file(path, required)
        for path, required in REQUIRED_DOCS.items()
    ]

    passed = sum(results)
    total = len(results)

    log.info("Result: %d/%d checks passed", passed, total)

    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
