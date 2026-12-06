#!/usr/bin/env python3
"""Validate that Day 2 project documentation exists and is complete.

Exit code 0 = all checks passed, 1 = at least one check failed.
Usage: python3 scripts/check_docs.py
"""

import logging
import sys
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
log = logging.getLogger("check_docs")

PROJECT_ROOT = Path(__file__).resolve().parent.parent

REQUIRED_DOCS = {
    "README.md": ["DFIR Toolkit", "authorized"],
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
    ".gitignore": ["*.mem", "*.evtx", ".env"],
}


def check_file(relative_path: str, required_text: list[str]) -> bool:
    """Return True if the file exists, is non-empty and has all required text."""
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

    ok = True
    for text in required_text:
        if text.lower() not in content.lower():
            log.error("%s is missing required text: %r", relative_path, text)
            ok = False

    if ok:
        log.info("OK      %s", relative_path)
    return ok


def main() -> int:
    results = [
        check_file(path, needed)
        for path, needed in REQUIRED_DOCS.items()
    ]
    passed = sum(results)
    total = len(results)

    log.info("Result: %d/%d checks passed", passed, total)
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
