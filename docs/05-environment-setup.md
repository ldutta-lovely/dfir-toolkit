# 05 - Environment Setup

## Requirements

- Python 3.11+
- Git
- Kali Linux / Ubuntu or Windows 10/11

## Setup

    git clone <repo-url> dfir-toolkit
    cd dfir-toolkit
    python3 -m venv .venv

    # Linux / Kali / Ubuntu
    source .venv/bin/activate

    # Windows PowerShell
    # .venv\Scripts\Activate.ps1

    python -m pip install --upgrade pip
    python -m pip install -r requirements.txt

## Optional Dependencies (Day 15+ / Day 17+)

YARA and Volatility are optional dependencies. Install them when their
respective project phases begin.

    python -m pip install -r requirements-optional.txt

## Verify

    python -m pytest
    python scripts/check_docs.py

## Notes

- The `.venv/` directory must never be committed to Git.
- Use authorized lab systems and synthetic evidence only.
- Do not commit real evidence, credentials, or sensitive forensic data.
