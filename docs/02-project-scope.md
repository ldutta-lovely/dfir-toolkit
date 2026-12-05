
# 02 - Project Scope

## Project Name

Automated Digital Forensics & Incident Response Toolkit (dfir-toolkit)

## Goal

Build a Python-based forensic investigation toolkit that analyzes suspicious
system activity on Linux and Windows, preserves digital evidence, detects
suspicious indicators, correlates events, and generates professional
investigation reports.

## In Scope (Features)

1. Evidence integrity: SHA-256 hashing, manifests, chain of custody.
2. File metadata extraction: names, sizes, timestamps, permissions, hashes.
3. Linux authentication log parsing and detection.
4. Linux and Windows process investigation and threat detection.
5. Linux persistence (cron, systemd) and Windows persistence (Run keys, tasks, services, startup folders).
6. Windows Event Log (EVTX) and Sysmon analysis.
7. YARA rule loading, validation and scanning.
8. Volatility 3 memory analysis adapter.
9. Unified finding model.
10. UTC-normalized incident timeline.
11. Cross-source event correlation.
12. Case management (IDs, evidence registration, notes, status).
13. JSON, CSV and HTML reporting.
14. Incident response workflow recommendations.
15. Automated tests (unit, integration, regression).

## Out of Scope

- Real-time monitoring or an always-on agent.
- Active exploitation, offensive tooling or malware creation.
- Modifying, deleting or cleaning systems (no automated remediation).
- Analysis of systems without written authorization.
- Cloud, mobile and network packet forensics.
- A web UI or multi-user server (the toolkit is a CLI).

## Technology Stack

Python 3.11+, Kali Linux / Ubuntu, Windows 10/11, Windows Event Logs and
Sysmon, YARA, Volatility 3, psutil, SQLite, pytest, JSON/CSV/HTML.

## Platform Limitations (Documented Up Front)

- Reading /var/log/auth.log may require elevated read permission.
- Process command lines may be unavailable for other users' processes.
- Windows-only modules (Registry, EVTX) are tested with fixtures on Linux.
- Volatility 3 works only with compatible memory images and symbols.

## Success Criteria

The final project acceptance checklist from the roadmap is met,
tests pass, and an end-to-end simulated investigation is documented (Day 28).
