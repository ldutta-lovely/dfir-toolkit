
# 03 - Requirements

## Functional Requirements

| ID | Requirement | Planned Day |
|---|---|---|
| FR-01 | Compute SHA-256 hashes of files using chunked reads | 3 |
| FR-02 | Generate an evidence manifest with chain-of-custody fields | 3 |
| FR-03 | Provide a CLI with subcommands, config and logging | 4 |
| FR-04 | Extract file metadata (name, size, timestamps, permissions, hash) | 5 |
| FR-05 | Parse auth.log into structured login events | 6 |
| FR-06 | Detect repeated failures and success-after-failures | 7 |
| FR-07 | Collect Linux process data (PID, PPID, user, path, cmdline) | 8 |
| FR-08 | Collect Windows process data with documented limitations | 9 |
| FR-09 | Detect suspicious process paths and parent-child relations | 10 |
| FR-10 | Inspect Linux persistence (cron, systemd) | 11 |
| FR-11 | Inspect Windows persistence (Run keys, tasks, services, startup) | 12 |
| FR-12 | Parse EVTX and ingest Sysmon events | 13 |
| FR-13 | Detect suspicious Windows events | 14 |
| FR-14 | Load, validate and run YARA rules on authorized paths | 15 |
| FR-15 | Add severity and confidence to detections | 16 |
| FR-16 | Integrate Volatility 3 through an adapter | 17-18 |
| FR-17 | Use one unified Finding model across modules | 19 |
| FR-18 | Build a UTC chronological timeline | 20 |
| FR-19 | Correlate findings across sources | 21 |
| FR-20 | Manage cases (ID, evidence, notes, status) | 22 |
| FR-21 | Export JSON and CSV reports | 23 |
| FR-22 | Generate HTML reports | 24 |
| FR-23 | Provide IR workflow recommendations | 25 |

## Non-Functional Requirements

| ID | Requirement |
|---|---|
| NFR-01 | Collection is read-only by default |
| NFR-02 | Original evidence is never modified |
| NFR-03 | All inputs (paths, arguments, log lines) are validated |
| NFR-04 | Errors are handled gracefully and logged; the tool never crashes on bad input |
| NFR-05 | Modules are separated and independently testable |
| NFR-06 | Large files are processed in chunks, not loaded fully into memory |
| NFR-07 | Reports state that detections are leads, not proof |
| NFR-08 | No secrets, real evidence or sensitive logs are committed to Git |
| NFR-09 | Code is documented and tested with pytest |

## Security Requirements (Preview of the Day 27 Audit)

- Reject path traversal and unexpected file types.
- No shell execution of user-supplied strings.
- HTML reports must escape all evidence-derived text (prevents XSS from malicious log content).
- Dependencies are pinned and reviewed.

## Dependencies on Other Team Members

None identified in the roadmap for Day 1. Any later dependency is handled with clearly marked mock data.
