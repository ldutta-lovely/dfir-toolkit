
# 01 - DFIR Concepts

## What is DFIR?

Digital Forensics and Incident Response combines two disciplines:

- **Digital forensics:** Collecting and analyzing digital evidence without altering it.
- **Incident response:** Detecting, containing and recovering from security incidents.

## Core Principles

1. **Preserve original evidence.** Analysis is done on copies or read-only access.
2. **Verify integrity.** SHA-256 hashes help prove evidence was not modified.
3. **Maintain chain of custody.** Record who handled evidence, when, and why.
4. **Document everything.** Every action must be reproducible.
5. **Detections are leads, not proof.** A finding needs analyst validation.

## Evidence Sources in This Project

| Source | Platform | Example Artifact |
|---|---|---|
| Authentication logs | Linux | /var/log/auth.log |
| File metadata | Both | size, timestamps, permissions, SHA-256 |
| Running processes | Both | PID, PPID, user, path, command line |
| Persistence | Linux | cron, systemd services |
| Persistence | Windows | Registry Run keys, scheduled tasks, services |
| Event logs | Windows | EVTX, Sysmon |
| Malware signatures | Both | YARA rules |
| Memory | Both | memory images via Volatility 3 |

## Incident Response Lifecycle

1. **Triage:** Quick assessment of severity and scope.
2. **Investigation:** Gather and analyze evidence.
3. **Containment:** Limit the spread or damage.
4. **Recovery:** Restore normal operations.
5. **Lessons learned:** Improve defenses and processes.

## Key Terms

- **Evidence:** Data that helps explain what happened.
- **Chain of custody:** Documented history of evidence handling.
- **IOC:** Indicator of Compromise, an observable sign of potentially malicious activity.
- **Triage:** Initial assessment to identify urgent threats.
- **Timeline:** Chronological record of events across sources, normalized to UTC.
- **Correlation:** Linking events from different sources into one investigative picture.
- **Finding:** An individual detection result produced by the toolkit.
- **Order of volatility:** Collect the most short-lived data first, such as memory and running processes, before less volatile disk data and logs.

## Attacker / Defender / GRC Views

- **Attacker:** May attempt brute force, create persistence, or hide activity in unusual process paths.
- **Defender (SOC):** Detects repeated authentication failures, unusual parent-child processes, and new startup entries.
- **GRC:** Focuses on evidence integrity, auditability, authorization, and access control.

## Important Interpretation Rule

All detections produced by this toolkit are investigative leads, not proof of compromise. Findings must be validated by an analyst using additional evidence.
