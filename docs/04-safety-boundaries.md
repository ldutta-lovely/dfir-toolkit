
# 04 - Safety Boundaries

## Authorization

- Only analyze systems you own or have written permission to examine.
- Use authorized lab systems and synthetic or lawfully obtained evidence.
- Never run this toolkit against production or third-party systems without approval.

## Evidence Handling Rules

1. **Read-only by default:** The toolkit opens evidence in read mode only.
2. **Hash before and after:** Record SHA-256 at collection and verify before analysis.
3. **Work on copies:** Analyze copies where possible; keep originals untouched.
4. **Never commit evidence:** Memory dumps, real logs, credentials and EVTX from real systems stay out of Git (enforced by .gitignore and manual review).
5. **Minimize sensitive data:** Redact usernames, IPs or hostnames before sharing reports outside the lab.

## Interpretation Rules

- Detections are investigative leads, not proof of compromise.
- Every report must include limitations and false-positive notes.
- Severity and confidence are assessments, not facts.

## Prohibited Actions

- Deleting, editing or fixing evidence.
- Killing processes or changing persistence automatically.
- Exfiltrating collected data.
- Running offensive tests against anything except authorized mock apps or labs.

## Pre-Commit Safety Checklist

- [ ] No memory dumps, disk images or real EVTX files staged.
- [ ] No passwords, keys, tokens or .env files staged.
- [ ] No real system logs staged.
- [ ] git diff --cached reviewed line by line.
