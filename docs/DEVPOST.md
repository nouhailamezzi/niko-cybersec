# NIKO CyberSec Recovery Readiness

**Tracks:** AI, Agentic Systems, Cybersecurity, Dev Tools

## Inspiration
After an incident, “the service is up” is not enough. A recovery can restore vulnerable software, lose confirmed transactions, or leave access controls weakened. We wanted a compact way to make those risks visible before cutover.

## What it does
NIKO compares recovery strategies against health, patch, transaction integrity, policy, manifest, RTO, and RPO checks. It produces deterministic GO, NO-GO, RESTRICTED, or UNCERTAIN decisions. The dashboard presents evidence and requires a human approval decision. Optional Gemini explanations summarize the report; an offline template works when Gemini is unavailable.

## How we built it
The local Python backend runs recovery strategies against isolated SQLite and lockfile copies in the project sandbox. It restores snapshots, replays a transaction journal, patches the lockfile using synthetic advisory data, restores baseline access policies, and verifies confirmed orders against a trusted HMAC manifest. The Streamlit dashboard invokes the backend CLI and displays its report.

## What is real and what is simulated
The incident itself is simulated: the incident runner replaces only the live database file inside the local sandbox with corruption bytes. No malware runs and no external or customer system is accessed. Recovery operations and checks execute for real on local sandbox files: database snapshots are restored, journal entries are replayed, the lockfile is patched, baseline policies are restored, confirmed orders are checked against the trusted manifest, and health and other checks run.

Reported strategy durations are measured wall-clock time. Slow mode adds clearly labeled demo delays; those waits are not benchmarks. Decisions are deterministic, and a human remains responsible for the final choice.

## Challenges
The central challenge is representing missing evidence honestly. An unavailable manifest must be UNCERTAIN rather than silently treated as a pass. Another challenge is keeping generated explanations constrained to existing evidence and preventing them from changing deterministic decisions.

## What we learned
Recovery readiness spans several kinds of evidence. A health check alone cannot establish transaction integrity or policy correctness. Missing evidence should stay UNCERTAIN instead of being treated as a pass. A clear human decision point makes the system's limits easier to understand.

## What is next
Extend the local MVP with additional recovery scenarios and ecosystems, while keeping the deterministic checks, report contract, and human approval boundary explicit.

## Limitations
This MVP demonstrates one mini-shop ecosystem and one simulated incident, all locally in a sandbox. GO means only that the configured checks passed; it is not a guarantee of safe recovery or a substitute for human review.
