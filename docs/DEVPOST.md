# NIKO CyberSec Recovery Readiness

**Tracks:** AI, Agentic Systems, Cybersecurity, Dev Tools

## Inspiration
After an incident, “the service is up” is not enough. A recovery can restore vulnerable software, lose confirmed transactions, or leave access controls weakened. We wanted a compact way to make those risks visible before cutover.

## What it does
NIKO compares recovery strategies against health, patch, transaction integrity, policy, manifest, RTO, and RPO checks. It produces deterministic GO, NO-GO, RESTRICTED, or UNCERTAIN decisions. The dashboard presents evidence and requires a human approval decision. Optional Gemini explanations summarize the report; an offline template works when Gemini is unavailable.

## How we built it
The project is designed around a local Python backend and a Streamlit dashboard that reads a JSON report. A trusted manifest checks confirmed order integrity, while a baseline describes expected access policies. Scenario fixtures support dashboard work and demos before backend integration.

## Challenges
The central challenge is representing missing evidence honestly. An unavailable manifest must be UNCERTAIN rather than silently treated as a pass. Another challenge is keeping generated explanations constrained to existing evidence and preventing them from changing deterministic decisions.

## What we learned
Recovery readiness spans several kinds of evidence. A health check alone cannot establish transaction integrity or policy correctness. A clear human decision point makes the system’s limits easier to understand.

## What is next
Complete and integrate the backend scenarios, validate reports against the shared schema, and improve evidence handling with additional realistic recovery cases.

## Limitations
This MVP demonstrates one simulated mini-shop ecosystem and a simulated incident. Fixture numbers are sample data. GO means only that the configured checks passed; it is not a guarantee of safe recovery.
