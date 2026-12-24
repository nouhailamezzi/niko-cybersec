# Pull request title

Release NIKO v3: Guided Security Assistant, Problem Detector, Dark UI, and Streamlit Cloud Deployment (`feature/ui` -> `main`)

# Pull request description

## Summary

- Add **NIKO Guided Security Assistant** as the primary flow: bounded read-only detection for uploaded logs, `requirements.txt`, and `package-lock.json` (OSV + synthetic `data/advisories.json` fallback); credential/email redaction; schema-validated Gemini diagnosis, approved guide, and chat with JSON mode, single retry, and safe error fallbacks; `--planner rules` sandbox testing for evidenced faults; approval-gated guide/chat; and redacted Markdown security report export.
- Preserve **Existing fixed-strategy dashboard** (six named scenarios, fixed-list faults, AI/rules/legacy treatments, 7 deterministic checks, restore points, version advisor, CycloneDX 1.5 SBOM, impact graph, continuity, blindspot, informational authorization tests, audited human approval, decision report and runbook downloads).
- Add unified dark theme (`.streamlit/config.toml`), pinned NIKO logo header, WCAG >= 4.5:1 badges/step bar, and Streamlit Community Cloud readiness (`docs/DEPLOY.md`, synced root & `dashboard/requirements.txt`, `st.secrets` support, per-run temp isolation, and per-session run lock).

## Simulation boundary

The incident, synthetic advisories, injected faults, and restore-point ages are demo inputs. Recovery operations and checks execute for real on isolated local sandbox copies: snapshot restores, JSONL journal replay, lockfile patching, policy restoration, transaction-integrity verification, health checks, and deterministic decisions (`GO`, `NO-GO`, `RESTRICTED`, `UNCERTAIN`). NIKO tests on its own practice shop, never on a real or production system.

## Verification

- `.\.venv\Scripts\python.exe -m pytest -q` — **233 passed, 0 failed** in 137.31s.
- Headless Streamlit serve check (`dashboard/app.py`) — `/_stcore/health` and `/` returned HTTP `200` with zero exceptions.
- Secret scan across tracked files and `feature/ui` git history — **clean** (no `.env`, `.streamlit/secrets.toml`, or key patterns).
