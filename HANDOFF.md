# NIKO Project Handoff

## Current state

- Release branch: `feature/ui` (UI polish + Streamlit Community Cloud deployment readiness on top of `feature/final`).
- Fallback tag on `main`: `v1-submittable` (`d93b503`) — preserved and never deleted.
- Deployment guide: `docs/DEPLOY.md` (Streamlit Community Cloud, Linux, Python `3.11` / `3.12`, entry file `dashboard/app.py`).
- Both `requirements.txt` and `dashboard/requirements.txt` list the complete, identical dependency set with no Windows-only packages or relative `-r` includes.
- `.streamlit/config.toml` sets dark theme, `headless = true`, and `gatherUsageStats = false`.
- Secrets (`GEMINI_API_KEY`, `GEMINI_MODEL`) are read from environment variables or `st.secrets` with safe template/rules fallback when absent or failing, and `.streamlit/secrets.toml` and `.env` are gitignored.
- Every dashboard run uses an isolated per-run temp directory (`tempfile.mkdtemp(prefix="niko-dashboard-")`) and a per-session run lock (`niko_run_in_progress`), with a visible `"Demo, simulated incident in a sandbox"` banner and slow-mode spinner.
- Main screen: **NIKO Guided Security Assistant** (read-only upload/detection for logs, `requirements.txt`, and `package-lock.json`; redacted input; schema-validated Gemini diagnosis, approved guide, and chat with JSON mode, fence stripping, single retry, and safe error reasons; `--planner rules` sandbox testing on evidenced faults; human approval gating; Markdown security report export).
- Secondary view: **Open existing fixed-strategy dashboard** (six named scenarios, fixed-list faults, AI/rules/legacy treatments, 7 deterministic checks, restore points, version advisor, CycloneDX 1.5 SBOM, impact graph, continuity, blindspot, informational authorization tests, human approval saved to `reports/approvals.json`, decision report and runbook downloads).
- Bug fix verified in this release pass: `dashboard/app.py` no longer shadows `source` (the report file path) with `strategy.get("source")` inside the strategy loop, which previously caused a `TypeError` when clicking **Save human decision** on legacy A/B/C reports. Regression test added in `dashboard/tests/test_dashboard.py`.

## Windows setup and run commands

```powershell
powershell -ExecutionPolicy Bypass -File .\run_demo.ps1
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m niko.cli run --scenario default --out reports/latest.json --sandbox-dir sandbox/demo
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

## Verification results

- **Secret scan (working tree + full git history):** CLEAN (no `AQ.*`, `AIza*`, `AKIA*`, `gh*`, `sk-*`, private keys, or `.env` files). `.gitignore` covers `.env`, `reports/`, `sandbox/`, `dashboard/.cache/`, `__pycache__/`, `.venv/`, `.streamlit/secrets.toml`, and `niko/.planner_cache/`.
- **Full pytest suite (`.\.venv\Scripts\python.exe -m pytest -q`):** **233 passed** (output saved to `%TEMP%\niko-deploy-pytest.txt`).
- **Skipped / xfail tests:** None (`0 skipped`, `0 xfailed`).
- **6 CLI scenarios (real CLI, unchanged from v1):**
  - `default`: A=`NO-GO`, B=`NO-GO`, C=`GO` (`recommended=C`)
  - `c_incompatible_patch`: A=`NO-GO`, B=`NO-GO`, C=`NO-GO` (`recommended=None`)
  - `c_vulnerable_restore`: A=`NO-GO`, B=`NO-GO`, C=`NO-GO` (`recommended=None`)
  - `c_missing_transactions`: A=`NO-GO`, B=`NO-GO`, C=`NO-GO` (`recommended=None`)
  - `c_policy_disabled`: A=`NO-GO`, B=`NO-GO`, C=`NO-GO` (`recommended=None`)
  - `c_manifest_missing`: A=`NO-GO`, B=`NO-GO`, C=`UNCERTAIN` (`recommended=None`)
- **CI workflow (`.github/workflows/ci.yml`):** Valid; runs on `pull_request` to `main` and `workflow_dispatch`, uses Python `3.11`, installs `requirements.txt` and `dashboard/requirements.txt`, and runs `python -m pytest -q`. (Local verification runs on Python `3.13.12`.)

## Unmerged remote branches (not touched)

- `origin/feature/manar` (`39f3d73 Connect runbook download to dashboard`) — separate branch not merged into `feature/final`; runbook download is already connected in `dashboard/app.py`.

## Known limitations

- Live Gemini calls (diagnosis, guide, chat, AI planner) were not executed during automated verification because `GEMINI_API_KEY` is not set in the environment. All AI paths are covered by mocked tests and safe offline/no-key fallbacks.
- NIKO operates only on its own local practice mini-shop with synthetic advisories (`data/advisories.json`), fixed-list faults, and demo restore-point ages. It never connects to or modifies a real/production system.
- Users must review and apply any approved guide manually; AI text is never executed.
- `gh` CLI is not installed on this machine, so merging `feature/final` into `main` must be done through GitHub's Pull Request UI.
