# Devpost Submission & Demo Video Checklist

Verified against `README.md`, `dashboard/app.py`, `dashboard/problem_detector.py`, `dashboard/guided_assistant.py`, `dashboard/explainer.py`, and `niko/` on `feature/submission-prep`.

## 1. Repository & Security Hygiene

- [ ] Repository is public on GitHub and default/submission branch is up to date.
- [ ] No `.env` file, `.streamlit/secrets.toml`, or API keys (`GEMINI_API_KEY`, `NIKO_HMAC_KEY`) are committed or printed in logs/screenshots.
- [ ] `README.md` setup and run commands work cleanly on Windows PowerShell:
  - `powershell -ExecutionPolicy Bypass -File .\run_demo.ps1`
  - `.\.venv\Scripts\python.exe -m pytest -q`
  - `.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py`
- [ ] All synthetic demo fixtures (`data/examples/`, `data/examples/qa/`, `data/demo_incidents/`, `data/advisories.json`) contain zero real secrets or customer data.

## 2. Devpost Form & Metadata

- [ ] Project title and tagline clearly describe **NIKO CyberSec Recovery Readiness** (local recovery-readiness verification and guided troubleshooting with deterministic `GO` / `NO-GO` / `RESTRICTED` / `UNCERTAIN` gates).
- [ ] All team members are added on Devpost.
- [ ] Relevant tracks selected (e.g., AI, Agentic Systems, Cybersecurity, Dev Tools — per `docs/DEVPOST.md`).
- [ ] Public GitHub URL and demo video URL (YouTube or Vimeo, embedding enabled) are attached.
- [ ] Submission completed ahead of the deadline.

## 3. Video Checklist (Under 3 Minutes)

- [ ] Total runtime is **under 3 minutes** (target **2:30–2:45** per `docs/VIDEO_SHOTLIST.md`).
- [ ] Terminal and Streamlit browser font sizes are readable at 1080p; no personal paths, tokens, or `GEMINI_API_KEY` values appear on screen.
- [ ] Covers the full Guided Assistant workflow: **upload → detect → diagnose → test → approve → guide → report → chat**.
- [ ] Explicitly shows all three decision outcomes verified by the real CLI/engine:
  - [ ] A valid recovery plan that gets **`GO`** (e.g., `c_vulnerable_restore` with `--planner rules` → `P1=GO`, or `default` Strategy `C=GO`).
  - [ ] A wrong/unrepaired plan that gets **`NO-GO`** (e.g., Strategy `A` restoring `vulnerable-lib==1.0.0` without patching → `patch_present:fail`, or `c_vulnerable_restore` with `--planner legacy` → `A/B/C=NO-GO`).
  - [ ] An advice-only / missing-evidence case labeled **`AI advice, not tested`** with status **`UNCERTAIN`** (and/or CLI `trusted_manifest_unavailable` → `UNCERTAIN`).
- [ ] Opens **Open existing fixed-strategy dashboard** to show the 7 deterministic checks, duration chart with RTO line, restore-point selector, version options, CycloneDX 1.5 SBOM, dependency path graph, and human approval (`reports/approvals.json`).

## 4. Technical Accuracy Check (Only Claim What the App Really Does)

### What NIKO really executes
- [ ] **Bounded, read-only problem detection** (`dashboard/problem_detector.py`):
  - Scans uploaded `.log`, `.txt`, `.json`, `.jsonl`, `.out` files (up to `1,000,000` bytes per file) for repeated failed logins (`>= 3`), admin endpoint requests/denied attempts, HTTP `5xx`/server errors, and database corruption indicators, while suppressing negated/healthy lines.
  - Parses exact `==` pins in `requirements.txt` (PyPI) and `packages` / `dependencies` in `package-lock.json` (npm).
  - Checks exact dependency versions against **OSV** (`/v1/querybatch` and `/v1/vulns/{id}`) and local synthetic `data/advisories.json` (matches labeled **Demo data**). Only package names, versions, and OSV IDs are sent to OSV; uploaded file contents are never sent.
  - Lists unsupported formats, unpinned ranges, oversized files, invalid JSON, non-UTF-8 files, and unchecked checks under **Not checked**.
- [ ] **Privacy redaction & schema-validated Gemini assistance** (`dashboard/guided_assistant.py`):
  - Masks emails, secret/password/key assignments, bearer tokens, JWTs, known key prefixes (`AIza`, `AKIA`, `gh[pousr]_`, `sk-`), and private-key blocks before sending up to `12,000` characters to Gemini (`DEFAULT_MODEL = "gemini-3.5-flash-lite"`).
  - Validates diagnosis, approved guide, and chat JSON against `schema/guided_diagnosis.schema.json`, `schema/approved_guide.schema.json`, and `schema/guided_chat.schema.json`.
  - Causes stay labeled **AI suspicion, not confirmed**; unquoted evidence is dropped and clears `supported_fault`. Command-like text is rejected in read-only checks, guides, and chat.
  - AI text is **never executed**, and AI **never decides `GO` or `NO-GO`**.
- [ ] **Approval gating & Markdown exports**:
  - Change checklist (**7. GUIDE**) and assistant chat stay locked until a human selects an option and submits a justification (**6. APPROVAL**).
  - Guided report (`niko-guided-security-report.md`), decision report (`<scenario>-decision-report.md`), and recovery runbook (`<scenario>-recovery-runbook.md`) export locally.
- [ ] **Real local sandbox recovery & deterministic decision engine** (`niko/`):
  - Executes SQLite snapshot restores, JSONL transaction-journal replay, lockfile patching (against synthetic `data/advisories.json`), baseline access-policy restoration, FastAPI `/health` checks, HMAC-SHA256 manifest verification, and deterministic `GO` / `NO-GO` / `RESTRICTED` / `UNCERTAIN` evaluation (`niko/decision.py`).
  - Supports `--planner legacy`, `--planner rules`, and `--planner ai` (falling back to `rules` if `GEMINI_API_KEY` is absent or output fails validation).

### Boundaries & non-claims (keep honest in Devpost text and narration)
- [ ] State plainly that the mini-shop, 5 fixed fault IDs, restore-point ages, `data/advisories.json`, and npm lockfile sample are **synthetic demo data** (npm packages are analyzed, not installed or run).
- [ ] State plainly that live Gemini API calls (diagnosis, guide, chat, AI planner) have **not been tested with a real `GEMINI_API_KEY`** in the automated test suite; all tests mock Gemini responses and error states.
- [ ] State plainly that `GO` means only that configured sandbox checks passed — not a guarantee of production safety or production cutover.
- [ ] Keep future items labeled as **Roadmap (not implemented)**: full vulnerability scanner, multi-ecosystem recovery execution beyond the local PyPI/mini-shop sandbox, full digital twin, backup scheduling, and production cutover.
