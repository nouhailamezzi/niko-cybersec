# Devpost Submission & Demo Video Checklist

Verified on `feature/final` ahead of the GenHacks deadline (**Dec 26, 2026 at 17:00 EST / 23:00 in Morocco**).

## 1. Repository & Secrets

- [ ] GitHub repository is **public** (`https://github.com/nouhailamezzi/niko-cybersec`).
- [ ] `main` is updated via Pull Request from `feature/final` (merge commit, no squash/rebase, no force-push).
- [ ] Tag `v1-submittable` (`d93b503`) is preserved as the fallback.
- [ ] No `.env` file, `.streamlit/secrets.toml`, or API keys (`GEMINI_API_KEY`, `NIKO_HMAC_KEY`) appear in git history, working tree, terminal, or screenshots.
- [ ] `.gitignore` covers `.env`, `.venv/`, `reports/`, `sandbox/`, `dashboard/.cache/`, and `__pycache__/`.

## 2. Video (Under 3 Minutes on YouTube)

- [ ] Recorded at **2 minutes 30 seconds or less** (hard limit: **under 3 minutes**) following `docs/DEMO_SCRIPT.md`.
- [ ] Uploaded to **YouTube** (public or unlisted) with **embedding enabled**.
- [ ] Shows:
  - [ ] The problem (a green `/health` check alone can hide vulnerable pins, lost orders, or disabled policies).
  - [ ] Default scenario: **A `NO-GO`**, **B `NO-GO`**, **C `GO`**.
  - [ ] `UNCERTAIN` case (`c_manifest_missing`).
  - [ ] Health-check-only baseline comparison.
  - [ ] Human approval with required justification (`reports/approvals.json`) and report/runbook download.
  - [ ] 1–2 highlights from the newer features (read-only problem detector & guided assistant).
- [ ] No API keys, personal emails, or real customer data visible on screen.

## 3. Devpost Submission Form

- [ ] Project title & description added (matching `docs/DEVPOST.md`).
- [ ] **All team members added** on Devpost.
- [ ] **Tracks chosen:** `AI`, `Agentic Systems`, `Cybersecurity`, and `Dev Tools`.
- [ ] **Links added:** public GitHub repo URL and YouTube demo video URL.
- [ ] Claims remain honest:
  - Real in local sandbox: SQLite snapshot restores, JSONL journal replay, lockfile patching, HMAC manifest verification, health/policy/RTO/RPO checks, deterministic decisions.
  - Simulated: incident corruption, synthetic advisories (`data/advisories.json`), injected faults, restore-point ages, slow-mode demo waits.
  - Local practice mini-shop only; never connects to production systems; user applies any approved guide manually.
  - Live Gemini calls were not tested in CI/automated tests without a real key.
- [ ] **Submitted well before Dec 26, 2026 at 17:00 EST (23:00 in Morocco).**
