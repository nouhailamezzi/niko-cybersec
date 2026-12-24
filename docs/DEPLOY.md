# Deploying NIKO to Streamlit Community Cloud

NIKO is ready to deploy on **Streamlit Community Cloud** (Linux, Python 3.11 or 3.12).

## Streamlit Community Cloud Settings

1. Go to [share.streamlit.io](https://share.streamlit.io/) and click **New app**.
2. Fill in the deployment form:
   - **Repository:** `nouhailamezzi/niko-cybersec`
   - **Branch:** `feature/ui` *(or `main` after merging `feature/ui`)*
   - **Main file path:** `dashboard/app.py`
   - **Python version (Advanced settings):** `3.11` or `3.12`
3. **Secrets (Advanced settings → Secrets):**
   Paste optional Gemini configuration in TOML format (never commit secrets to Git):
   ```toml
   GEMINI_API_KEY = "your-gemini-api-key"
   GEMINI_MODEL = "gemini-3.5-flash-lite"
   ```
   - Without `GEMINI_API_KEY`, the app still starts and runs cleanly: the Guided Assistant reports the missing-key error safely without crashing, and the fixed-strategy dashboard uses deterministic template explanations and the deterministic rules planner.
   - Both `requirements.txt` (repo root) and `dashboard/requirements.txt` contain the full dependency list with Linux-compatible version ranges.
   - `.streamlit/config.toml` sets `base = "dark"`, `headless = true`, and `gatherUsageStats = false`.

## Isolation & Concurrency Guarantees

- Every dashboard run writes its incident spec, JSON report, and SQLite/lockfile sandbox into its own `tempfile.mkdtemp(prefix="niko-dashboard-")` directory — never into shared `reports/` or `sandbox/` folders.
- The app starts even when `reports/` and `sandbox/` do not exist (falling back to `fixtures/default.json`).
- A per-session lock prevents one visitor from starting overlapping runs in the same browser session.

## Post-Deploy Test List

Run these checks on the live deployed URL:

1. **Landing & theme:** Confirm the dark theme renders with the pinned NIKO logo/title header, the `Demo, simulated incident in a sandbox` notice, and the 7-step progress bar (`1. Input` highlighted).
2. **Detector (no key required):** Upload `data/examples/qa/failed-logins.log` and `data/examples/qa/vulnerable/requirements.txt`, click **Detect problems**, and verify findings, severity/status badges, and the **Not checked** list appear.
3. **No-key fallback (if `GEMINI_API_KEY` is omitted):** Click **Analyze selected findings** and verify the clear missing-key error message appears without an app crash.
4. **Live Gemini (if `GEMINI_API_KEY` is set in Secrets):** Run **Analyze selected findings**, approve an option with a justification, verify the guide renders, ask a question in chat, and download `niko-guided-security-report.md`.
5. **Existing fixed-strategy dashboard:** Expand **Existing fixed-strategy dashboard (legacy view)** -> check **Open existing fixed-strategy dashboard** -> in the sidebar select **Trusted manifest missing** -> **Run incident** -> verify `C` returns `UNCERTAIN`.
6. **Default `GO` + Approval + Runbook:** Select **Default recovery** -> **Run incident** -> verify `A=NO-GO`, `B=NO-GO`, `C=GO` -> enter a justification note -> **Save human decision** -> download both **Download decision report** and **Download recovery runbook**.
