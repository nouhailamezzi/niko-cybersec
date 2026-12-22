# NIKO CyberSec Demo Script (Target: 2:30 max)

All terminal outputs, decisions, and UI labels match the actual app on `feature/final`. Do not claim live Gemini testing unless you actually run it with your own local key. Never show an API key on screen.

---

## One-Page PowerShell Prep Checklist (Off-Camera)

1. **Pre-run the default scenario** so `reports/latest.json` exists and the fixed-strategy dashboard is not empty:
   ```powershell
   Set-Location "<path-to-repo>"
   .\.venv\Scripts\python.exe -m niko.cli run --scenario default --out reports/latest.json --sandbox-dir sandbox/demo
   ```
   Expected line: `Scenario 'default' complete (A=NO-GO, B=NO-GO, C=GO; recommended=C).`

2. **Optional: enter a fresh Gemini key safely (hidden input, current session only):**
   ```powershell
   $secure = Read-Host "Enter GEMINI_API_KEY" -AsSecureString
   $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
   try {
       $env:GEMINI_API_KEY = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
   } finally {
       [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
       Remove-Variable secure, bstr -ErrorAction SilentlyContinue
   }
   ```
   Never echo `$env:GEMINI_API_KEY`, never create a `.env` file, and never commit a key.

3. **Start the dashboard** in PowerShell (keep font size readable at 1080p):
   ```powershell
   .\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
   ```

4. **Have ready in a file picker:** `data/examples/qa/failed-logins.log` and `data/examples/qa/vulnerable/requirements.txt`.

5. **Confirm clean state:** no personal paths, emails, tokens, or browser bookmarks visible.

---

## Second-by-Second Script (0:00 to 2:30)

### 0:00-0:20 (20s) - The Problem
- **Screen:** `NIKO Guided Security Assistant` (top of dashboard).
- **Click:** None yet; keep the landing screen visible.
- **Say:** "After an outage or ransomware event, a green health check is not enough. Restoring the wrong backup can bring back a vulnerable library, drop recent confirmed orders, or leave admin access policies disabled. NIKO tests recovery options on its own local practice shop before a human decides."

### 0:20-0:55 (35s) - Default Scenario: A & B Look Healthy, Both NO-GO; C is GO
- **Screen:** Scroll to **Open existing fixed-strategy dashboard** and check the box.
- **Click:** Select Quick example **Default recovery**, Treatment **Fixed strategies A/B/C**, and show the loaded `reports/latest.json` (or click **Run incident**).
- **Show:**
  - Strategy **A** (Restore latest snapshot): `/health` passes, yet decision is **`NO-GO`** because `patch_present` failed (`vulnerable-lib==1.0.0`).
  - Strategy **B** (Patch + restore old snapshot): `/health` passes, yet decision is **`NO-GO`** because `transactions_intact`, `policies_conformant`, and `rpo_met` failed.
  - Strategy **C** (Verified recovery): all 7 checks pass -> **`GO`**.
- **Say:** "Notice the health-check-only baseline problem: both A and B pass `/health`, so a naive check says they are up. NIKO's deterministic rules mark both NO-GO because of a vulnerable pin, missing orders, and policy drift. Strategy C passes every check and earns GO."

### 0:55-1:20 (25s) - The UNCERTAIN Case (`c_manifest_missing`)
- **Click:** In the sidebar **Existing fixed-strategy controls**, select Quick example **Trusted manifest missing**, keep Treatment **Fixed strategies A/B/C**, click **Run incident**.
- **Show:** Strategy **C** badge turns **`UNCERTAIN`**, with `manifest_available` and `transactions_intact` in `ERROR`, and **No GO strategy is recommended by this report**.
- **Say:** "When the trusted HMAC manifest is missing, NIKO does not guess GO or NO-GO. It returns UNCERTAIN because required integrity evidence is unavailable."

### 1:20-1:45 (25s) - New Feature Highlights: Problem Detector & Guided Assistant
- **Click:** Uncheck or scroll back up to **1. INPUT** in the Guided Security Assistant.
- **Action:** Type *"Checkout returned 503 after restart; check logs and dependencies."*, upload `data/examples/qa/failed-logins.log` and `data/examples/qa/vulnerable/requirements.txt`, click **Detect problems**.
- **Show:**
  - `repeated failed logins` (`failed-logins.log:1`, High, suspected) and the dependency finding (`requirements.txt:2`, source `OSV` / `data/advisories.json` labeled **Demo data**).
  - The **Not checked** list.
  - Note: if `GEMINI_API_KEY` is unset, clicking **Analyze selected findings** shows the safe missing-key message without crashing.
- **Say:** "NIKO also scans uploaded logs and manifests read-only, up to 1 MB each, never executing them. Secrets and emails are masked before Gemini sees anything, AI causes stay labeled unconfirmed, and evidenced faults are tested with the deterministic rules planner on our local practice shop."

### 1:45-2:10 (25s) - Human Approval & Runbook Download
- **Click:** Switch back to the default `GO` report in **Open existing fixed-strategy dashboard**, scroll to **Human approval**.
- **Action:**
  - Click **Save human decision** with an empty note to show it is blocked until a justification is entered.
  - Enter *"Verified all 7 checks and rollback steps."* and click **Save human decision** (saves to `reports/approvals.json`).
  - Click **Download decision report** and **Download recovery runbook**.
- **Say:** "A human stays in charge. NIKO requires a written justification before saving approval with the report hash and timestamp, and exports a Markdown decision report and recovery runbook."

### 2:10-2:30 (20s) - Close & Honest Boundary
- **Screen:** Show the approval confirmation and downloaded report/runbook.
- **Say:** "Everything runs locally on a practice mini-shop with synthetic advisories and injected faults—never on a real system. Restores, journal replay, patching, integrity checks, and policy checks execute for real inside the sandbox. AI proposes; deterministic checks verify; humans decide and apply the guide."
