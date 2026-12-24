# NIKO CyberSec — Demo Video Shotlist (Target: 2:45, Max: 3:00)

A shot-by-shot recording plan covering **upload → detect → diagnose → test → approve → guide → report → chat** and the three required decision outcomes (**`GO`**, wrong plan **`NO-GO`**, and advice-only **`not tested`**).

All CLI decisions below were confirmed directly by running `.\.venv\Scripts\python.exe -m niko.cli` on `feature/detector`.

## Pre-Recording Setup (Off-Camera)

1. Confirm no `.env` file exists in the repo and no API key is visible in terminal history.
2. Start the dashboard from the repo root:
   ```powershell
   .\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
   ```
3. Keep a second PowerShell window ready in the repo root for the CLI confirmation shots (font size >= 16 pt).
4. Have `data/examples/qa/` and `data/examples/` open in a file picker for quick upload.
5. Note on Gemini key: Automated tests have not tested live Gemini calls with a real key. If recording without `GEMINI_API_KEY`, show the clear missing-key error state and transition to the existing fixed-strategy dashboard / CLI; if recording with a local key, keep it strictly off-screen.

---

## Shot-by-Shot Plan (0:00 – 2:45)

### Shot 1 · 0:00 – 0:20 · Hook & **Upload** (`1. INPUT`)
- **Screen:** `NIKO Guided Security Assistant` (`dashboard/app.py`), section **1. INPUT**.
- **Action:**
  - Briefly state the problem: after an incident, "the service is up" is not enough — a hasty restore can reintroduce vulnerable dependencies, lose confirmed orders, or weaken access controls.
  - Type a short problem description (e.g., *"Checkout returns 503 after restart; verify auth logs and dependencies before restoring."*).
  - Drag/upload `data/examples/qa/failed-logins.log`, `data/examples/qa/vulnerable/requirements.txt`, and `data/examples/qa/broken.log` into **Import logs, requirements.txt, or package-lock.json files (optional)**.
- **Narration:** *"NIKO reads uploaded logs and dependency manifests up to 1 MB without ever executing or installing them. Even invalid files don't crash the scan."*

### Shot 2 · 0:20 – 0:45 · **Detect** (`2. PROBLEM DETECTION`)
- **Screen:** Click **Detect problems**, scroll through **2. PROBLEM DETECTION**.
- **Action:**
  - Show the `repeated failed logins` finding (`failed-logins.log:1 · High · suspected`), the dependency finding (`requirements.txt:2`, source `OSV` / `data/advisories.json`), the warning for non-UTF-8 `broken.log`, and the **Not checked** list.
  - Check **Include this finding** on the relevant findings, then click **Analyze selected findings**.
- **Narration:** *"Fixed rules scan full bounded logs and suppress healthy lines, while exact dependency pins check OSV and local demo advisories. Only user-selected findings move forward, and what wasn't checked stays explicit."*

### Shot 3 · 0:45 – 1:05 · **Diagnose** (`3. DIAGNOSIS` & `4. SOLUTIONS`)
- **Screen:** Sections **3. DIAGNOSIS** and **4. SOLUTIONS** (or if no `GEMINI_API_KEY` is configured, show the safe error banner and note the schema-validated diagnosis structure).
- **Action:**
  - Point out the redaction rule (passwords, keys, bearer tokens, emails masked before Gemini), the **AI suspicion, not confirmed** caption, quoted evidence excerpts, missing information, manual read-only check, and the 2–3 high-level options mapped to fixed strategies `A`, `B`, or `C`.
- **Narration:** *"Secrets and emails are masked before leaving the machine. Gemini returns schema-validated JSON—its causes stay labeled AI suspicion, not confirmed, and options cannot invent arbitrary commands."*

### Shot 4 · 1:05 – 1:45 · **Test** — `GO`, wrong plan `NO-GO`, and advice-only `"not tested"`
Show all three outcomes cleanly across the guided testing section and the verified fixed-strategy / CLI engine:

1. **Advice-only result (`"AI advice, not tested"` / `UNCERTAIN`):**
   - **Screen:** Section **5. TESTING** when an issue has no evidenced fixed-fault mapping (`supported_fault: null`, or no findings selected).
   - **Expected UI text:** `Status: UNCERTAIN`, caption `AI advice, not tested`, warning `AI advice, not tested; status is UNCERTAIN:` with `recommended_option_id = None`.
   - **Narration:** *"When a problem doesn't map with evidence to a supported sandbox fault, NIKO refuses to guess: options are labeled AI advice, not tested and status stays UNCERTAIN."*

2. **Wrong plan (`NO-GO`) vs. Valid recovery (`GO`) — confirmed with real CLI:**
   - **Screen:** Switch briefly to PowerShell (or **Open existing fixed-strategy dashboard** → **Rules planner** vs. **Fixed strategies A/B/C**).
   - **Confirmed CLI commands & observed outputs:**
     - **Wrong plans get `NO-GO` (`default` A/B and `c_vulnerable_restore` legacy):**
       ```powershell
       .\.venv\Scripts\python.exe -m niko.cli run --incident data/examples/c_vulnerable_restore.json --planner legacy --out reports/shot-nogo.json --sandbox-dir sandbox/shot-nogo
       ```
       Observed output:
       `Incident input complete (A=NO-GO, B=NO-GO, C=NO-GO; recommended=None).`
       (`A` and `C` fail `patch_present` because `vulnerable-lib==1.0.0` remains unpatched; `B` fails `transactions_intact`, `policies_conformant`, and `rpo_met`.)
     - **Incident / plan that gets `GO` (`c_vulnerable_restore` with `--planner rules` and `default` Strategy `C`):**
       ```powershell
       .\.venv\Scripts\python.exe -m niko.cli run --incident data/examples/c_vulnerable_restore.json --planner rules --out reports/shot-go.json --sandbox-dir sandbox/shot-go
       ```
       Observed output:
       `Incident input complete (P1=GO; recommended=P1).`
       (Rules plan `P1` restores snapshot, patches `vulnerable-lib` to `1.2.1`, and passes all 7 checks. Likewise, `.\.venv\Scripts\python.exe -m niko.cli run --scenario default` outputs `Scenario 'default' complete (A=NO-GO, B=NO-GO, C=GO; recommended=C).`)
     - *(Optional CLI `UNCERTAIN` confirmation)*:
       ```powershell
       .\.venv\Scripts\python.exe -m niko.cli run --incident data/demo_incidents/trusted_manifest_unavailable.json --planner rules --out reports/shot-uncertain.json --sandbox-dir sandbox/shot-uncertain
       ```
       Observed output:
       `Incident input complete (P1=UNCERTAIN, P2=UNCERTAIN; recommended=None).` (`transactions_intact:error`, `manifest_available:error`, `rpo_met:error`).
   - **Narration:** *"In the local practice shop—never a real system—recovery operations execute for real on isolated SQLite, journal, policy, and lockfile copies. Skipping the patch gives NO-GO; the verified rules plan restores, patches, passes all seven checks, and earns GO."*
   - **Guided Assistant testing (`5. TESTING`):** With `dashboard/guided_assistant.py` using `--planner rules`, evidenced faults (`vulnerable_restore`, `missing_transactions`, `policy_disabled`, `incompatible_patch`) reach **`GO`** (`P1=GO`) in **5. TESTING** and pre-select the matching option, `manifest_missing` remains **`UNCERTAIN`**, and unmapped advice-only inputs stay **`AI advice, not tested`** (`UNCERTAIN`).

### Shot 5 · 1:45 – 2:05 · **Approve** (`6. APPROVAL`)
- **Screen:** Back in Guided Assistant section **6. APPROVAL** (and/or **Human approval** in the fixed-strategy view).
- **Action:**
  - Show that section **7. GUIDE** says *"A change checklist and assistant chat are available only after approval."*
  - Select an option in **Choose an option to approve**, type an **Approval justification** (e.g., *"Reviewed findings, sandbox checks, and rollback steps."*), and click **Approve option and request guide**.
- **Narration:** *"No change checklist or chat unlocks until a human selects an option and records a justification. Approval records responsibility; it never overrides a NO-GO or UNCERTAIN result."*

### Shot 6 · 2:05 – 2:20 · **Guide** (`7. GUIDE`)
- **Screen:** Section **7. GUIDE** after approval.
- **Action:**
  - Scroll through **Back up first** and one numbered step showing **Change**, **Expected result**, **Verify**, and **Rollback**.
- **Narration:** *"After approval, NIKO generates a human-executed checklist with backups, verification, and rollback. NIKO never executes this text."*

### Shot 7 · 2:20 – 2:35 · **Chat** (`Ask the approved-guide assistant`)
- **Screen:** **Ask the approved-guide assistant** below the guide.
- **Action:**
  - Type a question (e.g., *"What verification step should I run first, and where is package-lock.json located?"*) and click **Ask assistant**.
  - Show the constrained reply.
- **Narration:** *"The post-approval chat explains current findings, test results, and the approved guide—it cannot run commands, approve changes, or flip a decision."*

### Shot 8 · 2:35 – 2:45 · **Report** (`7. REPORT`) & Closing Boundary
- **Screen:** Section **7. REPORT** -> click **Download guided security report** (`niko-guided-security-report.md`), and briefly flash the **Open existing fixed-strategy dashboard** decision-report / runbook download buttons.
- **Narration:** *"Finally, NIKO exports a redacted Markdown report containing input, findings, options, sandbox checks, approval, guide, and chat. AI proposes; deterministic sandbox checks verify; humans decide."*
