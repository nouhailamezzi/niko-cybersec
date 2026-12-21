# NIKO Project Handoff

## Current state

- Active branch: `feature/detector`.
- The main dashboard is a guided defensive troubleshooting flow: bounded free-text input with optional imported logs and dependency manifests; read-only detection; schema-validated diagnosis; high-level options; sandbox tests for evidenced supported faults; human approval; an approval-gated guide/chat; and a redacted Markdown security report.
- Causes are always presented as unconfirmed hypotheses. Only fixed fault identifiers and existing strategies are tested; the existing checks and decision rules are unchanged. Unsupported issues remain `UNCERTAIN` and are labeled **AI advice, not tested**.
- AI output is never executed. The existing fixed-strategy dashboard remains available separately.
- Live Gemini diagnosis and chat output have not been tested with a real key; `GEMINI_API_KEY` was unset during this verification. Never print, log, or commit a key.

## Windows setup and run

From the repository root in PowerShell:

```powershell
& .\run_demo.ps1
```

Start the dashboard in another PowerShell window:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

The guided assistant requires `GEMINI_API_KEY` for diagnosis, guide generation, and chat. If it is absent or a request fails, a clear message is shown and the fixed-strategy dashboard can still be opened. Diagnosis requests JSON output, strips code fences, drops evidence not quoted in the redacted input, and retries one invalid response with safe validation feedback. Selected log findings include up to 10 preceding and 3 following redacted lines, within the diagnosis input limit. Descriptions and chat/approval inputs are bounded; common credentials and emails are masked before Gemini receives input. Detector uploads are read-only and capped at 1 MB per file. Fixed rules scan complete bounded logs, suppress negated/healthy lines, and label keyword matches as suspected unless there is an explicit database error. Exact dependency pins are checked against both OSV and `data/advisories.json`; local synthetic advisories are labeled demo data. OSV matches are expanded through the vulnerability detail endpoint; missing summary, severity, or fixed version is shown as `unknown`. Only dependency names/versions and returned OSV advisory IDs are sent to OSV, never uploaded file contents. The UI shows both sources and what was not checked. If no findings are detected or selected, no sandbox test runs and the result remains `UNCERTAIN`.

## Safety and verification

- Diagnosis evidence must quote the redacted input; likely causes remain unconfirmed.
- Guided sandbox tests invoke only the existing CLI with fixed fault IDs and legacy strategies. The AI-provided prose is not passed as a command or action.
- The assistant chat is available only after a human selects an option and provides a justification. Its guide is a checklist for human execution, not an automated change.
- Full suite: **204 passed** using `.\.venv\Scripts\python.exe -m pytest -q`; output: `%TEMP%\niko-guided-diagnosis-followup-pytest.txt`.
- Diagnosis and detector focused suite: **33 passed**.
