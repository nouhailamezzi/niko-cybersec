# NIKO Project Handoff

## Current state

- Active branch: `feature/guided-fix`.
- The main dashboard is a guided defensive troubleshooting flow: bounded free-text input with optional imported log files (no log pasting required), masked before Gemini; schema-validated diagnosis; high-level options; sandbox tests for evidenced supported faults; human approval; an approval-gated guide/chat; and a redacted Markdown security report.
- Causes are always presented as unconfirmed hypotheses. Only fixed fault identifiers and existing strategies are tested; the existing checks and decision rules are unchanged. Unsupported issues remain `UNCERTAIN` and are labeled **AI advice, not tested**.
- AI output is never executed. The existing fixed-strategy dashboard remains available separately.
- Live Gemini diagnosis and chat output have not been tested with a real key. Never print, log, or commit a key.

## Windows setup and run

From the repository root in PowerShell:

```powershell
& .\run_demo.ps1
```

Start the dashboard in another PowerShell window:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

The guided assistant requires `GEMINI_API_KEY` for diagnosis, guide generation, and chat. If it is absent or a request fails, a clear message is shown and the fixed-strategy dashboard can still be opened. Inputs are limited to 12,000 characters; chat and approval justification are separately bounded. Common credentials and emails are masked before Gemini receives input.

## Safety and verification

- Diagnosis evidence must quote the redacted input; likely causes remain unconfirmed.
- Guided sandbox tests invoke only the existing CLI with fixed fault IDs and legacy strategies. The AI-provided prose is not passed as a command or action.
- The assistant chat is available only after a human selects an option and provides a justification. Its guide is a checklist for human execution, not an automated change.
- Current full suite: **186 passed** using `.\.venv\Scripts\python.exe -m pytest -q`; output: `%TEMP%\niko-guided-fix-incident-pytest.txt`.
- `run_demo.ps1` last passed before the incident planner repair change, with 166 tests and the slow default scenario (`A=NO-GO`, `B=NO-GO`, `C=GO`, recommended `C`). The current change was also checked with CLI runs for each Manar demo incident; outcomes are in [DEMO_INCIDENTS.md](docs/DEMO_INCIDENTS.md).
