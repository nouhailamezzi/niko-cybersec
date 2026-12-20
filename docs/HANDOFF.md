# Dashboard Handoff

## Windows setup and run

From the project root in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\run_demo.ps1
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

The setup script creates `.venv` if needed, installs both dependency lists, runs the test suite, and finishes with the default scenario in slow demo mode. Start Streamlit in a second terminal after setup.

The dashboard loads `reports/latest.json` when it is readable and minimally valid; otherwise it falls back to `fixtures/default.json`. **Run scenario** invokes the local CLI with `sys.executable` and the project root as the working directory. **Slow demo mode** passes `--slow`; reports identify its added delays with `timing_mode: "simulated_delay"`.

## Implemented

- Scenario picker connected to all six backend scenarios.
- Strategy decisions and check evidence, duration chart with visible RTO line, and recovery dependency graph.
- Slow-mode checkbox and explicit simulated-delay label.
- Human approval choice saved locally to `reports/approvals.json`.
- Evidence-constrained optional Gemini explanation with template fallback and a disk cache under ignored `dashboard/.cache/`.
- AppTest coverage for six actual dashboard-to-CLI scenario runs.

## Verification and limits

The latest complete command was:

```powershell
powershell -ExecutionPolicy Bypass -File .\run_demo.ps1
```

It completed with **45 passed in 79.66s** and the default slow CLI report had A `NO-GO`, B `NO-GO`, and C `GO`. The six dashboard AppTests verified the expected C decisions, including `UNCERTAIN` for `c_manifest_missing`.

Gemini's default model is `gemini-3.5-flash-lite`, verified against Google's model and pricing documentation on 2026-12-20. Tests mock success, no key, quota, and network outcomes; no live Gemini request was made. Model access and quotas may change. The app is a local MVP: the incident is simulated within the sandbox, while recovery operations and checks run for real on sandbox files.
