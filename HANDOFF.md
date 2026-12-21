# NIKO Project Handoff

## Current state

- Active work is on `feature/ai-planner`; do not push to `main`, `feature/full`, or `feature/incident-input`.
- The app accepts an incident label and fixed-list simulated faults. Free text is never executed.
- AI can propose up to three plans from the fixed action library. Each plan runs in an isolated sandbox copy and is judged by the existing seven checks and fixed decision rules. The rules planner is the fallback; AI does not decide.
- The legacy A/B/C strategies and six named scenarios remain available with their existing decision behavior.
- Reports and the Markdown report/runbook can include plan provenance, rationale, steps, and measured step timings.
- No live AI output has been tested with a real API key. Never print, log, or commit a key.

## Windows setup and run

From the repository root in PowerShell:

```powershell
& .\run_demo.ps1
```

The script uses `.venv\Scripts\python.exe`, installs requirements if needed, runs the test suite, then executes the default legacy scenario with `--slow`.

Run a legacy scenario or a planned incident:

```powershell
.\.venv\Scripts\python.exe -m niko.cli list-scenarios
.\.venv\Scripts\python.exe -m niko.cli run --scenario default --planner legacy --out reports/latest.json
.\.venv\Scripts\python.exe -m niko.cli run --incident data/examples/c_vulnerable_restore.json --planner rules --out reports/latest.json
```

For AI-planner treatment, set `GEMINI_API_KEY` locally; `GEMINI_MODEL` optionally selects the model. If AI is unavailable or returns invalid output, the rules planner is used. Incident descriptions are labels, not executable instructions. See [DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) for the under-three-minute walkthrough.

## Behavior and safety boundary

- Only fixed, validated actions can run: restore a snapshot, replay the journal, patch a package using an allowed mode, or restore policies. No shell or arbitrary command execution is available to plans.
- Every plan runs in its own sandbox workspace. Step failures are logged as evidence rather than stopping the whole run.
- The existing seven checks and fixed decision rules determine outcomes. A human remains responsible for recovery approval; `GO` is not production authorization.
- Fault suggestions are limited to the fixed list and require explicit user confirmation before applying.

## Verification

- Full suite on the final code state: `128 passed in 84.02s`; output captured at `%TEMP%\niko-ai-planner-final-pytest-aec7b3bcbba144d8849548464177ca62.log`.
- `run_demo.ps1` completed successfully: its suite reported `128 passed in 95.87s`, then the default legacy run reported A `NO-GO`, B `NO-GO`, C `GO`, recommended=C. Output captured at `%TEMP%\niko-ai-planner-run-demo-f99504bc9abd49a689600d281cd56919.log`.
