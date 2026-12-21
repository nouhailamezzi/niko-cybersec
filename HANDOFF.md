# NIKO Project Handoff

## Current state

- The incident-input work is on `feature/incident-input`; do not push to `main` or `feature/full`.
- The dashboard's primary flow is incident input followed by a recovery decision. The title and description are display labels only; faults come from a fixed, validated list, and decisions come from real local checks and fixed rules.
- The six named scenarios remain available as quick examples and through `--scenario`.
- Per-run dashboard incident specs, reports, and sandboxes are isolated under the system temp directory.
- Generated sandbox and report files are ignored by Git.

## Windows setup and run

From the repository root in PowerShell:

```powershell
& .\run_demo.ps1
```

The script uses `.venv\Scripts\python.exe`, installs the requirements if needed, runs the test suite, then executes the default scenario with `--slow` in `sandbox\run-demo`.

Start the dashboard in another PowerShell window:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

Run a named scenario or submit an incident JSON file:

```powershell
.\.venv\Scripts\python.exe -m niko.cli list-scenarios
.\.venv\Scripts\python.exe -m niko.cli run --scenario default --out reports/latest.json
.\.venv\Scripts\python.exe -m niko.cli run --incident data/examples/c_vulnerable_restore.json --out reports/latest.json
```

Incident input is validated with `schema/incident.schema.json`. Only the fixed fault identifiers can affect the simulation. `title` and `description` are labels and do not influence fault selection or decisions. See [DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) for the under-three-minute dashboard walkthrough.

## Behavior and safety boundary

- The simulation operates on local sandbox copies. Recovery actions, such as snapshot restoration, transaction-journal replay, lockfile patching, and policy restoration, execute against those copies.
- Configured checks and fixed decision rules produce `GO`, `NO-GO`, `RESTRICTED`, or `UNCERTAIN`; a human remains responsible for the recovery decision.
- Default outcomes remain A `NO-GO`, B `NO-GO`, and C `GO`. The six quick examples exercise the existing fault-injection cases.
- Gemini explanations are optional, evidence-constrained, and cannot change decisions. No API key belongs in the repository.

## Verification

- Final full suite: `96 passed in 128.95s`; output was captured in the system temp folder at `niko-incident-input-final-pytest-0faec2ac27b14ece98d1f99cfecaa4b7.log`.
- `run_demo.ps1` was run once and completed successfully. Its test pass reported `94 passed in 159.30s`, then its slow default CLI run reported A `NO-GO`, B `NO-GO`, C `GO`, recommended=C. Two Markdown-label regression tests were added afterward and passed in the final 96-test suite.
