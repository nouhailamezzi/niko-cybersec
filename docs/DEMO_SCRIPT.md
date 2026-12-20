# Demo script (target: under 3 minutes, excluding setup)

## Windows preparation

From the repository root in PowerShell, install dependencies, run the tests, and make a slow default CLI run:

```powershell
powershell -ExecutionPolicy Bypass -File .\run_demo.ps1
```

In a second PowerShell window, start the dashboard:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

Open the local Streamlit URL it prints. For CLI-only reproduction, run:

```powershell
.\.venv\Scripts\python.exe -m niko.cli run --scenario default --out reports/latest.json --slow
.\.venv\Scripts\python.exe -m niko.cli run --scenario c_manifest_missing --out reports/latest.json
```

## Walkthrough

**0:00–0:20 · Problem and boundary** — “A service being up is not enough. NIKO checks security, confirmed orders, and access policy before recommending recovery.” Clarify that the incident is simulated and confined to the local sandbox; recovery actions and checks operate on sandbox files for real.

**0:20–1:30 · Default recovery** — In the dashboard, choose `default`, turn on **Slow demo mode**, and click **Run scenario**. The requested sleeps add about 3 seconds to A, 12 to B, and 25 to C (40 seconds total); the measured durations also include real local recovery work. Point out that the report labels these durations as simulated-delay mode.

**1:30–1:55 · Decisions and human approval** — Explain A's vulnerable lockfile and B's missing orders/policy issue; both are NO-GO. C restores the data, replays the journal, patches the lockfile, restores baseline policies, and passes its configured checks. Choose Approve or Reject and save the human decision. This records the operator's choice locally; it does not cut over a production service.

**1:55–2:20 · Missing evidence** — Select `c_manifest_missing`, turn slow mode off, and run it. C becomes UNCERTAIN because its trusted manifest is unavailable. Explain that missing evidence is not treated as a pass and no strategy is recommended.

**2:20–2:45 · Close** — “The incident is simulated; the restores, replay, patching, and checks are real within the sandbox. GO is not a guarantee, and the human remains responsible for the recovery decision.”

The schedule is a presentation target, not a runtime benchmark. The fixed slow-mode waits total about 40 seconds; actual execution time varies with the computer.
