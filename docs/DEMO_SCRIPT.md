# Demo script (target: under 3 minutes, excluding setup)

## Windows preparation

From the repository root in PowerShell, install dependencies, run the tests, and execute the default scenario with visible demo delays:

```powershell
powershell -ExecutionPolicy Bypass -File .\run_demo.ps1
```

In another PowerShell window, start the dashboard:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

Open the local Streamlit URL it prints. The dashboard can run `default` with **Slow demo mode** enabled. CLI equivalents:

```powershell
.\.venv\Scripts\python.exe -m niko.cli run --scenario default --out reports/latest.json --slow
.\.venv\Scripts\python.exe -m niko.cli compare --out reports/comparison.json
```

## Walkthrough

**0:00–0:15 · Boundary** — “The incident is simulated and confined to a local sandbox. Snapshot restores, journal replay, lockfile patching, and checks execute for real on sandbox copies.”

**0:15–1:00 · Comparison table** — Run the default scenario with **Slow demo mode** on. The added waits are about 3 seconds for A, 12 for B, and 25 for C; elapsed time also includes real local work. Compare the health-only baseline with NIKO. Default is A `NO-GO`, B `NO-GO`, C `GO`; point out that the missing-manifest scenario is `UNCERTAIN`, not a pass. The table covers the scenarios in the generated comparison report.

**1:00–1:25 · Restore-point selector** — Inspect the seeded points and their check results. Explain that the selector is for inspection; the report's selected point is the newest clean point within the retention window.

**1:25–1:50 · Version advisor** — Show the isolated roll-forward and downgrade checks and the recommended option. These checks run in copies and do not change the strategy decision.

**1:50–2:20 · Impact graph** — Select a component in **Simulate failure of...** and show which dependent components and business activities are affected. This is a local graph simulation, not a production failure.

**2:20–2:50 · Human decision** — Return to the default report, enter a short justification, and save the approval choice. This records a local human decision; it does not cut over a production service. Close by noting that `GO` is evidence for review, not a guarantee or automatic authorization.

The schedule is a presentation target, not a runtime benchmark. The fixed slow-mode waits total about 40 seconds; actual execution time varies by computer. Setup and tests are excluded from the video timing.
