# Demo script (target: under 3 minutes, excluding setup)

## Windows preparation

From the repository root in PowerShell, prepare the environment, run the tests, and pre-run the default scenario with demo delays:

```powershell
& .\run_demo.ps1
```

In another PowerShell window, start the dashboard:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

Open the local Streamlit URL it prints. The dashboard comparison uses `reports/comparison.json` when present and otherwise its checked-in fixture. To generate or refresh that comparison before recording:

```powershell
.\.venv\Scripts\python.exe -m niko.cli compare --out reports/comparison.json
```

## Walkthrough

The quoted lines are the spoken narration; actions are stage directions. The narration is **197 words** (about 1 minute 31 seconds at 130 words per minute). The 40-second slow-mode wait and the on-screen actions keep the full recording below 3 minutes; setup and tests are outside the video.

**0:00–0:10 · Boundary**

Action: Open the dashboard and show the default report.
**Narration:** The incident is simulated inside a local sandbox. Recovery work - restores, journal replay, patching, and integrity checks - runs for real on sandbox copies. Nothing here cuts over production.

**0:10–0:55 · Comparison table**

Action: Run `default` with **Slow demo mode** on, then show **Health check only vs NIKO**. The added waits are about 3 seconds for A, 12 for B, and 25 for C; elapsed time includes real local work too.
**Narration:** This is our small internal experiment: the health-only baseline beside NIKO across six simulated scenarios. The baseline looks only at service health. In the default case, A and B are NO-GO, while C is GO. The missing-manifest case is UNCERTAIN because transaction evidence cannot be verified; uncertainty is not success.

**0:55–1:20 · Restore-point selector**

Action: Inspect a seeded point and its checks.
**Narration:** This selector lets me inspect each seeded restore point and its checks. NIKO selects the newest clean point inside the retention window; this control is for inspection and does not change the selection.

**1:20–1:45 · Version advisor**

Action: Show the roll-forward and downgrade options and recommendation.
**Narration:** These roll-forward and downgrade candidates are tested in separate copies. The recommendation comes from their service-health and patch checks; it does not change the strategy decision.

**1:45–2:15 · Impact graph**

Action: Choose a component in **Simulate failure of...** and show affected nodes.
**Narration:** I can simulate a component failure here and see which dependent services and business activities are affected. This is only a graph calculation; no real service is stopped.

**2:15–2:45 · Human approval**

Action: Return to the default report, enter a justification, and save the human decision.
**Narration:** NIKO's GO is evidence for review, not automatic recovery authorization. I enter a justification and save my human decision; the record is local and does not execute a production cutover.

## Recording checklist

- Dashboard is started and the default scenario is pre-run.
- Browser zoom makes the comparison table and graph readable.
- Desktop notifications are off.
- No terminal or API key is visible.
- Upload to YouTube with embedding enabled.
