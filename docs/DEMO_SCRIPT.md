# Demo script (target: under 3 minutes, excluding setup)

## Windows preparation

From the repository root in PowerShell, prepare the environment and run the test suite:

```powershell
& .\run_demo.ps1
```

In another PowerShell window, start the dashboard:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

Open the local Streamlit URL it prints.

## Walkthrough

The quoted lines are the spoken narration; actions are stage directions. Setup and tests are outside the video.

**0:00–0:10 · Boundary**

Action: Open the dashboard and show the incident input form.
**Narration:** The incident is simulated inside a local sandbox. Recovery work - restores, journal replay, patching, and integrity checks - runs for real on sandbox copies. Nothing here cuts over production.

**0:10–0:55 · Incident input and decision**

Action: Use **Quick examples** to fill the form, or enter an incident title and description; choose the `vulnerable_restore` fault, click **Run incident**, and read the strategy cards.
**Narration:** I can type an incident label or start from a quick example, then select faults from the fixed list. The description is only a label; it is never executed or interpreted. NIKO runs real recovery checks, then its fixed rules produce the decision. I review that evidence before deciding what to do.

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

Action: Enter a justification and save the human decision.
**Narration:** NIKO's GO is evidence for review, not automatic recovery authorization. I enter a justification and save my human decision; the record is local and does not execute a production cutover.

## Recording checklist

- Dashboard is started and the incident form is visible.
- Browser zoom makes the incident form, strategy cards, and graph readable.
- Desktop notifications are off.
- No terminal or API key is visible.
- Upload to YouTube with embedding enabled.
