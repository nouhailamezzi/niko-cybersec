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

The quoted lines are the spoken narration; actions are stage directions. Keep setup and tests outside the video. The complete walkthrough is about 2:30.

**0:00–0:20 · Incident input**

Action: Enter an incident title and description, choose a fault from the fixed list, and set the Treatment to **AI planner**. Do not type a secret or show a terminal.
**Narration:** I describe the incident and select simulated faults from a fixed list. The text is a label, not executable input. NIKO's AI planner can only propose the listed safe recovery actions; live AI output has not been tested with a real key, so this run may use the rules fallback.

**0:20–1:15 · Plan, execution, and decision**

Action: Click **Run incident**. Show the plan rationale, source, ordered actions, and step timings, then show its decision and checks.
**Narration:** The proposed plan runs step by step in an isolated sandbox copy. NIKO then runs its existing checks and fixed decision rules; those rules, not the AI, decide GO, NO-GO, or UNCERTAIN. If AI is unavailable or its output is invalid, the deterministic rules planner supplies the plan.

**1:15–1:50 · Evidence and explanation**

Action: Point to the check details and the explanation below the plan.
**Narration:** I can inspect the evidence behind the outcome and read an optional evidence-constrained explanation. Free text is never executed, and the planner cannot alter the decision.

**1:50–2:30 · Human approval**

Action: Enter a justification and save the human decision.
**Narration:** GO means only that the configured checks passed in this simulation. I review the evidence and record a justified human decision; NIKO does not authorize or perform a production cutover.

## Recording checklist

- Dashboard is started and the incident form is visible.
- Browser zoom makes the incident form, strategy cards, and graph readable.
- Desktop notifications are off.
- No terminal or API key is visible.
- Upload to YouTube with embedding enabled.
