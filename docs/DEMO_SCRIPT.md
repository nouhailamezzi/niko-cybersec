# Guided Assistant Demo (target: under 3 minutes)

## Preparation

From the repository root in PowerShell, run the tests and demo:

```powershell
& .\run_demo.ps1
```

In another PowerShell window, start the dashboard:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

Live Gemini output has not been tested with a real key. If a key is used for a recording, configure it locally and never expose it in the terminal, browser, or video. Without a configured key, show the error state and explain that the existing fixed-strategy dashboard remains available.

## Walkthrough

Keep the narration and actions to approximately 2:45. Do not paste real credentials, emails, customer data, or sensitive logs.

**0:00–0:35 · Input and detection**

Action: Describe a fictional service/recovery problem, import `data/examples/detector-service.log`, and click **Detect problems**. Select the finding and continue with **Analyze selected findings**.
**Narration:** Logs and dependency manifests are imported, never pasted or executed. Fixed rules scan each bounded log file and suppress negated or healthy lines. Exact dependency pins are checked against OSV and the local synthetic advisory file; demo matches are labeled. OSV matches are expanded for their summary, severity, and fixed version, with missing values shown as `unknown`. The UI shows the sources, file, line, severity, and what was not checked. Only selected evidence is used in the next step. If nothing is detected or selected, NIKO stays `UNCERTAIN`.

**0:35–1:10 · Diagnosis and options**

Action: Show the confidence, evidence excerpt, missing information, and read-only check. Scroll through the options and their effort, downtime, data-loss risk, and rollback.
**Narration:** Before Gemini sees input, common passwords, keys, bearer tokens, private keys, and emails are masked. Gemini returns validated JSON. Its causes remain AI suspicions, not confirmed detector findings. Options are high-level advice, not a procedure, and each maps only to an existing fixed recovery strategy.

**1:10–1:40 · Testing**

Action: Show the sandbox result if a supported fault was evidenced, or the “AI advice, not tested” status when the input has no supported mapping.
**Narration:** When there is an evidenced mapping to a fixed fault, NIKO runs the deterministic rules planner (`--planner rules`) and checks against its own local practice shop—never a real system. The fixed rules—not Gemini—determine the result and any tested recommendation. Unsupported cases remain `UNCERTAIN`; AI text is not tested or executed.

**1:40–2:10 · Approval and guide**

Action: Select an option, enter a justification, and approve it. Show the backup checklist and a change with its expected result, verification, and rollback.
**Narration:** No change checklist appears before approval. Approval is human-only and does not change the test result. The guide is for a person to review and carry out; NIKO never executes its text.

**2:10–2:45 · Chat and report**

Action: Ask how to locate a needed project file, then download the guided security report.
**Narration:** After approval, the assistant can explain the findings and guide, help reason about a failed step, and point to common file locations. It cannot change a decision, approve changes, or run commands. The report includes redacted input, findings, options, test results, approval, guide, and conversation.

## Recording checklist

- The guided troubleshooting flow is the first screen; the existing fixed-strategy view is available separately.
- Use only the synthetic examples in `data/examples/`; keep all secrets and personal information off screen.
- Do not imply that AI output was tested live with a real key.
- No command, AI-generated change, or production cutover is executed.
