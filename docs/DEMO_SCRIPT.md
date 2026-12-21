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

**0:00–0:25 · Input**

Action: Describe a fictional service/recovery problem and optionally import a short synthetic `.log` file.
**Narration:** This accepts a problem description and optional imported logs as untrusted text. There is no need to paste logs; combined input is length-limited, and common passwords, keys, bearer tokens, private keys, and emails are masked before the text is sent to Gemini.

**0:25–1:05 · Diagnosis and options**

Action: Click **Analyze problem**. Show the confidence, exact evidence excerpt, missing information, and read-only check. Scroll through the options and their effort, downtime, data-loss risk, and rollback.
**Narration:** Gemini returns validated JSON. Causes remain unconfirmed hypotheses, never confirmed findings. Options are high-level advice, not a procedure, and each maps only to an existing fixed recovery strategy.

**1:05–1:35 · Testing**

Action: Show a supported-fault sandbox result, or the “AI advice, not tested” status when the input has no supported mapping.
**Narration:** When there is an evidenced mapping to a fixed fault, NIKO runs the existing strategies and checks in the sandbox. The fixed rules—not Gemini—determine the result and any tested recommendation. Unsupported cases remain `UNCERTAIN`; AI text is not tested or executed.

**1:35–2:10 · Approval and guide**

Action: Select an option, enter a justification, and approve it. Show the backup checklist and a change with its expected result, verification, and rollback.
**Narration:** No change checklist appears before approval. Approval is human-only and does not change the test result. The guide is for a person to review and carry out; NIKO never executes its text.

**2:10–2:45 · Chat and report**

Action: Ask how to locate a needed project file, then download the guided security report.
**Narration:** After approval, the assistant can explain the findings and guide, help reason about a failed step, and point to common file locations. It cannot change a decision, approve changes, or run commands. The report includes redacted input, findings, options, test results, approval, guide, and conversation.

## Recording checklist

- The guided troubleshooting flow is the first screen; the existing fixed-strategy view is available separately.
- Use synthetic text only and keep all secrets and personal information off screen.
- Do not imply that AI output was tested live with a real key.
- No command, AI-generated change, or production cutover is executed.
