# Guided Assistant — Judge Q&A

1. **What is the main flow?**
   A user describes a problem, reviews a structured diagnosis and solution options, sees whether supported options were tested, approves an option with a justification, then receives a human-executed guide and a downloadable report.

2. **Can the assistant treat a likely cause as confirmed?**
   No. Causes are labeled unconfirmed hypotheses. Evidence excerpts must match the redacted user text, and missing information and a manual read-only check are shown.

3. **What does Gemini receive?**
   User text is limited to 12,000 characters. Common password/key assignments, bearer tokens, private-key blocks, known key formats, and email addresses are masked before the request.

4. **How are solution options tested?**
   An evidenced mapping to one of the fixed supported faults triggers the deterministic rules planner (`--planner rules`) against NIKO's local practice shop—never a real system. Existing checks and fixed rules determine `GO`, `NO-GO`, or `UNCERTAIN` and any tested recommendation. The separate fixed-strategy dashboard also offers legacy A/B/C strategies. AI solution text is never executed.

5. **What if the issue has no supported mapping?**
   Options are labeled **AI advice, not tested**, the status is `UNCERTAIN`, and no test-based recommendation is made.

6. **Can the assistant provide a change checklist before approval?**
   No. The user must select an option and provide a justification first. The guide then covers backups, changes, expected results, verification, and rollback, and the user applies those steps manually.

7. **Can the chat change a result or approve a change?**
   No. Chat responses are schema-validated and constrained to current findings, test results, approval, and the approved guide. The app does not execute chat, guide, or diagnosis text.

8. **What happens when Gemini is unavailable or responds incorrectly?**
   The guided flow displays a clear error without crashing. The existing fixed-strategy dashboard remains available separately.

9. **Has live Gemini output been tested?**
   No. Tests mock success, malformed output, quota/network errors, missing keys, redaction, approval gating, and sandbox behavior. No live request with a real key was made.
