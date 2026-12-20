# Decisions

- The pasted brief used the literal `PASTE_REPO_URL_HERE` and the workspace was empty. Built locally at `C:\hackathon`; no remote could be cloned or pushed.
- The supplied text did not contain a complete BEGIN_SPEC/END_SPEC block. `SPEC.md` records the report contract and behavior stated in the prompt in a concise form.
- Fixture values are explicitly sample data and durations are illustrative, not measured backend output.
- Gemini uses Google's current `google-genai` Python SDK; default model is `gemini-3.5-flash-lite`, while `GEMINI_MODEL` can override it.
