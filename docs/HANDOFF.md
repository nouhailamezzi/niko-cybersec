# Dashboard handoff

## Install and run

```powershell
python -m pip install -r dashboard/requirements.txt
streamlit run dashboard/app.py
```

The dashboard uses `reports/latest.json` when it is readable and minimally valid. Otherwise it loads `fixtures/default.json`. Run the backend in the project root first to populate a measured report:

```powershell
python -m niko.cli run --scenario default --out reports/latest.json
```

## Done

- Streamlit dashboard with scenario runner, strategy decisions, check tables, duration chart, loss metrics, dependency graph, explanations, and saved human decision.
- Fixtures for default outcomes, missing manifest uncertainty, and non-critical RTO restriction.
- Offline template explanation and optional Gemini explanation with disk cache.
- README, timed demo script, Devpost copy, and submission checklist.

## Simplifications and integration gaps

- No backend repository was available in this workspace; the pasted clone URL was the literal placeholder `PASTE_REPO_URL_HERE`. The CLI integration and backend scenarios could not be exercised.
- Fixture timings and metrics are illustrative sample data and are labeled as such in the README.
- Report loading checks the required shape used by the dashboard but cannot validate against the unavailable backend JSON schema.
- Gemini was not called because no API key was configured. Its fallback path was tested.

## Verification

- `python -m pytest dashboard/tests -q`: 4 passed.
- `python -m streamlit run dashboard/app.py --server.headless true --server.port 8765`: Streamlit started successfully on port 8765; process was then stopped.
