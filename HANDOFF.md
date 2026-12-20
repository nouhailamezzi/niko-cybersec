# NIKO Project Handoff

## Windows setup and run

From the repository root in PowerShell, create `.venv` if needed, install backend and dashboard dependencies, run the full tests, and run the slow default scenario:

```powershell
powershell -ExecutionPolicy Bypass -File .\run_demo.ps1
```

Start the dashboard in another PowerShell window:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

Other useful commands:

```powershell
.\.venv\Scripts\python.exe -m niko.cli list-scenarios
.\.venv\Scripts\python.exe -m niko.cli run --scenario default --out reports/latest.json
.\.venv\Scripts\python.exe -m niko.cli run --scenario default --out reports/latest.json --slow
.\.venv\Scripts\python.exe -m niko.cli run --scenario c_manifest_missing --out reports/latest.json
.\.venv\Scripts\python.exe -m pytest -v
```

The dashboard's **Run scenario** control invokes `python -m niko.cli` using `sys.executable` and the repository root as its working directory. **Slow demo mode** passes `--slow`; it adds about 3, 12, and 25 seconds to A, B, and C. Reports set optional `timing_mode` to `real` or `simulated_delay`; the schema allows older reports that omit it.

## Behavior and safety

- The incident is simulated and corrupts only the live database file in the local sandbox. No malware or external system is involved.
- Recovery actions operate for real on sandbox copies: snapshot restore, journal replay, lockfile patching, policy restoration, HMAC order checks, and health checks.
- Decisions are deterministic. `c_manifest_missing` makes C `UNCERTAIN`; default decisions are A `NO-GO`, B `NO-GO`, C `GO`. The dashboard always makes human approval explicit and saves the choice locally; it does not perform a production cutover.
- `NIKO_HMAC_KEY` may be set locally. When unset, the deterministic demo fallback documented in `DECISIONS.md` is used. It is not a production secret.
- Gemini is optional. The explainer uses the documented free-tier model default `gemini-3.5-flash-lite`, overridable with `GEMINI_MODEL`, and falls back to an evidence-based template on missing keys or API errors. Never commit an API key.

## Latest verification

Command:

```powershell
powershell -ExecutionPolicy Bypass -File .\run_demo.ps1
```

Result: dependency installation completed; the script ran `.\.venv\Scripts\python.exe -m pytest -v` with **45 passed in 79.66s**, then completed the slow default CLI scenario with **A=NO-GO, B=NO-GO, C=GO; recommended=C**.

All six real CLI scenarios were also run directly and through the dashboard AppTest. Their C decisions were: `default=GO`, `c_incompatible_patch=NO-GO`, `c_vulnerable_restore=NO-GO`, `c_missing_transactions=NO-GO`, `c_policy_disabled=NO-GO`, and `c_manifest_missing=UNCERTAIN`.

## Remaining limitations

- No live Gemini API request was made; successful response, missing key, quota failure, and network failure behavior are covered with mocks. Actual availability depends on the user's Google AI Studio account, current quotas, and Google's changing model terms.
- This is a local MVP with one mini-shop ecosystem and a simulated incident. A `GO` result only means the configured checks passed; it is not a guarantee of safe recovery.
- Slow-mode waits and local execution overhead are not benchmark claims.
