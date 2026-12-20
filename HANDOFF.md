# NIKO Project Handoff

## Current branch and state

- Work is on `feature/full`; the completed changes have been pushed to `origin/feature/full`.
- No known test failures. Do not merge or push to `main`.
- Generated sandbox and report files are ignored by Git.

## Windows setup and run

From the repository root in PowerShell:

```powershell
& .\run_demo.ps1
```

The script uses `.venv\Scripts\python.exe`, creates `.venv` if it is missing, installs `requirements.txt` and `dashboard/requirements.txt`, runs the full test suite, then runs the default scenario with `--slow`.

Start the dashboard in another PowerShell window:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

Useful CLI commands:

```powershell
.\.venv\Scripts\python.exe -m niko.cli list-scenarios
.\.venv\Scripts\python.exe -m niko.cli run --scenario default --out reports/latest.json
.\.venv\Scripts\python.exe -m niko.cli run --scenario default --out reports/latest.json --slow
.\.venv\Scripts\python.exe -m niko.cli compare --out reports/comparison.json
```

For any scenario, use:

```powershell
.\.venv\Scripts\python.exe -m niko.cli run --scenario <scenario> --out <report.json> --sandbox-dir <sandbox-directory>
```

The dashboard's **Run scenario** control invokes `python -m niko.cli` with `sys.executable` and the repository root as its working directory. **Slow demo mode** passes `--slow`, adding about 3, 12, and 25 seconds to A, B, and C. This is demo timing only; the schema keeps `timing_mode` optional and accepts `real` or `simulated_delay`.

## Implemented report and dashboard sections

All additions below are optional in `schema/report.schema.json`; existing report field names and scenario decisions are preserved. See [SPEC_V2.md](SPEC_V2.md) for the shapes.

- **Comparison** (`niko.cli compare`): compares the health-only baseline (“GO if service health passes”) with NIKO, using labeled per-scenario/per-strategy ground truth. Reports baseline errors, NIKO errors, false blocks, blocked baseline approvals, uncertain decisions, and unsafe baseline approvals.
- **Restore points**: seeds four illustrative snapshots with different ages and conditions, checks them using configured checks, selects the newest clean point within retention, and warns if none qualifies.
- **Version options**: tests roll-forward and downgrade in isolated sandbox copies and recommends an option only from their health and patch results.
- **SBOM**: creates CycloneDX 1.5 analysis from the pinned Python lockfile and sample npm lockfile, matching both against synthetic PyPI/npm advisories. The npm sample is analyzed, not installed.
- **Impact**: uses NetworkX to model dependencies, propagate selected failures, and report affected activities and single points of failure. Dashboard failure selection is a graph simulation, not a real service fault.
- **Continuity**: derives per-strategy business-service availability from `dashboard/services.json`; displayed as derived, not as an additional decision check.
- **Blindspot**: compares AST-observed shop imports with the Python lockfile. The undeclared demo-seed import is labeled and is never imported at runtime.
- **Authorization tests**: calls protected endpoints in-process for configured roles and reports results informationally; these results never change a recovery decision.
- **Constraints**: `data/constraints.json` is the source of truth for check IDs, criticality, and enabled state. Its defaults preserve the original seven checks and their prior criticality.
- **Rollback plan**: included only when a strategy is recommended. Its steps are guidance and do not execute a rollback.
- **Approval and export**: approval requires a justification and records it with the report's SHA-256 and timestamp. The dashboard also downloads a Markdown decision report.
- **Gemini explanation**: optional and constrained to evidence in the report; it cannot change the decision. A deterministic template is used without a key or after a mocked/API error. No live Gemini request was made for this verification.

## Behavior and safety boundary

- The incident is simulated and corrupts only the live database file inside the local sandbox. No malware or external system is involved.
- Snapshot restores, journal replay, lockfile patching, policy restoration, HMAC verification, health checks, and other configured checks execute for real on sandbox files.
- Default results: A `NO-GO`, B `NO-GO`, C `GO`; C is `NO-GO` in `c_incompatible_patch`, `c_vulnerable_restore`, `c_missing_transactions`, and `c_policy_disabled`; C is `UNCERTAIN` in `c_manifest_missing`.
- The dashboard records a human decision locally; it does not perform production cutover. `GO` means only that the configured checks passed.
- When `NIKO_HMAC_KEY` is unset, the deterministic demo-only fallback documented in [DECISIONS.md](DECISIONS.md) is used. It is not a production secret. Never put an API key in the repository.

## Security and secret scan

Scanned tracked worktree contents and all objects reachable from `feature/full` for common API-key/token formats, including Google `AIza` and `AQ.`-prefixed strings, without printing matched values. No matching strings were found. Neither `.env` nor `dashboard/.cache` is tracked, and neither path appears in branch history. `.gitignore` covers `.env`, `sandbox/`, `reports/`, `dashboard/.cache/`, and `__pycache__/`; `git check-ignore` confirmed each rule.

## Verification completed

Commands and results:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
# 69 passed in 133.23s

& .\run_demo.ps1
# Dependency installation succeeded.
# 69 passed in 155.55s.
# Slow default CLI run: A=NO-GO, B=NO-GO, C=GO; recommended=C.
```

All six scenarios were run via the real CLI with separate temporary report and sandbox paths:

| Scenario | A | B | C |
|---|---|---|---|
| `default` | NO-GO | NO-GO | GO |
| `c_incompatible_patch` | NO-GO | NO-GO | NO-GO |
| `c_vulnerable_restore` | NO-GO | NO-GO | NO-GO |
| `c_missing_transactions` | NO-GO | NO-GO | NO-GO |
| `c_policy_disabled` | NO-GO | NO-GO | NO-GO |
| `c_manifest_missing` | NO-GO | NO-GO | UNCERTAIN |

The full suite includes Streamlit AppTest coverage that runs all six scenarios through the dashboard's real CLI subprocess flow, as well as tests for the dashboard sections, report compatibility, approvals, and Gemini success/fallback behavior.

The `feature/full` GitHub Actions workflow is configured for Python 3.11 on pushes to this branch, pull requests targeting `main`, and manual dispatch. The workflow has not yet been independently confirmed in GitHub Actions.

## Remaining limitations

- No live Gemini API request was made. Tests mock a successful response, missing key, quota failure, and network failure. Actual service availability and quotas depend on Google's current terms and the user's account.
- This remains a local demo with one mini-shop and simulated incident; no production cutover or external system behavior is verified.
- Slow-mode waits and local execution overhead are not benchmark claims.
