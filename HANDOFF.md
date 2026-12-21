# NIKO Project Handoff

## Current branch and state

- Work is on `feature/full`; the completed changes have been pushed to `origin/feature/full`.
- No known test failures. Do not merge or push to `main`.
- Generated sandbox and report files are ignored by Git.
- The dashboard scenario selector falls back to all six known scenarios if CLI discovery times out.

## Windows setup and run

From the repository root in PowerShell:

```powershell
& .\run_demo.ps1
```

The script uses `.venv\Scripts\python.exe`, creates `.venv` if it is missing, installs `requirements.txt` and `dashboard/requirements.txt`, runs the full test suite, then runs the default scenario with `--slow` in `sandbox\run-demo`. It uses PowerShell's non-terminating native-command error handling so benign stderr output from Python tools does not stop the script.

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

The dashboard's **Run scenario** control invokes `python -m niko.cli` with `sys.executable` and the repository root as its working directory, using the isolated `sandbox\dashboard` directory. **Slow demo mode** passes `--slow`, adding about 3, 12, and 25 seconds to A, B, and C. This is demo timing only; the schema keeps `timing_mode` optional and accepts `real` or `simulated_delay`.

The spoken narration in [DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) is 197 words, about 1 minute 31 seconds at 130 words per minute. Its schedule includes the slow-mode wait and the four requested dashboard highlights, plus the UNCERTAIN example and human approval.

## Implemented report and dashboard sections

All additions below are optional in `schema/report.schema.json`; existing report field names and scenario decisions are preserved. See [SPEC_V2.md](SPEC_V2.md) for the shapes.

- **Comparison** (`niko.cli compare`): a small internal experiment across six simulated scenarios, comparing NIKO with the health-only baseline (“GO if service health passes”) using labeled per-scenario/per-strategy ground truth. Reports baseline errors, NIKO errors, false blocks, blocked baseline approvals, uncertain decisions, and unsafe baseline approvals.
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

Scanned tracked worktree contents and all objects reachable from `feature/full` for common provider-specific API-key/token formats without printing matched values. No matching strings were found. Neither `.env` nor `dashboard/.cache` is tracked, and neither path appears in branch history. `.gitignore` covers `.env`, `sandbox/`, `reports/`, `dashboard/.cache/`, and `__pycache__/`; `git check-ignore` confirmed each rule.

## Verification completed

Commands and results:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
# 78 passed in 125.09s

& .\run_demo.ps1
# Both requirements installs succeeded.
# 78 passed in 151.74s.
# Slow default CLI run: A=NO-GO, B=NO-GO, C=GO; recommended=C.
```

All six scenarios were run via the real CLI with separate temporary report and sandbox paths. The loop used this command for each name in the list:

```powershell
$python = Join-Path (Get-Location) '.venv\Scripts\python.exe'
$tempRoot = Join-Path $env:TEMP ('niko-unverifiable-cli-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot | Out-Null
$scenarios = @('default','c_incompatible_patch','c_vulnerable_restore','c_missing_transactions','c_policy_disabled','c_manifest_missing')
try {
    foreach ($scenario in $scenarios) {
        $reportPath = Join-Path $tempRoot ($scenario + '.json')
        $sandboxPath = Join-Path $tempRoot ($scenario + '-sandbox')
        & $python -m niko.cli run --scenario $scenario --out $reportPath --sandbox-dir $sandboxPath > $null
        if ($LASTEXITCODE -ne 0) { throw "Scenario CLI failed: $scenario" }
        $report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
        $results = @($report.strategies | ForEach-Object { "$($_.id)=$($_.decision)" }) -join ', '
        Write-Output "$scenario $results; recommended=$($report.recommended)"
    }
} finally {
    Remove-Item -LiteralPath $tempRoot -Recurse -Force
}
```

Observed decisions:

| Scenario | A | B | C |
|---|---|---|---|
| `default` | NO-GO | NO-GO | GO |
| `c_incompatible_patch` | NO-GO | NO-GO | NO-GO |
| `c_vulnerable_restore` | NO-GO | NO-GO | NO-GO |
| `c_missing_transactions` | NO-GO | NO-GO | NO-GO |
| `c_policy_disabled` | NO-GO | NO-GO | NO-GO |
| `c_manifest_missing` | NO-GO | NO-GO | UNCERTAIN |

The full suite includes Streamlit AppTest coverage that runs all six scenarios through the dashboard's real CLI subprocess flow with isolated temporary report and sandbox paths, as well as tests for the dashboard sections, report compatibility, approvals, and Gemini success/fallback behavior.

The full suite exposed an intermittent CLI-discovery timeout in the dashboard selector. The fallback now keeps all six scenarios selectable, a focused regression test covers that fallback, and dashboard/demo runs use separate sandbox directories to avoid collisions with other local CLI runs.

The comparison command was run exactly as:

```powershell
.\.venv\Scripts\python.exe -m niko.cli compare --out reports/comparison.json
```

Result: 6 scenarios, 18 strategy rows; `unsafe_approved_by_baseline=15`, `blocked_by_niko=16`, `uncertain=1`, `baseline_wrong=16`, `niko_wrong=0`, `false_blocks=0`, and `unverifiable_cases=1`.

The ground-truth label `c_manifest_missing/C` is `unverifiable`: without the trusted manifest, transaction integrity and the recovery objective cannot be confirmed. Baseline `GO` counts as wrong for this case; NIKO's `UNCERTAIN` decision is correct. False blocks count only safe strategies that NIKO blocked. See [GROUND_TRUTH.md](docs/GROUND_TRUTH.md). No test-run optimization was applied because shared sandbox/report reuse risks state leakage and races; the rationale is in [DECISIONS.md](DECISIONS.md).

The GitHub CLI was not installed, so no pull request was created. Its title and description are prepared in [PR_DESCRIPTION.md](docs/PR_DESCRIPTION.md). The GitHub Actions workflow runs for pull requests targeting `main` and on manual dispatch; it has not yet been independently confirmed in GitHub Actions.

## Remaining limitations

- No live Gemini API request was made. Tests mock a successful response, missing key, quota failure, and network failure. Actual service availability and quotas depend on Google's current terms and the user's account.
- This remains a local demo with one mini-shop and simulated incident; no production cutover or external system behavior is verified.
- Slow-mode waits and local execution overhead are not benchmark claims.
- A pull request still needs to be opened manually from `feature/full` into `main`; do not merge it until reviewed.
