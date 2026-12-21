# NIKO CyberSec Recovery Readiness

NIKO is a local recovery-readiness demo. It runs recovery strategies in a sandbox, checks evidence beyond service health, and reports deterministic `GO`, `NO-GO`, `RESTRICTED`, or `UNCERTAIN` results. A human makes the final decision.

## Run locally on Windows

Python 3.11 or newer is required. From the repository root in PowerShell, create the virtual environment if needed, install backend and dashboard dependencies, run the tests, and run the slow default scenario:

```powershell
powershell -ExecutionPolicy Bypass -File .\run_demo.ps1
```

To run a scenario directly or list available scenarios:

```powershell
.\.venv\Scripts\python.exe -m niko.cli list-scenarios
.\.venv\Scripts\python.exe -m niko.cli run --scenario default --out reports/latest.json
.\.venv\Scripts\python.exe -m niko.cli run --scenario default --out reports/latest.json --slow
.\.venv\Scripts\python.exe -m niko.cli run --incident data/examples/c_vulnerable_restore.json --out reports/latest.json
```

Start the dashboard from the repository root:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

The dashboard starts with **Describe the incident**: enter a title and description, choose fixed-list faults, set recovery objectives and the old-snapshot order gap, then select **Run incident**. Quick examples fill the form from the six named scenarios. The title and description are labels only; they are never used to select faults or make decisions. NIKO's fixed rules evaluate the real checks produced by the selected faults. Each dashboard run uses isolated temporary spec, report, and sandbox paths. **Slow demo mode** passes `--slow`, adding about 3, 12, and 25 seconds to strategies A, B, and C. Without it, there are no added sleeps. Slow-mode durations include these simulated waits as well as the real local work.

## What is real and what is simulated

The incident is a display label plus selections from a fixed fault list; free text is not executed or interpreted. The simulation changes only local sandbox files; no malware runs and no external or customer system is accessed. Recovery operations execute for real on local sandbox copies: snapshots are restored, the JSONL transaction journal is replayed, lockfiles are patched using the project's synthetic advisory data, and access policies are restored. Health, transaction-integrity, manifest, and other configured checks are executed against those copies, and fixed decision rules evaluate their results.

The application and its demo data are local. Advisory examples, restore-point ages, injected faults, and the sample npm inventory are synthetic; the npm sample is analyzed, not installed. Strategy decisions are deterministic. `GO` means only that configured checks passed, not that a real production recovery is safe.

## Dashboard and report

The dashboard includes:

- A restore-point selector for inspecting each seeded point and its checks; the algorithm selects the newest eligible clean point.
- A version advisor that tests roll-forward and downgrade options in isolated sandbox copies.
- A CycloneDX 1.5 inventory for the pinned Python and sample npm dependencies, matched against synthetic advisories.
- An impact graph with local failure simulation, plus derived business-service continuity.
- AST-based dependency drift and informational authorization-test results.
- A required human approval justification, saved with the report hash and timestamp.
- An optional evidence-constrained Gemini explanation. Without a configured `GEMINI_API_KEY`, or when the service is unavailable, the deterministic template is used.
- Markdown decision-report and recovery-runbook downloads.

Optional report sections remain optional in the schema so older reports continue to validate. See [SPEC_V2.md](SPEC_V2.md) for the shapes.

## Scenarios and limits

The scenarios are `default`, `c_incompatible_patch`, `c_vulnerable_restore`, `c_missing_transactions`, `c_policy_disabled`, and `c_manifest_missing`. The default outcomes are A `NO-GO`, B `NO-GO`, and C `GO`. In `c_manifest_missing`, C is `UNCERTAIN` because trusted evidence is unavailable. The demo models one mini-shop and does not connect to production infrastructure.

See the [Business Impact Analysis](docs/BIA.md) and [Judge Q&A](docs/JUDGE_QA.md) for the demo service mapping, thresholds, evidence, and limitations.

`NIKO_HMAC_KEY` may be set locally. When unset, the deterministic demo-only fallback documented in [DECISIONS.md](DECISIONS.md) is used; it is not a production secret. Never commit an API key.
