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
.\.venv\Scripts\python.exe -m niko.cli run --incident data/examples/c_vulnerable_restore.json --planner rules --out reports/latest.json
```

Start the dashboard from the repository root:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

The dashboard opens on a guided troubleshooting flow: describe a problem and optionally import logs; there is no need to paste them. The **Detect problems** step also accepts `requirements.txt` and `package-lock.json`. It scans supported log files in full (up to 1 MB each) for repeated failed logins, admin requests, server errors, and database-corruption indicators. It checks exact dependency versions against OSV and always compares them with `data/advisories.json`; synthetic matches are labeled **Demo data**. OSV query results are expanded through the vulnerability detail endpoint for summary, severity, and fixed version. Missing OSV fields are shown as `unknown`, and the interface identifies both checked sources. Dependency names and versions, plus the OSV advisory IDs returned by OSV, are sent in queries; uploaded file contents are never sent. Unsupported formats, unpinned versions, invalid files, and checks not performed are listed explicitly. The user selects findings before analysis; when nothing is detected or selected, the status remains `UNCERTAIN` and no sandbox test runs. Findings are combined with the problem description, masked for common passwords, keys, bearer tokens, private-key blocks, and email addresses, and only then sent to Gemini. Gemini returns schema-validated likely causes, evidence, missing information, read-only checks, and two or three high-level options. Causes stay labeled **AI suspicion, not confirmed**. When a cause maps to an evidenced fixed fault, NIKO tests the fault in the local practice-shop sandbox with the deterministic rules planner (`--planner rules`) and displays the resulting checks and fixed-rule decision; otherwise options are labeled **AI advice, not tested** and the status is `UNCERTAIN`. The AI does not choose a tested recommendation or change decisions.

The user must select an option and provide a justification before the checklist or Gemini chat becomes available. The chat is limited to the current findings, test results, approval, and approved guide. AI text is never executed. A downloadable security report includes redacted input, findings, options, testing, approval, guide, and conversation. If Gemini is not configured or returns an error, the app reports that clearly and the existing fixed-strategy dashboard remains available under **Open existing fixed-strategy dashboard**.

The existing dashboard supports the six named scenarios, fixed-list faults, recovery objectives, treatment selection, and report/runbook downloads. Quick examples fill the incident form. **Slow legacy demo mode** is available only for fixed strategies A, B, and C; it passes `--slow` to add about 3, 12, and 25 seconds, respectively. Without it, there are no added sleeps.

## What is real and what is simulated

Guided input is untrusted text used to form hypotheses; it is not executed. Only validated fixed fault identifiers affect the simulation. The simulation changes only local sandbox files; no malware runs and no external or customer system is accessed. Recovery operations execute for real on local sandbox copies: snapshots are restored, the JSONL transaction journal is replayed, lockfiles are patched using the project's synthetic advisory data, and access policies are restored. Health, transaction-integrity, manifest, and other configured checks are executed against those copies, and fixed decision rules evaluate their results. In AI-planner treatment, AI proposes plans using only the fixed recovery-action library; each plan runs in its own sandbox copy and is judged by the existing checks and fixed rules. The rules planner is the fallback when AI is unavailable or returns invalid output. AI never decides GO or NO-GO.

The application and its demo data are local. Advisory examples, restore-point ages, injected faults, and the sample npm inventory are synthetic; the npm sample is analyzed, not installed. Strategy decisions are deterministic. `GO` means only that configured checks passed, not that a real production recovery is safe.

## Dashboard and report

The dashboard includes:

- A restore-point selector for inspecting each seeded point and its checks; the algorithm selects the newest eligible clean point.
- A version advisor that tests roll-forward and downgrade options in isolated sandbox copies.
- A CycloneDX 1.5 inventory for the pinned Python and sample npm dependencies, matched against synthetic advisories.
- An impact graph with local failure simulation, plus derived business-service continuity.
- AST-based dependency drift and informational authorization-test results.
- Read-only problem detection for imported logs and dependency manifests, with selected findings, source/line details, OSV/local advisory provenance, and explicit limits on what was checked.
- A required human approval justification, saved with the report hash and timestamp.
- Guided troubleshooting with schema-validated diagnosis, deterministic `--planner rules` sandbox testing on the local practice shop when a supported fault is evidenced, approval-gated human-applied guide/chat, and a redacted security report.
- AI planner, deterministic rules planner, or the legacy fixed strategies A/B/C. Planner reports include their validated steps, provenance, rationale, and measured step timings.
- Optional evidence-constrained Gemini explanations. Without a configured `GEMINI_API_KEY`, or when the service is unavailable, the deterministic template is used. Live Gemini diagnosis and chat output have not been tested with a real key.
- Markdown decision-report and recovery-runbook downloads.

Optional report sections remain optional in the schema so older reports continue to validate. See [SPEC_V2.md](SPEC_V2.md) for the shapes.

## Scenarios and limits

The scenarios are `default`, `c_incompatible_patch`, `c_vulnerable_restore`, `c_missing_transactions`, `c_policy_disabled`, and `c_manifest_missing`. The default outcomes are A `NO-GO`, B `NO-GO`, and C `GO`. In `c_manifest_missing`, C is `UNCERTAIN` because trusted evidence is unavailable. The demo models one mini-shop and does not connect to production infrastructure.

See the [Business Impact Analysis](docs/BIA.md), [Judge Q&A](docs/JUDGE_QA.md), and [Guided Assistant Q&A](docs/JUDGE_QA_AI.md) for the demo service mapping, thresholds, evidence, and limitations.

Synthetic detector inputs are available in [data/examples/](data/examples): `detector-auth.log`, `detector-service.log`, `requirements.txt`, and `package-lock.json`. The dependency examples are not installed or executed.

`NIKO_HMAC_KEY` may be set locally. When unset, the deterministic demo-only fallback documented in [DECISIONS.md](DECISIONS.md) is used; it is not a production secret. Never commit an API key.
