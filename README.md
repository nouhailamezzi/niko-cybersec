# NIKO CyberSec Recovery Readiness

NIKO demonstrates why a service being up does not mean it is safe to recover. It evaluates patch status, confirmed-order integrity, access policy, and recovery objectives before presenting a GO, NO-GO, RESTRICTED, or UNCERTAIN result. A human makes the final decision.

## Architecture

```mermaid
flowchart LR
  A[Simulated incident] --> B[Recovery strategies]
  B --> C[Health and security checks]
  B --> D[Trusted order manifest]
  B --> E[Baseline access policies]
  C --> F[JSON report]
  D --> F
  E --> F
  F --> G[Streamlit dashboard]
  G --> H[Human approval]
```

## Run locally

Python 3.11 or newer is required. Backend setup (when `niko/` is available):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m niko.cli list-scenarios
python -m niko.cli run --scenario default --out reports/latest.json
```

Dashboard setup:

```powershell
pip install -r dashboard/requirements.txt
streamlit run dashboard/app.py
```

Without backend output, the dashboard uses the clearly labeled `fixtures/default.json` sample. Gemini explanations are optional; set `GEMINI_API_KEY` and optionally `GEMINI_MODEL`. Template explanations work offline.

## Scenarios

The backend contract defines `default`, `c_incompatible_patch`, `c_vulnerable_restore`, `c_missing_transactions`, `c_policy_disabled`, and `c_manifest_missing`. Fixtures also include a restricted RTO example. Default expectations are A NO-GO, B NO-GO, and C GO.

## Limitations

This is an MVP with a simulated incident and one mini shop ecosystem. Fixture values are sample data, not measured results. GO means only that configured checks passed; it is not a recovery guarantee or a substitute for human review.
