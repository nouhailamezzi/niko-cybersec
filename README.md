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

## Run locally on Windows

Python 3.11 or newer is required. From the repository root in PowerShell, run the setup, tests, and slow default demo:

```powershell
powershell -ExecutionPolicy Bypass -File .\run_demo.ps1
```

The script creates `.venv` if needed, installs both dependency lists, runs the full test suite, and runs the default scenario with demo delays. To start the dashboard after setup, use:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

The dashboard's **Run scenario** button invokes the local backend CLI. Its optional **Slow demo mode** adds roughly 3, 12, and 25 seconds to strategies A, B, and C respectively. Without it, each strategy duration is measured without added sleeps. Gemini explanations are optional; they use `GEMINI_API_KEY` and optionally `GEMINI_MODEL`. The deterministic template works offline.

## What is real and what is simulated

The incident is simulated: the incident runner corrupts only the live database file inside the local `sandbox/`; it does not run malware or touch an external system. Recovery steps run locally for real against sandbox files: SQLite snapshots are restored, the JSONL transaction journal is replayed, the lockfile is patched using the project's synthetic advisory data, and access policies are restored and checked. Confirmed orders are checked against the trusted HMAC manifest, and health and other checks are actually executed. Strategy durations are measured; slow-mode waits are explicitly labeled as simulated delays in the report.

## Scenarios and limits

The backend scenarios are `default`, `c_incompatible_patch`, `c_vulnerable_restore`, `c_missing_transactions`, `c_policy_disabled`, and `c_manifest_missing`. The default outcomes are A NO-GO, B NO-GO, and C GO; a missing trusted manifest makes C UNCERTAIN. This MVP covers one simulated incident and one mini-shop ecosystem. GO means only that configured checks passed; a human must decide whether to proceed.
