# Demo incident inputs and observed decisions

These are illustrative local-sandbox inputs, not descriptions of real incidents. Each file was run through `python -m niko.cli run --incident ...` on `feature/manar-qa`; outcomes below are from those CLI reports.

| Input | Strategy A | Strategy B | Strategy C | Recommended |
|---|---|---|---|---|
| `data/demo_incidents/checkout_patch_failure.json` | NO-GO | NO-GO | NO-GO | None |
| `data/demo_incidents/recent_orders_not_replayed.json` | NO-GO | NO-GO | NO-GO | None |
| `data/demo_incidents/trusted_manifest_unavailable.json` | NO-GO | NO-GO | UNCERTAIN | None |

The first input injects an incompatible dependency patch, so Strategy C fails service health. The second injects missing confirmed transactions and a disabled policy, so Strategy C fails critical checks. The third makes the trusted manifest unavailable, so Strategy C cannot verify all required evidence and is `UNCERTAIN`.

To reproduce one from the repository root in PowerShell, for example:

```powershell
.\.venv\Scripts\python.exe -m niko.cli run `
  --incident data/demo_incidents/trusted_manifest_unavailable.json `
  --out reports/trusted_manifest_unavailable.json `
  --sandbox-dir sandbox/trusted_manifest_unavailable
```

The incident's free-text description is recorded as report metadata. Simulation behavior is selected only by the schema-validated fixed-list `faults` and numeric input fields.
