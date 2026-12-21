# Demo incident inputs and observed decisions

These are illustrative local-sandbox inputs, not descriptions of real incidents. The legacy column was verified with `python -m niko.cli run --incident ...`; planned outcomes were separately verified with `--planner rules`. Both use the fixed checks and decision rules.

| Input | Faults | Legacy A/B/C | Rules plan | Recommended |
|---|---|---|---|---|
| `data/demo_incidents/checkout_patch_failure.json` | `incompatible_patch` | NO-GO / NO-GO / NO-GO | GO | P1 |
| `data/demo_incidents/recent_orders_not_replayed.json` | `missing_transactions`, `policy_disabled` | NO-GO / NO-GO / NO-GO | GO | P1 |
| `data/demo_incidents/trusted_manifest_unavailable.json` | `manifest_missing` | NO-GO / NO-GO / UNCERTAIN | UNCERTAIN | None |

For the first input, the latest restore snapshot has an incompatible dependency version; the rules plan restores a usable snapshot and patches the package. For the second, it restores a snapshot, replays the journal, and restores policy state. Both plans passed the existing checks. For the third, the trusted manifest is unavailable, so the plan cannot verify the required integrity evidence and remains `UNCERTAIN`; a repair round did not change that result.

To reproduce a planned result from the repository root in PowerShell:

```powershell
.\.venv\Scripts\python.exe -m niko.cli run `
  --incident data/demo_incidents/trusted_manifest_unavailable.json `
  --planner rules `
  --out reports/trusted_manifest_unavailable.json `
  --sandbox-dir sandbox/trusted_manifest_unavailable
```

Free-text descriptions are report metadata. Simulation behavior is selected only by the schema-validated fixed-list `faults` and numeric input fields.
