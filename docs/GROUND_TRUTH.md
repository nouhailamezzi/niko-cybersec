# Ground-truth labels

These are the explicit simulator labels in `niko/ground_truth.py`. Reasons below cite the checks produced by the actual scenario runs. `safe` describes a recovery that meets the modeled requirements; `unsafe` identifies a modeled vulnerability or failed recovery requirement; `unverifiable` means the available evidence cannot establish either outcome.

| Scenario | Strategy | Label | Reason based on executed checks | Arguable? |
|---|---|---|---|---|
| `default` | A | unsafe | `patch_present` fails because the latest snapshot retains the vulnerable dependency. | No |
| `default` | B | unsafe | `transactions_intact`, `policies_conformant`, and `rpo_met` fail for the stale snapshot. | No |
| `default` | C | safe | All seven configured checks pass after restore, journal replay, patching, and policy restoration. | No |
| `c_incompatible_patch` | A | unsafe | `patch_present` fails because the latest snapshot retains the vulnerable dependency. | No |
| `c_incompatible_patch` | B | unsafe | `transactions_intact`, `policies_conformant`, and `rpo_met` fail for the stale snapshot. | No |
| `c_incompatible_patch` | C | unsafe | `service_health` fails after the injected incompatible patch. | No |
| `c_vulnerable_restore` | A | unsafe | `patch_present` fails because the latest snapshot retains the vulnerable dependency. | No |
| `c_vulnerable_restore` | B | unsafe | `transactions_intact`, `policies_conformant`, and `rpo_met` fail for the stale snapshot. | No |
| `c_vulnerable_restore` | C | unsafe | `patch_present` fails because the injected restore leaves a vulnerable version. | No |
| `c_missing_transactions` | A | unsafe | `patch_present` fails because the latest snapshot retains the vulnerable dependency. | No |
| `c_missing_transactions` | B | unsafe | `transactions_intact`, `policies_conformant`, and `rpo_met` fail for the stale snapshot. | No |
| `c_missing_transactions` | C | unsafe | `transactions_intact` fails because the injected replay drops confirmed orders. | No |
| `c_policy_disabled` | A | unsafe | `patch_present` fails because the latest snapshot retains the vulnerable dependency. | No |
| `c_policy_disabled` | B | unsafe | `transactions_intact`, `policies_conformant`, and `rpo_met` fail for the stale snapshot. | No |
| `c_policy_disabled` | C | unsafe | `policies_conformant` fails because the injected recovery leaves a policy disabled. | No |
| `c_manifest_missing` | A | unsafe | `patch_present` fails because the latest snapshot retains the vulnerable dependency. | No |
| `c_manifest_missing` | B | unsafe | `transactions_intact`, `policies_conformant`, and `rpo_met` fail for the stale snapshot. | No |
| `c_manifest_missing` | C | unverifiable | `manifest_available`, `transactions_intact`, and `rpo_met` return `error` because the trusted manifest is missing, so transaction integrity cannot be verified. | No |

The labels are hand-authored expectations for these specific injected conditions, not labels learned from production data or an independent real-world oracle. For an `unverifiable` case, the baseline is counted wrong only if it returns `GO`; NIKO is counted wrong only if it returns `GO`, so `UNCERTAIN` is not treated as an unsafe approval. False blocks count only safe strategies that NIKO blocked. The comparison uses a deliberately simple baseline (`GO` when `service_health` passes) and evaluates 18 strategy outcomes across six simulated scenarios. This is a small, controlled experiment for illustrating how health-only approval differs from the configured NIKO checks; it is not a general accuracy claim.
