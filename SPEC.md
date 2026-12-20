# NIKO CyberSec – SPEC (source of truth for both agents)

Hackathon: GenHacks (students). Hard deadline Dec 26, 2026 17:00 EST. Everything must run locally:
Python 3.11+, no GPU, no paid services. Gemini is optional (env GEMINI_API_KEY) with a deterministic fallback.

## Idea
A recovery decision engine. After an incident, it simulates several recovery strategies on a mini
e-commerce app and checks SECURITY (patch present), INTEGRITY (no lost confirmed orders) and POLICY
(access rules intact), not just "is the service up". Output: GO / NO-GO / RESTRICTED / UNCERTAIN per
strategy. Missing evidence => UNCERTAIN. GO only means configured checks passed; a human decides.

## Ownership (no overlap!)
- Agent "backend" (Antigravity): niko/, tests/, schema/, data/, requirements.txt, sandbox/ (gitignored), Makefile
- Agent "dashboard" (Codex): dashboard/, docs/, fixtures/, README.md, dashboard/requirements.txt
Never edit the other's folders. If you need a change there, write it in HANDOFF_REQUESTS.md.
Commit small and often, only your own paths. Before pushing: git pull --rebase.

## Demo scenario (all simulated inside ./sandbox, never touch anything outside the project folder)
Mini shop: FastAPI + SQLite. Tables: orders(id, customer, amount, status, created_at),
access_policies(endpoint, required_role, enabled). A lockfile `requirements.lock` pins a package
version; `data/advisories.json` (fake advisory DB) marks one pinned version as vulnerable and gives the
fixed version. A trusted integrity manifest (HMAC-SHA256 of each confirmed order, key from env
NIKO_HMAC_KEY, stored OUTSIDE the tested system, e.g. sandbox/trusted/manifest.json) lists confirmed orders.
Incident: the live DB is corrupted (simulated ransomware = file corruption in sandbox).
Strategies:
- A "Restore latest snapshot": fast; snapshot is recent (orders intact, policies OK) but lockfile still vulnerable.
- B "Patch + restore old snapshot": patched, but old snapshot misses recent confirmed orders and the patch migration disables an access policy.
- C "Verified recovery": restore snapshot + replay transaction journal + apply patch + restore baseline policies, verified before cutover.
Durations are MEASURED wall-clock (optionally add `--slow` to add demo delays of about 3 s for A, 12 s for B, and 25 s for C). Never hardcode results. Reports include optional `timing_mode` (`real` or `simulated_delay`); the field remains optional in the schema for older reports.

## Checks (per strategy)
id, critical, rule
- service_health (critical): app starts and /health returns 200
- patch_present (critical): lockfile version not in advisories as vulnerable
- transactions_intact (critical): every order in the trusted manifest exists in DB with a matching HMAC
- policies_conformant (critical): DB policies equal baseline (data/policy_baseline.json)
- manifest_available (critical): trusted manifest readable and HMAC verifies
- rto_met (non-critical): duration <= rto_seconds
- rpo_met (non-critical): data-loss window <= rpo_seconds
status is "pass" | "fail" | "error" (error = could not evaluate).

## Decision rules (deterministic; no AI)
1. any required check missing or status "error" => UNCERTAIN
2. else any critical check "fail" => NO-GO
3. else any non-critical "fail" => RESTRICTED
4. else GO
recommended = fastest GO strategy, else null. human_approval_required is always true.
Default scenario expected: A NO-GO, B NO-GO, C GO.

## Scenarios (CLI: python -m niko.cli run --scenario <name> --out reports/latest.json)
default, c_incompatible_patch (C: patch breaks health => NO-GO), c_vulnerable_restore (NO-GO),
c_missing_transactions (NO-GO), c_policy_disabled (NO-GO), c_manifest_missing (UNCERTAIN).
Also: python -m niko.cli list-scenarios (prints JSON list of names).

## Report contract: reports/latest.json (validated by schema/report.schema.json)
{
  "scenario": "default",
  "generated_at": "2026-12-21T10:00:00Z",
  "rto_seconds": 60,
  "rpo_seconds": 300,
  "timing_mode": "real",
  "strategies": [
    {
      "id": "A",
      "name": "Restore latest snapshot",
      "duration_seconds": 4.2,
      "checks": [
        {"id": "patch_present", "critical": true, "status": "fail",
         "detail": "vulnerable-lib 1.0.0 is listed as vulnerable (fixed in 1.2.1)",
         "evidence": {"package": "vulnerable-lib", "version": "1.0.0"}}
      ],
      "metrics": {"orders_expected": 120, "orders_lost": 0, "data_loss_seconds": 0},
      "decision": "NO-GO",
      "reasons": ["patch_present failed"]
    }
  ],
  "recommended": "C",
  "human_approval_required": true
}
Check ids, decisions and field names above are a frozen contract. Do not rename them.

## Gemini
Optional explanation of a strategy's decision. It may only restate the evidence in the report; never
invent facts or change decisions. Model name from env GEMINI_MODEL; verify the current free-tier model
name in Google's docs. Any failure (no key, quota, network) => deterministic template text, never an exception.

## Honesty rules
No fake benchmarks. Everything shown in demo is measured or clearly labeled simulated. State limits
(MVP: one scenario, one ecosystem, simulated incident) in README and the Devpost text.
