# Implementation Decisions

This file records minimal, SPEC-compliant choices made autonomously by the backend agent.

1. **HMAC manifest format & signing**:
   - Each confirmed order is signed using HMAC-SHA256 over a canonical JSON payload (`id`, `customer`, `amount`, `status`, `created_at`) with `sort_keys=True` and `separators=(",", ":")`.
   - The trusted manifest file (`sandbox/trusted/manifest.json`) also stores a top-level `manifest_hmac` computed over the canonical JSON of the sorted order entries so `manifest_available` can verify both readability and integrity of the manifest itself.
   - `NIKO_HMAC_KEY` env var provides the signing key. When unset, local demo runs use the deterministic fallback (`niko-local-demo-hmac-key-do-not-use-in-prod`). This fixed value is intentionally public and demo-only, not a real secret, and must not be used in production; tests pass explicit keys.

2. **Manifest missing behavior**:
   - In `c_manifest_missing`, `sandbox/trusted/manifest.json` is omitted/deleted before checking strategy C.
   - `manifest_available` returns `status="error"` (missing evidence).
   - `transactions_intact` also cannot verify orders against the missing manifest, so it returns `status="error"` as well.
   - Decision engine maps any `"error"` status to `UNCERTAIN`, and `metrics.orders_expected` is `0` (unknown) when the manifest is unavailable.

3. **Data loss window (`data_loss_seconds`)**:
   - Computed from the timestamps of missing confirmed orders relative to the latest confirmed order timestamp in the trusted manifest (`max_expected_ts - max_present_ts`, clamped to `>= 0`). When all confirmed orders are present, `data_loss_seconds` is `0`.
   - When the manifest is unavailable, `data_loss_seconds` is `0` and `rpo_met` returns `status="error"` because the data-loss window cannot be evaluated without the trusted manifest.

4. **Service health check execution**:
   - Checks boot the FastAPI mini-shop app bound to the strategy's isolated sandbox directory (`db_path`, `lockfile_path`, `incompatible_patch` flag) and call `GET /health` using `fastapi.testclient.TestClient` (in-process ASGI over HTTPX, zero external network ports, fast and deterministic on Windows/Linux).
   - If the lockfile/app state triggers a startup or patch incompatibility error (as in `c_incompatible_patch`), `/health` returns `503` (or app fails to initialize), causing `service_health` to return `status="fail"`.

5. **Schema validation (`format: "date-time"`)**:
   - Uses `jsonschema.Draft202012Validator` with `FormatChecker` enabled so `generated_at` is validated as an RFC 3339 date-time string when format dependencies are present; fallback regex validation is also verified in unit tests.

6. **Strategy C journal replay base snapshot**:
   - Strategy C restores from the `old` snapshot (same starting point as B) and replays the transaction journal (`sandbox/backups/journal.jsonl`) to recover all 120 confirmed orders, then applies the lockfile patch (`1.2.1`) and restores baseline policies (`data/policy_baseline.json`). This demonstrates real journal replay rather than simply copying the latest snapshot.

7. **Optional Gemini model**:
   - The explainer defaults to `gemini-3.5-flash-lite`, with `GEMINI_MODEL` as an override. Google's official [model documentation](https://ai.google.dev/gemini-api/docs/models/gemini-3.5-flash-lite) lists this stable model, and its [pricing documentation](https://ai.google.dev/gemini-api/docs/pricing) lists standard input and output as free-tier. Verified 2026-12-20; availability and terms can change. No API key is stored in the repository.

8. **Health-only comparison scoring**:
   - The baseline is `GO` only when `service_health` passes; all other statuses map to `NO-GO`.
   - Ground truth is explicitly labeled for every scenario/strategy from the simulator's injected faults. This comparison is a small internal experiment across six simulated scenarios. In `c_manifest_missing`, C's recovery state is safe but cannot be verified; NIKO's `UNCERTAIN` is not counted as a wrong decision. `blocked_by_niko` counts every baseline `GO` that NIKO does not mark `GO`, including `UNCERTAIN`; `niko_wrong` counts explicit false approvals and false blocks only, while `false_blocks` is the safe-strategy subset.

9. **Restore-point demo data**:
   - Four restore-point copies have seeded demo ages of 5, 15, 30, and 45 minutes; these are illustrative ages, not measured backup timestamps. The default retention window is 60 minutes.
   - A point is `clean` only when every existing check passes. The selected point is the most recent clean one inside retention; no eligible point produces `selected_id: null` and an explicit warning. This additional analysis does not affect a scenario decision.

10. **Package version options**:
   - The synthetic advisory's safe older pin (`0.9.9`) is not listed as vulnerable. The advisor prefers the fixed version when both versions pass health and patch checks; it recommends the safe older version only when roll-forward fails one of those checks and downgrade passes both.
   - Version options run in separate copies. The simulated incompatible-patch marker is applied only to the roll-forward copy, so the downgrade test isolates the effect of the package version.

11. **Demo SBOM inputs and representation**:
   - The PyPI lockfile has 10 pinned demo packages, including two synthetic vulnerable pins. The sample npm lockfile has five package entries, including two more synthetic vulnerable pins; none are fetched or installed.
   - `sbom.components` is the report-friendly annotated inventory. `sbom.cyclonedx` contains a CycloneDX 1.5 BOM with the same components and NIKO analysis carried as CycloneDX properties.
   - `patch_present` evaluates PyPI advisories against the requirements lockfile only; npm advisories are matched by the SBOM generator against the sample npm lockfile.

12. **Impact graph model**:
   - Directed edges point from prerequisites to dependents. Graph statuses reflect strategy C's existing health, integrity, patch, and policy checks; the graph adds no decision inputs.
   - Business activities are catalog and checkout (both governed by `/orders`) and admin export (governed by `/admin/export`). One aggregate node represents the pinned Python runtime dependencies; the sample npm inventory is not modeled as an installed runtime dependency.
   - `failures` lists each modeled node's downstream reachability. A SPOF is a non-activity node that can reach all three activities.

13. **Dashboard view behavior**:
   - A generated `reports/comparison.json` takes precedence; when absent, the dashboard displays the checked-in comparison fixture. If both are missing, the comparison view is hidden.
   - The restore-point selector is for inspecting each seeded point and its checks; it does not alter the algorithmically selected point or a recovery decision.

14. **Approval audit record and export**:
   - The report digest is SHA-256 over the exact bytes of the report file shown in the dashboard. Approval requires a non-empty justification; the existing `note` key is retained as a compatibility copy.
   - The existing single-record `approvals.json` format is preserved. Approvals use `approved_at`; rejections can be saved without a note and use `rejected_at`.
   - Markdown export reflects the report's current strategy checks and optional analysis sections; it does not replace the JSON report.

15. **Continuity status rules**:
   - A service is `fully` reopenable when its configured checks pass, `degraded` when only non-blocking checks fail, and `not_at_all` when a blocking check fails or any required check is an error.
   - Catalog and checkout use the `/orders` policy; admin export uses `/admin/export`. Endpoint-specific policy differences prevent an unrelated admin-export policy fault from degrading catalog or checkout.
   - The classification is derived and informational; it does not change the strategy decision.

16. **Blind-spot import comparison**:
   - The analyzer parses Python files under `niko/shop`, ignores standard-library and `niko` imports, and normalizes import/distribution names before comparing with the PyPI lockfile.
   - The labeled `demo_seed.py` is scanned for `observed_not_declared` but excluded from runtime SPOF candidates. `spof` lists undeclared imports found in runtime shop files; the synthetic demo import therefore does not imply a runtime dependency.

17. **Authorization matrix**:
   - The role and expected-status matrix lives in `data/authz_expected.json`; each protected HTTP method/path is called in-process for guest, customer, operator, and admin roles.
   - Tests execute against strategy C's isolated database after recovery checks. Their result is informational and does not feed into strategy decisions; a failure is reported rather than silently corrected.

18. **Configurable checks and rollback plans**:
   - `data/constraints.json` is the source of truth for check IDs, criticality, and enabled state. Its defaults preserve the original seven checks and their prior criticality; each configured definition must match one implemented check.
   - Disabled checks are omitted from strategy and restore-point check results and are not required by the decision engine. Constraint definitions are also reported as optional metadata.
   - A rollback plan is included only when a strategy is recommended. Its steps are generic demo guidance and do not execute an additional rollback.

19. **CI trigger scope**:
   - The complete suite takes over two minutes in the current Windows environment, while the repository's demo runner and local setup are Windows-oriented. To avoid a full run on every branch push, CI runs automatically for pull requests targeting `main` and remains available through `workflow_dispatch`.

20. **Test-suite runtime**:
   - No test-run optimization was applied. End-to-end tests independently seed and mutate sandbox state; the dashboard scenario tests invoke the real CLI and write a shared report path, while the comparison test separately executes all six scenarios. Reusing sandbox state or parallelizing these tests risks state leakage and races; removing repeated real runs would weaken the requested integration coverage.
