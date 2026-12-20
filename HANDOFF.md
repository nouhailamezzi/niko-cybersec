# Backend Handoff (`niko-cybersec`)

## Setup & Run Commands

### Using `make` (Linux/macOS/WSL or Git Bash with `make`)
```bash
make setup
make demo
make test
```

### Direct commands (Windows PowerShell — `make` was not installed in this environment)
```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt

# List available scenarios (prints JSON list)
.venv\Scripts\python.exe -m niko.cli list-scenarios

# Run default scenario and write validated report
.venv\Scripts\python.exe -m niko.cli run --scenario default --out reports/latest.json

# Optional strategy-specific demo delays (~3s / ~12s / ~25s for A / B / C)
.venv\Scripts\python.exe -m niko.cli run --scenario default --out reports/latest.json --slow

# Run any fault-injection scenario
.venv\Scripts\python.exe -m niko.cli run --scenario c_incompatible_patch --out reports/latest.json
.venv\Scripts\python.exe -m niko.cli run --scenario c_vulnerable_restore --out reports/latest.json
.venv\Scripts\python.exe -m niko.cli run --scenario c_missing_transactions --out reports/latest.json
.venv\Scripts\python.exe -m niko.cli run --scenario c_policy_disabled --out reports/latest.json
.venv\Scripts\python.exe -m niko.cli run --scenario c_manifest_missing --out reports/latest.json

# Run pytest suite
.venv\Scripts\python.exe -m pytest -v
```

Optional environment variable:
- `NIKO_HMAC_KEY`: signing key for the trusted HMAC-SHA256 integrity manifest (`sandbox/trusted/manifest.json`). When unset, a deterministic local demo key is used.

## What Is Implemented

- **Frozen report contract**: `schema/report.schema.json` (JSON Schema Draft 2020-12) matching `SPEC.md` exactly.
- **Static data**:
  - `data/advisories.json` (synthetic advisory marking `vulnerable-lib` `1.0.0`, `1.0.1`, `1.1.0` vulnerable; fixed in `1.2.1`).
  - `data/policy_baseline.json` (baseline access policies for `/orders`, `/admin/export`, `/admin/policies`).
- **Mini shop (`niko/shop/`)**:
  - `db.py`: SQLite schema (`orders`, `access_policies`) and query helpers, including transactional bulk insert `insert_orders()`.
  - `app.py`: FastAPI factory (`create_app`) with `/health`, `/orders`, `/orders/{order_id}`, `POST /orders`, `/admin/export`, and `/admin/policies`, enforcing `access_policies` and `X-Role` header checks.
  - `seed.py`: Seeds `./sandbox` with 120 confirmed orders + 5 non-confirmed orders, `snapshot_old` (105 confirmed), `snapshot_latest` (120 confirmed), `journal.jsonl` (post-old-snapshot transactions), `requirements.lock` (`vulnerable-lib==1.0.0`), and HMAC-signed `sandbox/trusted/manifest.json` outside live/backup dirs.
- **Incident simulator (`niko/incident.py`)**: Overwrites `sandbox/live/shop.db` with synthetic non-SQLite corruption bytes and writes `incident.json` + `INCIDENT_NOTE.txt` strictly inside `./sandbox`.
- **Integrity manifest (`niko/integrity.py`)**: Canonical JSON HMAC-SHA256 signing and verification for both individual orders and the manifest root.
- **Executable strategies (`niko/strategies.py`)**:
  - `A` ("Restore latest snapshot"): restores `snapshot_latest` DB and unpatched lockfile (fast, orders intact, policies intact, vulnerable lockfile).
  - `B` ("Patch + restore old snapshot"): restores `snapshot_old` DB, patches `vulnerable-lib` to `1.2.1`, migration disables `/admin/export` (misses 15 confirmed orders, 450s loss window > 300s RPO).
  - `C` ("Verified recovery"): restores `snapshot_old` DB, replays `journal.jsonl`, patches `vulnerable-lib` to `1.2.1`, restores baseline policies. Supports fault-injection flags for scenarios.
  - All durations are measured with `time.perf_counter()`.
- **Checks (`niko/checks.py`)**: All 7 SPEC checks (`service_health`, `patch_present`, `transactions_intact`, `policies_conformant`, `manifest_available`, `rto_met`, `rpo_met`) returning `pass` | `fail` | `error`, `detail`, and `evidence`.
- **Decision engine (`niko/decision.py`)**: Pure deterministic functions implementing exact SPEC precedence (`missing`/`error` -> `UNCERTAIN`, critical `fail` -> `NO-GO`, non-critical `fail` -> `RESTRICTED`, else `GO`; `recommended` = fastest `GO` or `null`).
- **Schema validator (`niko/schema_validation.py`)**: Validates every emitted report against `schema/report.schema.json`.
- **Scenario runner & CLI (`niko/runner.py`, `niko/cli.py`)**: Implements all 6 scenarios (`default`, `c_incompatible_patch`, `c_vulnerable_restore`, `c_missing_transactions`, `c_policy_disabled`, `c_manifest_missing`), `list-scenarios`, and `run`. `--slow` adds strategy-specific wall-clock delays (about 3s / 12s / 25s for A / B / C); reports identify `timing_mode` as `real` or `simulated_delay`.
- **Test suite (`tests/`)**: 26 isolated backend tests covering every check, every decision rule, mini-shop RBAC + sandbox safety, all 6 end-to-end scenarios, schema rejection cases, and CLI execution.

## What Is Simplified or Missing

- Simulated single-service MVP: one FastAPI/SQLite app, one synthetic advisory DB, and simulated ransomware file corruption (no real malware or external services).
- `/health` verification runs in-process via `fastapi.testclient.TestClient` rather than spawning a separate OS HTTP server process on a TCP port.
- `c_manifest_missing` injects the missing manifest specifically for strategy C so strategies A and B still reflect baseline behavior.
- Gemini explanation integration is **not** implemented in the backend (left optional per SPEC; dashboard/UI can layer it cleanly with deterministic fallback).
- Minor non-fatal warning from `starlette.testclient` (`Using httpx with starlette.testclient is deprecated; install httpx2 instead.`) appears on stderr when `fastapi.testclient` is imported.

## Latest Verification Results

- **Pytest**: `25 passed, 1 warning in 62.46s (0:01:02)`
- **Demo run** (`reports/latest.json` validated against `schema/report.schema.json`):
  - `A` (`Restore latest snapshot`): `NO-GO` (`patch_present failed`), `duration_seconds=0.0199`, `orders_expected=120`, `orders_lost=0`, `data_loss_seconds=0.0`
  - `B` (`Patch + restore old snapshot`): `NO-GO` (`transactions_intact failed`, `policies_conformant failed`), `duration_seconds=0.1146`, `orders_expected=120`, `orders_lost=15`, `data_loss_seconds=450.0`
  - `C` (`Verified recovery`): `GO` (`all checks passed`), `duration_seconds=0.0413`, `orders_expected=120`, `orders_lost=0`, `data_loss_seconds=0.0`
  - `recommended`: `"C"`
  - `human_approval_required`: `true`
- **All owned paths clean**: Only backend-owned paths (`niko/`, `tests/`, `schema/`, `data/`, `requirements.txt`, `Makefile`) plus `DECISIONS.md` and `HANDOFF.md` were created/modified. `dashboard/`, `docs/`, `fixtures/`, and `README.md` were untouched.
