# NIKO CyberSec Recovery Readiness

**Recover with proof, not just with a green light.**

Live demo: `<add URL after deployment>`

## What it is

After an incident, NIKO executes candidate recovery plans in an isolated local sandbox and verifies security, data integrity, and access policies before a recovery is recommended. Deterministic fixed rules evaluate seven checks and decide `GO`, `RESTRICTED`, `NO-GO`, or `UNCERTAIN`. AI only helps understand the incident, propose bounded plans from a fixed action library, and explain evidence-bound results—it never decides `GO` or `NO-GO`. A human reviews the evidence and must provide a written justification to approve.

## Pipeline

```mermaid
flowchart TD
    subgraph S1["1 - Input"]
        A["Incident description<br/>text, faults, RTO and RPO"] --> B["Validation<br/>fixed fault list, text is a label"]
    end
    subgraph S2["2 - Sandbox"]
        C["Sandbox seeded<br/>shop, orders, manifest, snapshots, journal"] --> D["Incident applied<br/>database corrupted, faults injected"]
    end
    subgraph S3["3 - Recovery plans"]
        E["Plans proposed<br/>A, B, C or AI and rules planner"] --> F["Plans executed<br/>measured time and step log"]
    end
    subgraph S4["4 - Verification"]
        G["Seven checks per plan<br/>health, patch, orders, policies,<br/>manifest, time, data loss"] --> H{"Fixed rules<br/>no AI"}
    end
    subgraph S5["5 - Decision"]
        I["GO"]
        J["RESTRICTED"]
        K["NO-GO"]
        L["UNCERTAIN"]
    end
    subgraph S6["6 - Final report"]
        M["Report<br/>decision, evidence, SBOM, restore points,<br/>version options, impact graph"] --> N["AI explanation<br/>evidence only, template fallback"]
        N --> O["Human approval<br/>justification and report hash"]
        O --> P["Downloads<br/>decision report and runbook"]
    end

    B --> C
    D --> E
    F --> G
    H -->|all pass| I
    H -->|minor fail| J
    H -->|critical fail| K
    H -->|missing evidence| L
    I --> M
    J --> M
    K --> M
    L --> M

    classDef input fill:#dbeafe,stroke:#2563eb,color:#111
    classDef sandbox fill:#ede9fe,stroke:#7c3aed,color:#111
    classDef plan fill:#ffedd5,stroke:#ea580c,color:#111
    classDef check fill:#ccfbf1,stroke:#0d9488,color:#111
    classDef rule fill:#fef9c3,stroke:#ca8a04,color:#111
    classDef go fill:#bbf7d0,stroke:#16a34a,color:#111
    classDef restricted fill:#fde68a,stroke:#d97706,color:#111
    classDef nogo fill:#fecaca,stroke:#dc2626,color:#111
    classDef uncertain fill:#e5e7eb,stroke:#6b7280,color:#111
    classDef report fill:#cffafe,stroke:#0891b2,color:#111
    classDef ai fill:#fbcfe8,stroke:#db2777,color:#111
    classDef human fill:#e0e7ff,stroke:#4f46e5,color:#111

    class A,B input
    class C,D sandbox
    class E,F plan
    class G check
    class H rule
    class I go
    class J restricted
    class K nogo
    class L uncertain
    class M,P report
    class N ai
    class O human

    style S1 fill:#f0f7ff,stroke:#2563eb
    style S2 fill:#f7f5ff,stroke:#7c3aed
    style S3 fill:#fff7ed,stroke:#ea580c
    style S4 fill:#f0fdfa,stroke:#0d9488
    style S5 fill:#fafafa,stroke:#6b7280
    style S6 fill:#ecfeff,stroke:#0891b2
```

Legend: blue input, purple sandbox, orange plans, teal checks, yellow fixed rules, green/amber/red/gray decisions, pink AI, indigo human.

## Features

| Function | What it does | Where |
|---|---|---|
| Guided Security Assistant | Step-by-step intake, redaction, schema-validated Gemini diagnosis, `--planner rules` sandbox test for evidenced faults, approval-gated guide/chat, and Markdown report | Main screen (`dashboard/app.py`, `dashboard/guided_assistant.py`) |
| Problem detector | Read-only bounded scan (up to 1 MB/file) of logs, `requirements.txt`, and `package-lock.json` against fixed log rules, OSV, and `data/advisories.json` | **Detect problems** (`dashboard/problem_detector.py`) |
| Incident input & quick examples | Validates title, description (label only), RTO/RPO, old-snapshot order gap, and fixed fault list; pre-fills from 6 scenario examples | **Open existing fixed-strategy dashboard** sidebar (`niko/incident_spec.py`) |
| Named scenarios | Runs 6 reproducible scenarios (`default`, `c_incompatible_patch`, `c_vulnerable_restore`, `c_missing_transactions`, `c_policy_disabled`, `c_manifest_missing`) | `python -m niko.cli list-scenarios`, `run --scenario ...` |
| Fixed fault list | Injects validated faults (`vulnerable_restore`, `missing_transactions`, `policy_disabled`, `manifest_missing`, `incompatible_patch`) inside sandbox | **Faults to simulate** / `--incident` (`niko/incident_damage.py`) |
| AI planner & rules planner | Proposes recovery plans from 4 fixed actions (`restore_snapshot`, `replay_journal`, `patch_dependency`, `restore_policies`); `rules` fallback if AI is unavailable/invalid | **Treatment** (`--planner ai` / `--planner rules`) |
| Plan execution & timings | Executes each plan in its own isolated sandbox copy and records wall-clock step timings and results | `niko/executor.py`, strategy cards & step log |
| Seven checks | Evaluates `service_health`, `patch_present`, `transactions_intact`, `policies_conformant`, `manifest_available`, `rto_met`, and `rpo_met` | `niko/checks.py`, strategy check tables |
| Fixed decision rules | Deterministically computes `GO`, `RESTRICTED`, `NO-GO`, or `UNCERTAIN` and selects the fastest `GO` strategy | `niko/decision.py`, strategy badges |
| Restore points | Inspects seeded snapshots (`snapshot_latest`, `snapshot_old`) and their checks; selects newest clean eligible point | **Restore points** (`niko/restore_points.py`) |
| Version options | Tests roll-forward (`1.2.1`) and downgrade (`0.9.9`) dependency patches in isolated sandbox copies | **Version options** (`niko/version_options.py`) |
| Software bill of materials | Builds a CycloneDX 1.5 inventory for pinned Python and sample npm lockfiles matched against `data/advisories.json` | **Software bill of materials** (`niko/sbom.py`) |
| Impact graph | Interactive dependency graph with local failure simulation (`Simulate failure of...`) | **Recovery dependency path** (`niko/impact.py`) |
| BlindSpot-lite (AST drift) | Statically compares third-party imports in `niko/shop/` against the pinned lockfile | Report `blindspot` (`niko/blindspot.py`) |
| Authorization tests | Calls protected endpoints as each configured role against `data/authz_expected.json` (informational) | Report `authorization_tests` (`niko/authorization.py`) |
| Continuity view | Derives business-service reopen status from check results (informational only) | **Continuity · derived** (`niko/continuity.py`) |
| Constraints & rollback plan | Loads check criticality from `data/constraints.json` and generates rollback steps for the recommended strategy | Report `constraints` & `rollback_plan` (`niko/constraints.py`) |
| Gemini explanations | Evidence-constrained 2-sentence explanation of a strategy report with deterministic template fallback | Strategy cards (`dashboard/explainer.py`) |
| Human approval | Requires a written justification and saves decision, timestamp, and report `SHA-256` to `reports/approvals.json` | **Human approval** (`dashboard/app.py`) |
| Decision report download | Exports the full report (decisions, checks, planner steps, SBOM, restore points, impact) as Markdown | **Download decision report** (`niko/report_export.py`) |
| Recovery runbook download | Generates a human-reviewed recovery runbook (or evidence-limits notice when no `GO` strategy exists) | **Download recovery runbook** (`niko/runbook.py`) |
| Slow demo mode | Adds ~3s (A), ~12s (B), and ~25s (C) simulated delays for legacy strategies only | **Slow legacy demo mode** / `cli run --slow` |

## Run it

Python 3.11 or newer is required.

### Windows (PowerShell)

Automated setup, full test suite, and slow default scenario:

```powershell
powershell -ExecutionPolicy Bypass -File .\run_demo.ps1
```

Manual setup and commands:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install -r dashboard/requirements.txt
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m niko.cli list-scenarios
.\.venv\Scripts\python.exe -m niko.cli run --scenario default --out reports/latest.json
.\.venv\Scripts\python.exe -m niko.cli run --incident data/examples/c_vulnerable_restore.json --planner rules --out reports/vuln-rules.json
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

Optional `GEMINI_API_KEY` (never commit a key or create a `.env` file):

```powershell
$secure = Read-Host "Enter GEMINI_API_KEY" -AsSecureString
$env:GEMINI_API_KEY = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
```

### Linux and macOS (bash / zsh)

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip install -r dashboard/requirements.txt
.venv/bin/python -m pytest -q
.venv/bin/python -m niko.cli list-scenarios
.venv/bin/python -m niko.cli run --scenario default --out reports/latest.json
.venv/bin/python -m niko.cli run --incident data/examples/c_vulnerable_restore.json --planner rules --out reports/vuln-rules.json
.venv/bin/python -m streamlit run dashboard/app.py
```

Optional `GEMINI_API_KEY` (read hidden from prompt, current shell only):

```bash
read -s -p "Enter GEMINI_API_KEY: " GEMINI_API_KEY && export GEMINI_API_KEY && echo
```

For **Streamlit Community Cloud** deployment settings and secrets configuration, see [docs/DEPLOY.md](docs/DEPLOY.md).

## What is simulated and what is real

- **Simulated:** Incident corruption (replacing the local sandbox SQLite file with corrupt bytes), injected faults, restore-point ages, synthetic advisories in `data/advisories.json`, the sample npm inventory (`data/sample-package-lock.json` is analyzed, not installed), and optional `--slow` delays.
- **Real in the local sandbox:** Snapshot file restores, JSONL transaction-journal replay, lockfile patching, baseline access-policy restoration, FastAPI `/health` checks, HMAC-SHA256 manifest verification, plan execution, and deterministic rule evaluation (`GO`, `RESTRICTED`, `NO-GO`, `UNCERTAIN`).
- **Decision boundary:** `GO` means only that the configured checks passed on the local practice-shop sandbox—it is not a production safety guarantee, and NIKO never touches a live or customer system.

## Limits and roadmap

- **Current limits:** Models one practice mini-shop and one recovery ecosystem (Python/SQLite); faults and recovery actions come from fixed lists; free-text descriptions and AI outputs are never executed; live Gemini calls were not run in the automated test suite without a configured key.
- **Roadmap (not implemented):**
  - Full multi-ecosystem vulnerability scanning beyond the local demo lockfiles and synthetic advisories.
  - Additional recovery ecosystems and infrastructure adapters behind explicit human approval gates.
  - Expanded dependency and service-continuity modeling across multi-service topologies.

## Documentation and verification

- [Business Impact Analysis](docs/BIA.md)
- [Judge Q&A](docs/JUDGE_QA.md) and [Guided Assistant Q&A](docs/JUDGE_QA_AI.md)
- [Streamlit Community Cloud Deploy Guide](docs/DEPLOY.md)
- **Observed test suite:** `.\.venv\Scripts\python.exe -m pytest -q` → **233 passed** (0 failed).
- **Observed CLI scenario outcomes:**
  - `default`: `A=NO-GO, B=NO-GO, C=GO; recommended=C`
  - `c_manifest_missing`: `A=NO-GO, B=NO-GO, C=UNCERTAIN; recommended=None`
  - `c_vulnerable_restore` with `--planner rules`: `P1=GO; recommended=P1`
