# NIKO CyberSec Recovery Readiness

**Tracks:** AI, Agentic Systems, Cybersecurity, Dev Tools

## Inspiration

After an incident, “the service is up” is not enough. Recovery can bring back vulnerable software, lose confirmed transactions, or leave access controls weakened. NIKO makes several kinds of recovery evidence visible before a human decides whether to proceed.

## What it does

The main screen is a guided defensive troubleshooting flow. A user describes a problem and may import log files, `requirements.txt`, and `package-lock.json`; logs do not need to be pasted into the description. Files are read only, within a 1 MB per-file limit, and never installed or executed. Fixed rules scan complete bounded logs for repeated failed logins, admin requests, server errors, and database-corruption indicators; keyword matches are suspected unless an explicit database error is present. Exact pinned dependency versions are checked against both OSV and `data/advisories.json`. The local advisories are synthetic demo data and are labeled as such. OSV querybatch matches are expanded through `/v1/vulns/{id}` to retrieve their actual summary, severity, and fixed version; missing metadata is shown as `unknown`. The interface identifies both data sources. Dependency names and versions, plus OSV advisory IDs returned by OSV, are sent in queries; uploaded file contents are never sent. Findings show file, line, severity, status, source, summary, and fixed version, and users choose which ones to include in analysis. Invalid and unsupported inputs do not block usable files; the app lists what was not checked. If no findings are detected or selected, it states “Nothing detected in what was checked,” lists limits, and keeps the result `UNCERTAIN`.

The bounded description and selected detector evidence are untrusted. Common passwords, keys, bearer tokens, private keys, and emails are masked before the request is sent to Gemini. Gemini returns schema-validated JSON with likely causes, confidence, evidence excerpts, missing information, read-only checks, and two or three solution options. AI causes are labeled **AI suspicion, not confirmed** and are not detector-confirmed findings.

Each solution maps to one distinct existing fixed strategy. If a cause has quoted evidence and maps to a supported fault, NIKO tests the fault on its local practice shop using the deterministic rules planner (`--planner rules`) and displays the resulting checks and fixed-rule decision. Recommendations for tested options come only from those results. If the problem has no supported mapping, the options are labeled **AI advice, not tested**, the status is `UNCERTAIN`, and no test-based recommendation is made.

The user must select an option and provide a justification before the checklist or Gemini chat is available. The approved guide covers backups, changes, expected results, verification, and rollback, and the user applies it manually. The chat can explain current findings, test results, and the approved guide, including where common project files are found or how they may be generated. Neither chat nor guide text is executed; the assistant cannot change a decision or approve changes. A downloadable report includes the redacted input, diagnosis, options, tests, human approval, guide, and chat.

The existing fixed-strategy dashboard remains available. It includes AI- or rules-planned recovery and legacy A/B/C strategies; AI plans use the fixed action library, run in isolated sandbox copies, and are judged by the existing seven checks and fixed decision rules. The rules planner falls back when planner AI is unavailable or invalid. Live Gemini diagnosis and chat output have not been tested with a real key.

## How we built it

The Python backend runs against isolated SQLite databases, manifests, policies, and lockfile copies under the local project sandbox. The guided assistant validates Gemini responses against JSON Schemas and uses only fixed fault identifiers when invoking the existing CLI and strategies. It never interprets AI text as a command or action. Existing recovery strategies restore snapshots, replay a transaction journal, patch lockfiles using synthetic advisory data, restore baseline access policies, and verify confirmed orders against a trusted HMAC manifest.

## What is real and what is simulated

Problem descriptions inform hypotheses only; only validated fixed fault identifiers affect the simulation. Reports and Gemini prompts use redacted text. In `c_manifest_missing`, the absent trusted manifest causes NIKO to return `UNCERTAIN`. Only the local sandbox's live database file is replaced with corruption bytes; no malware runs and no external or customer system is accessed. Recovery operations execute for real on sandbox files: database snapshots are restored, journal entries are replayed, the lockfile is patched, baseline policies are restored, and confirmed orders are checked against the trusted manifest. Health, integrity, policy, and recovery-objective checks run for real, and the deterministic decision engine computes its result from those checks.

The scenarios, faults, restore-point ages, advisory examples, and sample npm inventory are demo data. The npm sample is analyzed but not installed. Reported strategy durations are measured wall-clock time; slow mode adds clearly labeled demo waits. Those waits are not performance benchmarks. A human remains responsible for the recovery decision.

## Scenarios and limits

The default results are A `NO-GO`, B `NO-GO`, and C `GO`. The injected C failures for an incompatible patch, vulnerable restore, missing transactions, or disabled policy produce `NO-GO`; missing trusted manifest evidence produces `UNCERTAIN`.

This is a local MVP with one mini-shop recovery ecosystem and fixed-list simulated faults. It does not handle arbitrary incidents. A `GO` result only means the configured checks passed; it is not a guarantee of safe recovery or a substitute for human review. Gemini output is schema-validated but has not been tested live with a real API key.

## Roadmap (not implemented)

- Build a full vulnerability scanner; the current SBOM is assembled from the demo lockfiles and matched against synthetic advisories.
- Add more ecosystems to the recovery simulation; the sample npm lockfile is analyzed but is not installed or used by the recovery strategies.
- Build a full digital twin; the current graph is a small, explicitly modeled dependency and business-activity graph.
