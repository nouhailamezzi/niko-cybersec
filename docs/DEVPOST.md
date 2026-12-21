# NIKO CyberSec Recovery Readiness

**Tracks:** AI, Agentic Systems, Cybersecurity, Dev Tools

## Inspiration

After an incident, “the service is up” is not enough. Recovery can bring back vulnerable software, lose confirmed transactions, or leave access controls weakened. NIKO makes several kinds of recovery evidence visible before a human decides whether to proceed.

## What it does

NIKO runs three deterministic recovery strategies in an isolated local sandbox and evaluates service health, patch status, transaction integrity, access policies, a trusted manifest, and recovery objectives. It reports `GO`, `NO-GO`, `RESTRICTED`, or `UNCERTAIN`; missing evidence is not treated as a pass.

The dashboard includes the **Health check only vs NIKO** baseline comparison, a small internal experiment across six simulated scenarios. It also lets the viewer inspect seeded restore points and tested package-version options, and visualizes modeled failure propagation. Additional report sections describe a CycloneDX inventory, derived business-service continuity, dependency drift, and informational authorization tests. A human approval requires a justification and is recorded with the report digest and time. The dashboard can export a Markdown decision report.

Optional Gemini explanations are constrained to evidence in the report and cannot change the deterministic decision. When no key is configured or a request fails, an offline template is used.

## How we built it

The Python backend runs against isolated SQLite databases, manifests, policies, and lockfile copies under the local project sandbox. It restores snapshots, replays a transaction journal, patches the lockfile using synthetic advisory data, restores baseline access policies, and verifies confirmed orders against a trusted HMAC manifest. The Streamlit dashboard invokes the backend CLI and displays its report.

## What is real and what is simulated

The incident, synthetic advisories, and safe/unsafe/unverifiable ground-truth labels are simulated demo inputs. In `c_manifest_missing`, the absent trusted manifest makes the recovery unverifiable rather than safe or unsafe. Only the local sandbox's live database file is replaced with corruption bytes; no malware runs and no external or customer system is accessed. Recovery operations execute for real on sandbox files: database snapshots are restored, journal entries are replayed, the lockfile is patched, baseline policies are restored, and confirmed orders are checked against the trusted manifest. Health, integrity, policy, and recovery-objective checks run for real, and the deterministic decision engine computes its result from those checks. The hand-authored ground-truth labels are separate from that decision.

The scenarios, faults, restore-point ages, advisory examples, and sample npm inventory are demo data. The npm sample is analyzed but not installed. Reported strategy durations are measured wall-clock time; slow mode adds clearly labeled demo waits. Those waits are not performance benchmarks. A human remains responsible for the recovery decision.

## Scenarios and limits

The default results are A `NO-GO`, B `NO-GO`, and C `GO`. The injected C failures for an incompatible patch, vulnerable restore, missing transactions, or disabled policy produce `NO-GO`; missing trusted manifest evidence produces `UNCERTAIN` and is labeled `unverifiable` in the comparison. The internal experiment's health-only baseline is intentionally limited to whether service health passes.

This is a local MVP with one mini-shop recovery ecosystem and a simulated incident. A `GO` result only means the configured checks passed; it is not a guarantee of safe recovery or a substitute for human review.

## Roadmap (not implemented)

- Build a full vulnerability scanner; the current SBOM is assembled from the demo lockfiles and matched against synthetic advisories.
- Add more ecosystems to the recovery simulation; the sample npm lockfile is analyzed but is not installed or used by the recovery strategies.
- Build a full digital twin; the current graph is a small, explicitly modeled dependency and business-activity graph.
