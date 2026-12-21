# NIKO CyberSec Recovery Readiness

**Tracks:** AI, Agentic Systems, Cybersecurity, Dev Tools

## Inspiration

After an incident, “the service is up” is not enough. Recovery can bring back vulnerable software, lose confirmed transactions, or leave access controls weakened. NIKO makes several kinds of recovery evidence visible before a human decides whether to proceed.

## What it does

NIKO offers legacy fixed strategies and AI- or rules-planned recovery. The AI planner proposes up to three plans from a fixed action library; each plan runs in an isolated sandbox copy. The existing seven checks and fixed decision rules determine `GO`, `NO-GO`, or `UNCERTAIN`; missing evidence is not treated as a pass. AI never decides.

The dashboard lets a user enter an incident label, select faults from a fixed list, set recovery objectives, and choose a treatment. Fault suggestions can be proposed from the fixed list but require user confirmation. Free text is never executed. Quick examples fill the form from the six named scenarios. Users can inspect seeded restore points and tested package-version options, visualize modeled failure propagation, review additional inventory and continuity sections, download Markdown reports and runbooks, and save a justified human decision.

The planner uses Gemini only to propose schema-validated plans from the fixed action library; a deterministic rules planner is the fallback for missing keys, errors, or invalid output. Optional Gemini explanations are constrained to report evidence and cannot change the fixed-rule decision. Live AI output has not been tested with a real key.

## How we built it

The Python backend runs against isolated SQLite databases, manifests, policies, and lockfile copies under the local project sandbox. It restores snapshots, replays a transaction journal, patches the lockfile using synthetic advisory data, restores baseline access policies, and verifies confirmed orders against a trusted HMAC manifest. The Streamlit dashboard invokes the backend CLI and displays its report.

## What is real and what is simulated

Incident descriptions are display labels; only faults selected from the fixed list affect the simulation. The incident and synthetic advisories are demo inputs. In `c_manifest_missing`, the absent trusted manifest causes NIKO to return `UNCERTAIN`. Only the local sandbox's live database file is replaced with corruption bytes; no malware runs and no external or customer system is accessed. Recovery operations execute for real on sandbox files: database snapshots are restored, journal entries are replayed, the lockfile is patched, baseline policies are restored, and confirmed orders are checked against the trusted manifest. Health, integrity, policy, and recovery-objective checks run for real, and the deterministic decision engine computes its result from those checks.

The scenarios, faults, restore-point ages, advisory examples, and sample npm inventory are demo data. The npm sample is analyzed but not installed. Reported strategy durations are measured wall-clock time; slow mode adds clearly labeled demo waits. Those waits are not performance benchmarks. A human remains responsible for the recovery decision.

## Scenarios and limits

The default results are A `NO-GO`, B `NO-GO`, and C `GO`. The injected C failures for an incompatible patch, vulnerable restore, missing transactions, or disabled policy produce `NO-GO`; missing trusted manifest evidence produces `UNCERTAIN`.

This is a local MVP with one mini-shop recovery ecosystem and fixed-list simulated faults. It does not handle arbitrary incidents. A `GO` result only means the configured checks passed; it is not a guarantee of safe recovery or a substitute for human review.

## Roadmap (not implemented)

- Build a full vulnerability scanner; the current SBOM is assembled from the demo lockfiles and matched against synthetic advisories.
- Add more ecosystems to the recovery simulation; the sample npm lockfile is analyzed but is not installed or used by the recovery strategies.
- Build a full digital twin; the current graph is a small, explicitly modeled dependency and business-activity graph.
