# Pull request title

Expand NIKO recovery-readiness demo and verification

# Pull request description

## Summary

- Add a health-only baseline comparison with explicit per-scenario, per-strategy ground-truth labels.
- Add restore-point analysis, isolated roll-forward/downgrade checks, Python/npm CycloneDX inventory, impact propagation, continuity, blindspot, and informational authorization sections.
- Add file-backed check constraints, optional rollback plans, audited human approval, Markdown export, dashboard views, and slow demo mode.
- Document which operations and inputs are simulated, provide Windows demo instructions, and add Python 3.11 CI for pull requests into `main` and manual dispatch.

## Simulation boundary

The incident, synthetic advisories, injected faults, restore-point ages, and ground-truth labels are demo inputs. The recovery operations and checks run for real on local sandbox copies: restores, journal replay, lockfile patching, policy restoration, transaction-integrity verification, health checks, and deterministic decisions. The project does not access or cut over a production system.

## Verification

- `.\.venv\Scripts\python.exe -m pytest -q` — 70 passed after the dashboard scenario-fallback fix (132.30s).
- `& .\run_demo.ps1` — dependency installation completed, 70 passed in 126.12s, then default slow run reported A/B `NO-GO`, C `GO`.
- All six scenarios produce the documented outcomes: default C `GO`; four injected C recovery faults `NO-GO`; missing-manifest C `UNCERTAIN`.
- `.\.venv\Scripts\python.exe -m niko.cli compare --out reports/comparison.json` — 6 scenarios and 18 strategy rows; baseline wrong 15, NIKO wrong 0.

The ground-truth comparison covers six controlled simulator scenarios and is not a general accuracy claim.
