# Pull request title

Expand NIKO recovery-readiness demo and verification

# Pull request description

## Summary

- Add restore-point analysis, isolated roll-forward/downgrade checks, Python/npm CycloneDX inventory, impact propagation, continuity, blindspot, and informational authorization sections.
- Add file-backed check constraints, optional rollback plans, audited human approval, Markdown export, dashboard views, and slow demo mode.
- Document which operations and inputs are simulated, provide Windows demo instructions, and add Python 3.11 CI for pull requests into `main` and manual dispatch.

## Simulation boundary

The incident, synthetic advisories, injected faults, and restore-point ages are demo inputs. The recovery operations and checks run for real on local sandbox copies: restores, journal replay, lockfile patching, policy restoration, transaction-integrity verification, health checks, and deterministic decisions. The project does not access or cut over a production system.

## Verification

- `.\.venv\Scripts\python.exe -m pytest -q` — 78 passed in 125.09s.
- `& .\run_demo.ps1` — both dependency installs completed, 78 passed in 151.74s, then the default slow run reported A/B `NO-GO`, C `GO`.
- All six scenarios produce the documented outcomes: default C `GO`; four injected C recovery faults `NO-GO`; missing-manifest C `UNCERTAIN`.

The six scenario outcomes are controlled simulation results, not production accuracy claims.
