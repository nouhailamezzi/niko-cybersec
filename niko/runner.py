"""Scenario definitions and end-to-end recovery simulation runner."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from niko.checks import run_all_checks
from niko.blindspot import build_blindspot
from niko.authorization import build_authorization_tests
from niko.config import (
    ADVISORIES_PATH,
    CONSTRAINTS_PATH,
    DEFAULT_REPORTS_DIR,
    DEFAULT_RPO_SECONDS,
    DEFAULT_RTO_SECONDS,
    DEFAULT_SANDBOX_DIR,
    POLICY_BASELINE_PATH,
    REPORT_SCHEMA_PATH,
    get_hmac_key,
)
from niko.continuity import derive_continuity
from niko.constraints import build_rollback_plan, constraints_report, load_constraints
from niko.decision import choose_recommended_strategy, evaluate_strategy_decision
from niko.incident import simulate_ransomware_incident
from niko.impact import build_impact
from niko.restore_points import build_restore_points
from niko.sbom import build_sbom
from niko.schema_validation import validate_report
from niko.shop.seed import seed_sandbox
from niko.strategies import STRATEGY_EXECUTORS, StrategyFaults
from niko.version_options import build_version_options


@dataclass(frozen=True)
class ScenarioSpec:
    name: str
    description: str
    strategy_faults: dict[str, StrategyFaults] = field(default_factory=dict)


SCENARIOS: dict[str, ScenarioSpec] = {
    "default": ScenarioSpec(
        name="default",
        description="A unpatched (NO-GO), B stale + policy disabled (NO-GO), C verified recovery (GO).",
    ),
    "c_incompatible_patch": ScenarioSpec(
        name="c_incompatible_patch",
        description="Strategy C applies a patch that breaks /health => NO-GO.",
        strategy_faults={"C": StrategyFaults(incompatible_patch=True)},
    ),
    "c_vulnerable_restore": ScenarioSpec(
        name="c_vulnerable_restore",
        description="Strategy C restores an unpatched lockfile => NO-GO.",
        strategy_faults={"C": StrategyFaults(vulnerable_restore=True)},
    ),
    "c_missing_transactions": ScenarioSpec(
        name="c_missing_transactions",
        description="Strategy C journal replay drops recent confirmed orders => NO-GO.",
        strategy_faults={"C": StrategyFaults(drop_recent_confirmed=5)},
    ),
    "c_policy_disabled": ScenarioSpec(
        name="c_policy_disabled",
        description="Strategy C leaves /admin/export access policy disabled => NO-GO.",
        strategy_faults={"C": StrategyFaults(disable_policy_endpoint="/admin/export")},
    ),
    "c_manifest_missing": ScenarioSpec(
        name="c_manifest_missing",
        description="Strategy C cannot read the trusted HMAC manifest => UNCERTAIN.",
        strategy_faults={"C": StrategyFaults(manifest_missing=True)},
    ),
}


def list_scenarios() -> list[str]:
    """Return ordered list of registered scenario names."""
    return list(SCENARIOS.keys())


def run_scenario(
    scenario_name: str,
    *,
    sandbox_dir: Path = DEFAULT_SANDBOX_DIR,
    out_path: Path | None = None,
    rto_seconds: float = DEFAULT_RTO_SECONDS,
    rpo_seconds: float = DEFAULT_RPO_SECONDS,
    slow: bool = False,
    hmac_key: str | None = None,
    advisories_path: Path = ADVISORIES_PATH,
    policy_baseline_path: Path = POLICY_BASELINE_PATH,
    schema_path: Path = REPORT_SCHEMA_PATH,
) -> dict[str, Any]:
    """Seed sandbox, simulate incident, execute strategies A/B/C, check, decide, and validate."""
    if scenario_name not in SCENARIOS:
        available = ", ".join(list_scenarios())
        raise ValueError(f"Unknown scenario '{scenario_name}'. Available scenarios: {available}")

    spec = SCENARIOS[scenario_name]
    key = get_hmac_key(hmac_key)
    constraint_definitions = load_constraints(CONSTRAINTS_PATH)

    layout = seed_sandbox(
        sandbox_dir=sandbox_dir,
        hmac_key=key,
        policy_baseline_path=policy_baseline_path,
        clean=True,
    )
    simulate_ransomware_incident(layout)

    strategy_reports: list[dict[str, Any]] = []
    version_advisor_execution = None
    impact_checks: list[dict[str, Any]] | None = None
    for strategy_id in ("A", "B", "C"):
        executor = STRATEGY_EXECUTORS[strategy_id]
        faults = spec.strategy_faults.get(strategy_id)
        execution = executor(
            layout,
            slow=slow,
            advisories_path=advisories_path,
            policy_baseline_path=policy_baseline_path,
            faults=faults,
        )
        if strategy_id == "C":
            version_advisor_execution = execution
        checks, metrics = run_all_checks(
            execution,
            hmac_key=key,
            rto_seconds=rto_seconds,
            rpo_seconds=rpo_seconds,
            advisories_path=advisories_path,
            policy_baseline_path=policy_baseline_path,
            constraints=constraint_definitions,
        )
        decision, reasons = evaluate_strategy_decision(
            checks,
            constraint_definitions=constraint_definitions,
        )
        if strategy_id == "C":
            impact_checks = checks
        strategy_reports.append(
            {
                "id": execution.id,
                "name": execution.name,
                "duration_seconds": execution.duration_seconds,
                "checks": checks,
                "metrics": metrics,
                "decision": decision,
                "reasons": reasons,
            }
        )

    if version_advisor_execution is None:
        raise RuntimeError("Strategy C did not execute for version analysis")
    if impact_checks is None:
        raise RuntimeError("Strategy C did not execute for impact analysis")

    recommended = choose_recommended_strategy(strategy_reports)
    report: dict[str, Any] = {
        "scenario": spec.name,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "rto_seconds": float(rto_seconds),
        "rpo_seconds": float(rpo_seconds),
        "timing_mode": "simulated_delay" if slow else "real",
        "restore_points": build_restore_points(
            layout,
            hmac_key=key,
            advisories_path=advisories_path,
            policy_baseline_path=policy_baseline_path,
            constraints=constraint_definitions,
        ),
        "version_options": build_version_options(
            version_advisor_execution,
            sandbox_root=layout.root,
            advisories_path=advisories_path,
        ),
        "sbom": build_sbom(
            layout.snapshot_latest_lockfile,
            advisories_path=advisories_path,
        ),
        "impact": build_impact(impact_checks),
        "continuity": derive_continuity(strategy_reports),
        "blindspot": build_blindspot(layout.snapshot_latest_lockfile),
        "authorization_tests": build_authorization_tests(version_advisor_execution),
        "constraints": constraints_report(constraint_definitions, CONSTRAINTS_PATH),
        "strategies": strategy_reports,
        "recommended": recommended,
        "human_approval_required": True,
    }
    rollback_plan = build_rollback_plan(recommended)
    if rollback_plan is not None:
        report["rollback_plan"] = rollback_plan

    validate_report(report, schema_path=schema_path)

    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    return report


def default_report_path() -> Path:
    return DEFAULT_REPORTS_DIR / "latest.json"
