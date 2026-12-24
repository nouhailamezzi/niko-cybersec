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
from niko.incident_damage import apply_incident_damage
from niko.incident_spec import FAULT_DESCRIPTIONS, validate_incident_spec
from niko.executor import execute_plan
from niko.impact import build_impact
from niko.observe import build_observation
from niko.plan_validation import validate_plan_candidates
from niko.planner import plan_with_ai
from niko.restore_points import build_restore_points
from niko.rules_planner import build_rule_plans
from niko.sbom import build_sbom
from niko.schema_validation import validate_report
from niko.shop.seed import (
    DEFAULT_MISSING_ORDERS_IN_OLD_SNAPSHOT,
    seed_sandbox,
)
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


def _run_spec(
    spec: ScenarioSpec,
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
    missing_orders_in_old_snapshot: int = DEFAULT_MISSING_ORDERS_IN_OLD_SNAPSHOT,
    incident: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Seed sandbox, simulate incident, execute strategies A/B/C, check, decide, and validate."""
    key = get_hmac_key(hmac_key)
    constraint_definitions = load_constraints(CONSTRAINTS_PATH)

    layout = seed_sandbox(
        sandbox_dir=sandbox_dir,
        hmac_key=key,
        policy_baseline_path=policy_baseline_path,
        clean=True,
        missing_orders_in_old_snapshot=missing_orders_in_old_snapshot,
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
    if incident is not None:
        report["incident"] = incident
    rollback_plan = build_rollback_plan(recommended)
    if rollback_plan is not None:
        report["rollback_plan"] = rollback_plan

    validate_report(report, schema_path=schema_path)

    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    return report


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
    """Run one of the registered deterministic recovery scenarios."""
    if scenario_name not in SCENARIOS:
        available = ", ".join(list_scenarios())
        raise ValueError(f"Unknown scenario '{scenario_name}'. Available scenarios: {available}")
    return _run_spec(
        SCENARIOS[scenario_name],
        sandbox_dir=sandbox_dir,
        out_path=out_path,
        rto_seconds=rto_seconds,
        rpo_seconds=rpo_seconds,
        slow=slow,
        hmac_key=hmac_key,
        advisories_path=advisories_path,
        policy_baseline_path=policy_baseline_path,
        schema_path=schema_path,
    )


def run_incident(
    incident: dict[str, Any],
    *,
    sandbox_dir: Path = DEFAULT_SANDBOX_DIR,
    out_path: Path | None = None,
    slow: bool = False,
    hmac_key: str | None = None,
    advisories_path: Path = ADVISORIES_PATH,
    policy_baseline_path: Path = POLICY_BASELINE_PATH,
    schema_path: Path = REPORT_SCHEMA_PATH,
) -> dict[str, Any]:
    """Run a validated incident using only its fixed-list fault selections."""
    normalized = validate_incident_spec(incident)
    selected_faults = set(normalized["faults"])
    if selected_faults.difference(FAULT_DESCRIPTIONS):
        unknown = ", ".join(sorted(selected_faults.difference(FAULT_DESCRIPTIONS)))
        raise ValueError(f"Invalid incident spec: unknown fault(s): {unknown}")

    strategy_faults = _strategy_faults_for(selected_faults)
    spec = ScenarioSpec(
        name="incident",
        description="A user-submitted incident using fixed-list simulated faults.",
        strategy_faults={"C": strategy_faults} if selected_faults else {},
    )
    report_incident = {
        "title": normalized["title"],
        "description": normalized["description"],
        "faults": normalized["faults"],
        "rto_seconds": float(normalized["rto_seconds"]),
        "rpo_seconds": float(normalized["rpo_seconds"]),
    }
    return _run_spec(
        spec,
        sandbox_dir=sandbox_dir,
        out_path=out_path,
        rto_seconds=float(normalized["rto_seconds"]),
        rpo_seconds=float(normalized["rpo_seconds"]),
        slow=slow,
        hmac_key=hmac_key,
        advisories_path=advisories_path,
        policy_baseline_path=policy_baseline_path,
        schema_path=schema_path,
        missing_orders_in_old_snapshot=normalized["missing_orders_in_old_snapshot"],
        incident=report_incident,
    )


def _strategy_faults_for(selected_faults: set[str]) -> StrategyFaults:
    return StrategyFaults(
        incompatible_patch="incompatible_patch" in selected_faults,
        vulnerable_restore="vulnerable_restore" in selected_faults,
        drop_recent_confirmed=5 if "missing_transactions" in selected_faults else 0,
        disable_policy_endpoint=(
            "/admin/export" if "policy_disabled" in selected_faults else None
        ),
        manifest_missing="manifest_missing" in selected_faults,
    )


def run_incident_with_planner(
    incident: dict[str, Any],
    *,
    planner: str,
    sandbox_dir: Path = DEFAULT_SANDBOX_DIR,
    out_path: Path | None = None,
    hmac_key: str | None = None,
    advisories_path: Path = ADVISORIES_PATH,
    policy_baseline_path: Path = POLICY_BASELINE_PATH,
    schema_path: Path = REPORT_SCHEMA_PATH,
) -> dict[str, Any]:
    """Execute and judge AI- or rules-proposed plans without changing legacy strategies."""
    if planner not in {"ai", "rules"}:
        raise ValueError("Planner must be 'ai' or 'rules' for planned incident treatment.")
    normalized = validate_incident_spec(incident)
    selected_faults = set(normalized["faults"])
    unknown_faults = selected_faults.difference(FAULT_DESCRIPTIONS)
    if unknown_faults:
        raise ValueError(
            "Invalid incident spec: unknown fault(s): "
            + ", ".join(sorted(unknown_faults))
        )

    key = get_hmac_key(hmac_key)
    layout = seed_sandbox(
        sandbox_dir=sandbox_dir,
        hmac_key=key,
        policy_baseline_path=policy_baseline_path,
        clean=True,
        missing_orders_in_old_snapshot=normalized["missing_orders_in_old_snapshot"],
    )
    simulate_ransomware_incident(layout)
    apply_incident_damage(
        layout,
        normalized["faults"],
        advisories_path=advisories_path,
    )
    observation = build_observation(
        layout,
        hmac_key=key,
        incident_faults=normalized["faults"],
        advisories_path=advisories_path,
        policy_baseline_path=policy_baseline_path,
    )
    thresholds = {
        "rto_seconds": float(normalized["rto_seconds"]),
        "rpo_seconds": float(normalized["rpo_seconds"]),
    }

    if planner == "ai":
        plans, source = plan_with_ai(normalized, observation)
    else:
        plans = validate_plan_candidates(
            build_rule_plans(normalized, observation),
            observation,
        )
        source = "rules"
    if not plans:
        raise RuntimeError("The selected planner produced no valid recovery plans.")

    manifest_missing = "manifest_missing" in selected_faults
    strategy_reports: list[dict[str, Any]] = []
    for index, plan in enumerate(plans, start=1):
        strategy_reports.append(
            execute_plan(
                plan,
                plan_id=f"P{index}",
                source=source,
                layout=layout,
                hmac_key=key,
                rto_seconds=thresholds["rto_seconds"],
                rpo_seconds=thresholds["rpo_seconds"],
                manifest_missing=manifest_missing,
                advisories_path=advisories_path,
                policy_baseline_path=policy_baseline_path,
            )
        )

    repair_rounds = 0
    if not any(item["decision"] == "GO" for item in strategy_reports):
        failed_evidence = [
            {"id": check["id"], "status": check["status"]}
            for item in strategy_reports
            for check in item["checks"]
            if check["status"] != "pass"
        ]
        if planner == "ai":
            revised_plans, revised_source = plan_with_ai(
                normalized,
                observation,
                failed_checks=failed_evidence,
                max_candidates=1,
            )
        else:
            revised_plans = validate_plan_candidates(
                build_rule_plans(normalized, observation, failed_evidence),
                observation,
                max_candidates=1,
            )
            revised_source = "rules"
        if revised_plans:
            strategy_reports.append(
                execute_plan(
                    revised_plans[0],
                    plan_id=f"P{len(strategy_reports) + 1}",
                    source=revised_source,
                    layout=layout,
                    hmac_key=key,
                    rto_seconds=thresholds["rto_seconds"],
                    rpo_seconds=thresholds["rpo_seconds"],
                    manifest_missing=manifest_missing,
                    advisories_path=advisories_path,
                    policy_baseline_path=policy_baseline_path,
                )
            )
            repair_rounds = 1

    report: dict[str, Any] = {
        "scenario": "incident",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "rto_seconds": thresholds["rto_seconds"],
        "rpo_seconds": thresholds["rpo_seconds"],
        "timing_mode": "real",
        "strategies": strategy_reports,
        "recommended": choose_recommended_strategy(strategy_reports),
        "human_approval_required": True,
        "incident": {
            "title": normalized["title"],
            "description": normalized["description"],
            "faults": normalized["faults"],
            **thresholds,
        },
        "repair_rounds": repair_rounds,
    }
    validate_report(report, schema_path=schema_path)
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def default_report_path() -> Path:
    return DEFAULT_REPORTS_DIR / "latest.json"
