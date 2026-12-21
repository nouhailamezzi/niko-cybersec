"""Execute validated recovery plans in isolated sandbox workspaces."""

from __future__ import annotations

import shutil
import time
from pathlib import Path
from typing import Any

from niko.actions import ActionContext, execute_action
from niko.checks import run_all_checks
from niko.config import ADVISORIES_PATH, POLICY_BASELINE_PATH, ensure_within_dir
from niko.constraints import load_constraints
from niko.decision import evaluate_strategy_decision
from niko.shop.seed import SandboxLayout
from niko.strategies import (
    StrategyExecution,
    StrategyFaults,
    _disable_policy,
    _load_fixed_version,
    inject_incompatible_patch_fault,
)


def execute_plan(
    plan: dict[str, Any],
    *,
    plan_id: str,
    source: str,
    layout: SandboxLayout,
    hmac_key: str,
    rto_seconds: float,
    rpo_seconds: float,
    faults: StrategyFaults,
    advisories_path: Path = ADVISORIES_PATH,
    policy_baseline_path: Path = POLICY_BASELINE_PATH,
) -> dict[str, Any]:
    """Run each safe step, record failures, and judge the resulting workspace."""
    plan_root = ensure_within_dir(layout.runs_dir / "plans", layout.root)
    plan_root.mkdir(parents=True, exist_ok=True)
    workspace = ensure_within_dir(plan_root / plan_id, layout.root)
    if workspace.exists():
        shutil.rmtree(workspace)
    workspace.mkdir(parents=True, exist_ok=True)
    db_path = ensure_within_dir(workspace / "shop.db", layout.root)
    lockfile_path = ensure_within_dir(workspace / "requirements.lock", layout.root)
    context = ActionContext(
        layout=layout,
        workspace_dir=workspace,
        db_path=db_path,
        lockfile_path=lockfile_path,
        advisories_path=advisories_path,
        policy_baseline_path=policy_baseline_path,
        faults=faults,
    )

    step_log: list[dict[str, Any]] = []
    started = time.perf_counter()
    for step in plan["steps"]:
        step_started = time.perf_counter()
        try:
            result = execute_action(step["action"], step["params"], context)
        except Exception as exc:
            message = str(exc).replace(str(layout.root), "<sandbox>")
            result = f"failed: {type(exc).__name__}: {message}"
        step_log.append(
            {
                "action": step["action"],
                "result": result,
                "seconds": round(time.perf_counter() - step_started, 6),
            }
        )

    if faults.disable_policy_endpoint and db_path.is_file():
        _disable_policy(db_path, faults.disable_policy_endpoint)
    if faults.incompatible_patch:
        fixed_version = _load_fixed_version(advisories_path)
        inject_incompatible_patch_fault(layout.root, workspace, fixed_version)

    duration_seconds = round(time.perf_counter() - started, 6)
    manifest_path = (
        ensure_within_dir(workspace / "missing_manifest.json", layout.root)
        if faults.manifest_missing
        else ensure_within_dir(layout.manifest_path, layout.root)
    )
    execution = StrategyExecution(
        id=plan_id,
        name=plan["name"],
        workspace_dir=workspace,
        db_path=db_path,
        lockfile_path=lockfile_path,
        manifest_path=manifest_path,
        duration_seconds=duration_seconds,
    )
    constraints = load_constraints()
    checks, metrics = run_all_checks(
        execution,
        hmac_key=hmac_key,
        rto_seconds=rto_seconds,
        rpo_seconds=rpo_seconds,
        advisories_path=advisories_path,
        policy_baseline_path=policy_baseline_path,
        constraints=constraints,
    )
    decision, reasons = evaluate_strategy_decision(
        checks,
        constraint_definitions=constraints,
    )
    return {
        "id": plan_id,
        "name": plan["name"],
        "duration_seconds": duration_seconds,
        "checks": checks,
        "metrics": metrics,
        "decision": decision,
        "reasons": reasons,
        "source": source,
        "rationale": plan["rationale"],
        "steps": plan["steps"],
        "step_log": step_log,
    }
