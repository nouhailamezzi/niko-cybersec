"""Tests for file-backed check definitions and rollback-plan reporting."""

from __future__ import annotations

from pathlib import Path

from niko.checks import run_all_checks
from niko.constraints import build_rollback_plan, load_constraints
from niko.decision import evaluate_strategy_decision
from niko.shop.seed import seed_sandbox
from niko.strategies import StrategyExecution

TEST_HMAC_KEY = "constraints-test-hmac-key"


def test_default_constraints_preserve_existing_check_definitions() -> None:
    definitions = load_constraints()
    assert [(item["id"], item["critical"], item["enabled"]) for item in definitions] == [
        ("service_health", True, True),
        ("patch_present", True, True),
        ("transactions_intact", True, True),
        ("policies_conformant", True, True),
        ("manifest_available", True, True),
        ("rto_met", False, True),
        ("rpo_met", False, True),
    ]


def test_checks_and_decisions_follow_configured_enabled_and_critical_values(
    tmp_path: Path,
) -> None:
    layout = seed_sandbox(sandbox_dir=tmp_path / "sandbox", hmac_key=TEST_HMAC_KEY)
    execution = StrategyExecution(
        id="test",
        name="Constraint test",
        workspace_dir=layout.live_dir,
        db_path=layout.live_db,
        lockfile_path=layout.live_lockfile,
        manifest_path=layout.manifest_path,
        duration_seconds=61.0,
    )
    definitions = load_constraints()
    for definition in definitions:
        if definition["id"] == "rto_met":
            definition["critical"] = True
        if definition["id"] == "rpo_met":
            definition["enabled"] = False

    checks, _ = run_all_checks(
        execution,
        hmac_key=TEST_HMAC_KEY,
        rto_seconds=60.0,
        rpo_seconds=300.0,
        constraints=definitions,
    )
    by_id = {check["id"]: check for check in checks}
    assert "rpo_met" not in by_id
    assert by_id["rto_met"]["critical"] is True
    assert by_id["rto_met"]["status"] == "fail"
    assert evaluate_strategy_decision(
        checks,
        constraint_definitions=definitions,
    )[0] == "NO-GO"


def test_rollback_plan_is_only_created_for_a_recommendation() -> None:
    assert build_rollback_plan(None) is None
    plan = build_rollback_plan("C")
    assert plan is not None
    assert plan["for"] == "C"
    assert plan["steps"]
