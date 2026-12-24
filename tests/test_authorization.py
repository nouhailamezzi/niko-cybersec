"""Tests for endpoint-role authorization matrix reporting."""

from __future__ import annotations

from pathlib import Path

from niko.runner import run_scenario
from niko.shop.seed import seed_sandbox
from niko.strategies import StrategyExecution
from niko.authorization import build_authorization_tests

ROOT = Path(__file__).resolve().parents[1]
TEST_HMAC_KEY = "authorization-test-key"


def test_authorization_matrix_calls_every_protected_endpoint_for_every_role(
    tmp_path: Path,
) -> None:
    layout = seed_sandbox(tmp_path / "sandbox", hmac_key=TEST_HMAC_KEY)
    execution = StrategyExecution(
        id="test",
        name="Authorization test",
        workspace_dir=layout.live_dir,
        db_path=layout.live_db,
        lockfile_path=layout.live_lockfile,
        manifest_path=layout.manifest_path,
        duration_seconds=0.0,
    )

    result = build_authorization_tests(execution)

    assert result["summary"] == {"total": 20, "passed": 20, "failed": 0}
    assert {item["role"] for item in result["items"]} == {
        "guest",
        "customer",
        "operator",
        "admin",
    }
    assert {item["endpoint"] for item in result["items"]} == {
        "GET /orders",
        "GET /orders/{order_id}",
        "POST /orders",
        "GET /admin/export",
        "GET /admin/policies",
    }


def test_authorization_failure_is_informational_and_does_not_change_decision(
    tmp_path: Path,
) -> None:
    report = run_scenario(
        "c_policy_disabled",
        sandbox_dir=tmp_path / "sandbox",
        hmac_key=TEST_HMAC_KEY,
    )
    unauthorized_admin = next(
        item
        for item in report["authorization_tests"]["items"]
        if item["endpoint"] == "GET /admin/export" and item["role"] == "admin"
    )

    assert unauthorized_admin == {
        "endpoint": "GET /admin/export",
        "role": "admin",
        "expected_status": 200,
        "actual_status": 403,
        "status": "fail",
    }
    assert report["authorization_tests"]["summary"] == {
        "total": 20,
        "passed": 19,
        "failed": 1,
    }
    strategy_c = next(strategy for strategy in report["strategies"] if strategy["id"] == "C")
    assert strategy_c["decision"] == "NO-GO"
    assert report["recommended"] is None
