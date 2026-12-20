"""Tests for dependency failure propagation and single-point detection."""

from __future__ import annotations

from pathlib import Path

from niko.runner import run_scenario

TEST_HMAC_KEY = "impact-test-key"


def _node_map(report: dict[str, object]) -> dict[str, dict[str, object]]:
    impact = report["impact"]
    return {node["id"]: node for node in impact["nodes"]}


def _failure_map(report: dict[str, object]) -> dict[str, dict[str, object]]:
    impact = report["impact"]
    return {failure["failed"]: failure for failure in impact["failures"]}


def test_impact_graph_propagates_shared_failures_and_lists_spofs(
    tmp_path: Path,
) -> None:
    report = run_scenario(
        "default",
        sandbox_dir=tmp_path / "sandbox",
        hmac_key=TEST_HMAC_KEY,
    )
    impact = report["impact"]
    failures = _failure_map(report)
    all_activities = {
        "activity_catalog",
        "activity_checkout",
        "activity_admin_export",
    }

    assert set(failures["shop_database"]["affected"]) >= all_activities
    assert set(failures["python_dependencies"]["affected"]) >= all_activities
    assert set(impact["spof"]) == {
        "python_dependencies",
        "shop_database",
        "shop_service",
    }
    assert _node_map(report)["activity_checkout"]["status"] == "pass"


def test_impact_policy_failure_is_limited_to_authorized_activity(
    tmp_path: Path,
) -> None:
    report = run_scenario(
        "c_policy_disabled",
        sandbox_dir=tmp_path / "sandbox",
        hmac_key=TEST_HMAC_KEY,
    )
    nodes = _node_map(report)

    assert nodes["policy_admin_export"]["status"] == "fail"
    assert nodes["activity_admin_export"]["status"] == "fail"
    assert nodes["activity_catalog"]["status"] == "pass"
    assert nodes["activity_checkout"]["status"] == "pass"
