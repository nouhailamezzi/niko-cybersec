"""Tests for derived business-service recovery availability."""

from __future__ import annotations

from pathlib import Path

from niko.runner import run_scenario

TEST_HMAC_KEY = "continuity-test-key"


def _services_for(report: dict[str, object], strategy_id: str) -> dict[str, dict[str, object]]:
    strategy = next(
        item for item in report["continuity"]["strategies"]
        if item["strategy"] == strategy_id
    )
    return {service["service"]: service for service in strategy["services"]}


def test_default_continuity_derives_all_three_reopen_levels(tmp_path: Path) -> None:
    report = run_scenario(
        "default",
        sandbox_dir=tmp_path / "sandbox",
        hmac_key=TEST_HMAC_KEY,
    )
    strategy_a = _services_for(report, "A")
    strategy_b = _services_for(report, "B")
    strategy_c = _services_for(report, "C")

    assert all(service["status"] == "not_at_all" for service in strategy_a.values())
    assert strategy_b["catalog"]["status"] == "degraded"
    assert strategy_b["checkout"]["status"] == "not_at_all"
    assert strategy_b["admin_export"]["status"] == "not_at_all"
    assert all(service["status"] == "fully" for service in strategy_c.values())
    assert report["continuity"]["source"] == "dashboard/services.json"


def test_continuity_resolves_policy_failure_per_endpoint(tmp_path: Path) -> None:
    report = run_scenario(
        "c_policy_disabled",
        sandbox_dir=tmp_path / "sandbox",
        hmac_key=TEST_HMAC_KEY,
    )
    strategy_c = _services_for(report, "C")

    assert strategy_c["catalog"]["status"] == "fully"
    assert strategy_c["checkout"]["status"] == "fully"
    assert strategy_c["admin_export"]["status"] == "not_at_all"
    assert "policies_conformant" in strategy_c["admin_export"]["failed_checks"]
