from __future__ import annotations

from typing import Any

import pytest

import niko.runner as runner
from niko.rules_planner import build_rule_plans

TEST_HMAC_KEY = "incident-recovery-test-key"
TEST_INCIDENT = {
    "title": "Recovery plan test",
    "description": "A fixed fault is injected into the local recovery sandbox.",
    "faults": [],
    "rto_seconds": 60,
    "rpo_seconds": 300,
}
EXPECTED_DECISIONS = [
    ("vulnerable_restore", "GO", "patch_present"),
    ("missing_transactions", "GO", "transactions_intact"),
    ("policy_disabled", "GO", "policies_conformant"),
    ("incompatible_patch", "GO", "service_health"),
    ("manifest_missing", "UNCERTAIN", "manifest_available"),
]


def _incident(fault: str) -> dict[str, Any]:
    return {**TEST_INCIDENT, "faults": [fault]}


def _incomplete_plan() -> dict[str, Any]:
    return {
        "name": "Restore without repairs",
        "rationale": "This intentionally omits all repair steps.",
        "steps": [
            {
                "action": "restore_snapshot",
                "params": {"snapshot_id": "snapshot_latest"},
            }
        ],
    }


@pytest.mark.parametrize(("fault", "expected", "failed_check"), EXPECTED_DECISIONS)
@pytest.mark.parametrize("planner", ["rules", "ai"])
def test_correct_incident_plan_repairs_faults_or_preserves_uncertainty(
    tmp_path,
    monkeypatch,
    fault: str,
    expected: str,
    failed_check: str,
    planner: str,
) -> None:
    incident = _incident(fault)
    if planner == "ai":
        def fake_plan_with_ai(
            received_incident,
            observation,
            failed_checks=None,
            *,
            max_candidates=3,
        ):
            plans = build_rule_plans(
                received_incident,
                observation,
                failed_checks,
            )
            return plans[:max_candidates], "ai"

        monkeypatch.setattr(runner, "plan_with_ai", fake_plan_with_ai)

    report = runner.run_incident_with_planner(
        incident,
        planner=planner,
        sandbox_dir=tmp_path / f"{planner}-{fault}",
        hmac_key=TEST_HMAC_KEY,
    )

    assert report["strategies"][0]["decision"] == expected
    assert report["strategies"][0]["source"] == planner
    if expected == "GO":
        assert report["recommended"] == "P1"
        assert report["strategies"][0]["checks"]
        assert all(
            check["status"] == "pass"
            for check in report["strategies"][0]["checks"]
            if check["id"] == failed_check
        )
    else:
        assert report["recommended"] is None
        assert report["strategies"][0]["checks"]
        assert any(
            check["id"] == failed_check and check["status"] == "error"
            for check in report["strategies"][0]["checks"]
        )


@pytest.mark.parametrize(("fault", "expected", "failed_check"), EXPECTED_DECISIONS)
@pytest.mark.parametrize("planner", ["rules", "ai"])
def test_incomplete_incident_plans_do_not_pass(
    tmp_path,
    monkeypatch,
    fault: str,
    expected: str,
    failed_check: str,
    planner: str,
) -> None:
    incident = _incident(fault)
    incomplete = _incomplete_plan()
    if planner == "rules":
        monkeypatch.setattr(
            runner,
            "build_rule_plans",
            lambda *args, **kwargs: [incomplete],
        )
    else:
        monkeypatch.setattr(
            runner,
            "plan_with_ai",
            lambda *args, **kwargs: ([incomplete], "ai"),
        )

    report = runner.run_incident_with_planner(
        incident,
        planner=planner,
        sandbox_dir=tmp_path / f"{planner}-{fault}",
        hmac_key=TEST_HMAC_KEY,
    )

    assert report["recommended"] is None
    assert len(report["strategies"]) == 2
    wrong_plan_decision = "UNCERTAIN" if fault == "manifest_missing" else "NO-GO"
    assert all(
        strategy["decision"] == wrong_plan_decision
        for strategy in report["strategies"]
    )
    assert expected == ("UNCERTAIN" if fault == "manifest_missing" else "GO")
    assert any(
        check["id"] == failed_check and check["status"] in {"fail", "error"}
        for check in report["strategies"][0]["checks"]
    )
