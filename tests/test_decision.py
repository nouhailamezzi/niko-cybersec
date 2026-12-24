"""Unit tests for the pure deterministic decision engine."""

from __future__ import annotations

from niko.constraints import load_constraints
from niko.decision import choose_recommended_strategy, evaluate_strategy_decision

_CONSTRAINTS = load_constraints()
REQUIRED_CHECK_IDS = tuple(
    definition["id"] for definition in _CONSTRAINTS if definition["enabled"]
)
CRITICAL_CHECK_IDS = frozenset(
    definition["id"] for definition in _CONSTRAINTS if definition["critical"]
)


def _all_passing_checks() -> list[dict]:
    return [
        {
            "id": cid,
            "critical": cid in CRITICAL_CHECK_IDS,
            "status": "pass",
            "detail": f"{cid} ok",
            "evidence": {},
        }
        for cid in REQUIRED_CHECK_IDS
    ]


def test_all_pass_is_go() -> None:
    decision, reasons = evaluate_strategy_decision(_all_passing_checks())
    assert decision == "GO"
    assert reasons == ["all checks passed"]


def test_non_critical_fail_is_restricted() -> None:
    checks = _all_passing_checks()
    for chk in checks:
        if chk["id"] == "rto_met":
            chk["status"] = "fail"
    decision, reasons = evaluate_strategy_decision(checks)
    assert decision == "RESTRICTED"
    assert reasons == ["rto_met failed"]


def test_rpo_fail_is_restricted() -> None:
    checks = _all_passing_checks()
    for chk in checks:
        if chk["id"] == "rpo_met":
            chk["status"] = "fail"
    decision, reasons = evaluate_strategy_decision(checks)
    assert decision == "RESTRICTED"
    assert reasons == ["rpo_met failed"]


def test_critical_fail_is_no_go() -> None:
    checks = _all_passing_checks()
    for chk in checks:
        if chk["id"] in ("patch_present", "rto_met"):
            chk["status"] = "fail"
    decision, reasons = evaluate_strategy_decision(checks)
    assert decision == "NO-GO"
    assert reasons == ["patch_present failed"]


def test_critical_failure_or_error_never_returns_go() -> None:
    for status in ("fail", "error"):
        for check_id in CRITICAL_CHECK_IDS:
            checks = _all_passing_checks()
            next(chk for chk in checks if chk["id"] == check_id)["status"] = status
            decision, _ = evaluate_strategy_decision(checks)
            assert decision != "GO", (check_id, status)


def test_missing_required_check_is_uncertain() -> None:
    checks = [c for c in _all_passing_checks() if c["id"] != "manifest_available"]
    decision, reasons = evaluate_strategy_decision(checks)
    assert decision == "UNCERTAIN"
    assert "manifest_available missing" in reasons


def test_error_status_beats_critical_fail_as_uncertain() -> None:
    checks = _all_passing_checks()
    for chk in checks:
        if chk["id"] == "patch_present":
            chk["status"] = "fail"
        if chk["id"] == "manifest_available":
            chk["status"] = "error"
    decision, reasons = evaluate_strategy_decision(checks)
    assert decision == "UNCERTAIN"
    assert reasons == ["manifest_available error"]


def test_unknown_status_treated_as_uncertain() -> None:
    checks = _all_passing_checks()
    checks[0]["status"] = "skipped"
    decision, reasons = evaluate_strategy_decision(checks)
    assert decision == "UNCERTAIN"
    assert f"{checks[0]['id']} error" in reasons


def test_choose_recommended_picks_fastest_go() -> None:
    strategies = [
        {"id": "A", "decision": "NO-GO", "duration_seconds": 0.1},
        {"id": "B", "decision": "GO", "duration_seconds": 2.5},
        {"id": "C", "decision": "GO", "duration_seconds": 1.2},
        {"id": "D", "decision": "RESTRICTED", "duration_seconds": 0.5},
    ]
    assert choose_recommended_strategy(strategies) == "C"


def test_choose_recommended_returns_none_without_go() -> None:
    strategies = [
        {"id": "A", "decision": "NO-GO", "duration_seconds": 0.1},
        {"id": "B", "decision": "RESTRICTED", "duration_seconds": 0.2},
        {"id": "C", "decision": "UNCERTAIN", "duration_seconds": 0.3},
    ]
    assert choose_recommended_strategy(strategies) is None
