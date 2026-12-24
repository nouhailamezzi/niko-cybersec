"""Deterministic recovery decision engine (no AI)."""

from __future__ import annotations

from typing import Any

from niko.constraints import enabled_check_ids, load_constraints


def evaluate_strategy_decision(
    checks: list[dict[str, Any]],
    required_check_ids: tuple[str, ...] | None = None,
    *,
    constraint_definitions: list[dict[str, Any]] | None = None,
) -> tuple[str, list[str]]:
    """Apply SPEC decision rules to a list of check dicts.

    Rules (in exact precedence order):
    1. any required check missing or status "error" => UNCERTAIN
    2. else any critical check "fail" => NO-GO
    3. else any non-critical "fail" => RESTRICTED
    4. else GO
    """
    definitions = constraint_definitions if constraint_definitions is not None else load_constraints()
    active_required_ids = (
        required_check_ids
        if required_check_ids is not None
        else enabled_check_ids(definitions)
    )
    critical_check_ids = {
        definition["id"] for definition in definitions if definition["critical"]
    }
    by_id: dict[str, dict[str, Any]] = {}
    for chk in checks:
        check_id = str(chk.get("id", ""))
        if check_id:
            by_id[check_id] = chk

    missing_ids = [cid for cid in active_required_ids if cid not in by_id]
    error_ids = [
        str(chk["id"])
        for chk in checks
        if str(chk.get("status", "")) not in ("pass", "fail")
    ]

    if missing_ids or error_ids:
        reasons = [f"{cid} missing" for cid in missing_ids] + [
            f"{cid} error" for cid in error_ids
        ]
        return "UNCERTAIN", reasons

    critical_failed: list[str] = []
    non_critical_failed: list[str] = []
    for chk in checks:
        cid = str(chk["id"])
        status = str(chk["status"])
        is_critical = bool(chk.get("critical", cid in critical_check_ids))
        if status == "fail":
            if is_critical:
                critical_failed.append(cid)
            else:
                non_critical_failed.append(cid)

    if critical_failed:
        return "NO-GO", [f"{cid} failed" for cid in critical_failed]

    if non_critical_failed:
        return "RESTRICTED", [f"{cid} failed" for cid in non_critical_failed]

    return "GO", ["all checks passed"]


def choose_recommended_strategy(strategies: list[dict[str, Any]]) -> str | None:
    """Return the ID of the fastest GO strategy, or None if none is GO."""
    go_strategies = [s for s in strategies if s.get("decision") == "GO"]
    if not go_strategies:
        return None
    fastest = min(
        go_strategies,
        key=lambda s: (float(s.get("duration_seconds", float("inf"))), str(s.get("id", ""))),
    )
    return str(fastest["id"])
