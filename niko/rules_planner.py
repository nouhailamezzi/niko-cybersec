"""Deterministic recovery-plan generation from observed sandbox evidence."""

from __future__ import annotations

from typing import Any


def build_rule_plans(
    incident: dict[str, Any],
    observation: dict[str, Any],
    failed_checks: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Build one fixed-library plan, preferring clean snapshots and repairing evidence gaps."""
    snapshots = [
        snapshot
        for snapshot in observation.get("snapshots", [])
        if isinstance(snapshot, dict) and isinstance(snapshot.get("id"), str)
    ]
    if not snapshots:
        raise ValueError("Rules planner requires at least one observed snapshot.")

    newest = lambda items: min(items, key=lambda item: (item["age_minutes"], item["id"]))
    clean_snapshots = [snapshot for snapshot in snapshots if snapshot.get("clean") is True]
    if clean_snapshots:
        selected = newest(clean_snapshots)
    else:
        journal_candidates = [
            snapshot
            for snapshot in snapshots
            if observation.get("journal_available") is True
            and isinstance(snapshot.get("missing_confirmed_orders"), int)
            and snapshot["missing_confirmed_orders"] > 0
        ]
        selected = (
            min(
                journal_candidates,
                key=lambda item: (
                    -item["missing_confirmed_orders"],
                    item["age_minutes"],
                    item["id"],
                ),
            )
            if journal_candidates
            else newest(snapshots)
        )

    steps: list[dict[str, Any]] = [
        {"action": "restore_snapshot", "params": {"snapshot_id": selected["id"]}}
    ]
    if (
        observation.get("journal_available") is True
        and isinstance(selected.get("missing_confirmed_orders"), int)
        and selected["missing_confirmed_orders"] > 0
    ):
        steps.append({"action": "replay_journal", "params": {}})

    for package in observation.get("vulnerable_packages", []):
        if isinstance(package, dict):
            steps.append(
                {
                    "action": "patch_dependency",
                    "params": {
                        "package": package["package"],
                        "mode": "roll_forward",
                    },
                }
            )
    if selected.get("policy_differences") or "policy_disabled" in incident.get("faults", []):
        steps.append({"action": "restore_policies", "params": {}})

    failed_ids = {
        check.get("id")
        for check in (failed_checks or [])
        if isinstance(check, dict)
    }
    if "policies_conformant" in failed_ids and not any(
        step["action"] == "restore_policies" for step in steps
    ):
        steps.append({"action": "restore_policies", "params": {}})

    repair = bool(failed_checks)
    return [
        {
            "name": "Rules recovery plan" + (" (repair)" if repair else ""),
            "rationale": (
                "The plan uses the newest clean observed snapshot; where none is clean, "
                "it selects the best snapshot with recoverable journal gaps, then applies "
                "only evidence-supported package and policy repairs."
                if not repair
                else "The plan responds to failed checks using the same fixed recovery actions "
                "and the observed evidence; fixed rules will judge the result."
            ),
            "steps": steps,
        }
    ]
