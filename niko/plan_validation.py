"""Strict validation for recovery plans and observation-bound action parameters."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from niko.config import PLAN_SCHEMA_PATH


def validate_plan(
    plan: Any,
    observation: dict[str, Any],
    *,
    schema_path: Path = PLAN_SCHEMA_PATH,
) -> dict[str, Any]:
    """Validate a plan's shape and ensure references exist in the observation."""
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    errors = sorted(
        Draft202012Validator(schema).iter_errors(plan),
        key=lambda error: (
            tuple(str(part) for part in error.path),
            error.message,
        ),
    )
    if errors:
        messages = [
            (
                f"{'.'.join(str(part) for part in error.path) or '<root>'}: "
                f"must contain at most {error.validator_value} items"
                if error.validator == "maxItems"
                else f"{'.'.join(str(part) for part in error.path) or '<root>'}: "
                f"{error.message}"
            )
            for error in errors
        ]
        raise ValueError("Invalid recovery plan: " + "; ".join(messages))

    snapshot_ids = {
        str(snapshot.get("id"))
        for snapshot in observation.get("snapshots", [])
        if isinstance(snapshot, dict) and snapshot.get("id") is not None
    }
    packages = {
        str(package).strip().lower()
        for package in observation.get("packages_in_lockfile", [])
    }
    for index, step in enumerate(plan["steps"]):
        params = step["params"]
        if step["action"] == "restore_snapshot":
            snapshot_id = params["snapshot_id"]
            if snapshot_id not in snapshot_ids:
                raise ValueError(
                    f"Invalid recovery plan: steps[{index}].params.snapshot_id "
                    f"'{snapshot_id}' is not in the observation."
                )
        elif step["action"] == "replay_journal":
            if observation.get("journal_available") is not True:
                raise ValueError(
                    f"Invalid recovery plan: steps[{index}] requests journal replay, "
                    "but the journal is unavailable."
                )
        elif step["action"] == "patch_dependency":
            package = params["package"].strip().lower()
            if package not in packages:
                raise ValueError(
                    f"Invalid recovery plan: steps[{index}].params.package "
                    f"'{params['package']}' is not in a sandbox lockfile."
                )
    return plan


def validate_plan_candidates(
    value: Any,
    observation: dict[str, Any],
    *,
    max_candidates: int = 3,
    schema_path: Path = PLAN_SCHEMA_PATH,
) -> list[dict[str, Any]]:
    """Validate a bounded candidate list."""
    if not isinstance(value, list) or not value:
        raise ValueError("Invalid recovery plans: expected a non-empty JSON list.")
    if len(value) > max_candidates:
        raise ValueError(f"Invalid recovery plans: at most {max_candidates} candidates are allowed.")
    return [
        validate_plan(plan, observation, schema_path=schema_path)
        for plan in value
    ]
