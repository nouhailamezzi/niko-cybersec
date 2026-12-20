"""Load check definitions and assemble optional constraint/rollback report sections."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from niko.config import CONSTRAINTS_PATH, REPO_ROOT


def load_constraints(path: Path = CONSTRAINTS_PATH) -> list[dict[str, Any]]:
    definitions = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(definitions, list) or not definitions:
        raise ValueError("Constraints configuration must be a non-empty JSON list")

    seen: set[str] = set()
    normalized: list[dict[str, Any]] = []
    for definition in definitions:
        if (
            not isinstance(definition, dict)
            or set(definition) != {"id", "critical", "enabled"}
            or not isinstance(definition.get("id"), str)
            or not definition["id"].strip()
            or type(definition.get("critical")) is not bool
            or type(definition.get("enabled")) is not bool
        ):
            raise ValueError("Each constraint must contain id, critical, and enabled values")
        check_id = definition["id"].strip()
        if check_id in seen:
            raise ValueError(f"Duplicate check constraint: {check_id}")
        seen.add(check_id)
        normalized.append(
            {
                "id": check_id,
                "critical": definition["critical"],
                "enabled": definition["enabled"],
            }
        )
    if not any(definition["enabled"] for definition in normalized):
        raise ValueError("At least one check must be enabled")
    return normalized


def enabled_check_ids(definitions: list[dict[str, Any]]) -> tuple[str, ...]:
    return tuple(definition["id"] for definition in definitions if definition["enabled"])


def constraints_report(
    definitions: list[dict[str, Any]],
    path: Path = CONSTRAINTS_PATH,
) -> dict[str, Any]:
    try:
        source = str(path.resolve().relative_to(REPO_ROOT))
    except ValueError:
        source = str(path)
    return {
        "source": source.replace("\\", "/"),
        "items": [dict(definition) for definition in definitions],
    }


def build_rollback_plan(recommended: str | None) -> dict[str, Any] | None:
    if recommended is None:
        return None
    return {
        "for": recommended,
        "steps": [
            "Pause the recovered shop and preserve the current report.",
            "Restore the prior verified snapshot with its matching lockfile and policies.",
            "Replay only the trusted transaction journal when required.",
            "Rerun configured checks and obtain human approval before reopening.",
        ],
    }
