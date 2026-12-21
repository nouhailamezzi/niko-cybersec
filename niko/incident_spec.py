"""Validation and fixed-list options for user-provided incident specifications."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from niko.config import INCIDENT_SPEC_SCHEMA_PATH
from niko.shop.seed import DEFAULT_MISSING_ORDERS_IN_OLD_SNAPSHOT

FAULT_DESCRIPTIONS = {
    "vulnerable_restore": "Keep the vulnerable dependency in strategy C's restored lockfile.",
    "missing_transactions": "Drop five recent confirmed orders during strategy C journal replay.",
    "policy_disabled": "Disable the /admin/export access policy in strategy C.",
    "manifest_missing": "Make the trusted manifest unavailable for verification.",
    "incompatible_patch": "Make the patched dependency fail the service health check.",
}

SCENARIO_EXAMPLES: dict[str, dict[str, Any]] = {
    "default": {
        "title": "Default recovery",
        "description": "Evaluate the default recovery path without injected faults.",
        "faults": [],
    },
    "c_incompatible_patch": {
        "title": "Incompatible dependency patch",
        "description": "The fixed dependency version breaks service health.",
        "faults": ["incompatible_patch"],
    },
    "c_vulnerable_restore": {
        "title": "Vulnerable dependency restored",
        "description": "Recovery leaves the vulnerable dependency version in place.",
        "faults": ["vulnerable_restore"],
    },
    "c_missing_transactions": {
        "title": "Recent transactions missing",
        "description": "Journal replay drops recent confirmed orders.",
        "faults": ["missing_transactions"],
    },
    "c_policy_disabled": {
        "title": "Admin policy disabled",
        "description": "Recovery leaves the admin export access policy disabled.",
        "faults": ["policy_disabled"],
    },
    "c_manifest_missing": {
        "title": "Trusted manifest missing",
        "description": "The trusted manifest is unavailable during verification.",
        "faults": ["manifest_missing"],
    },
}


def validate_incident_spec(
    value: Any,
    *,
    schema_path: Path = INCIDENT_SPEC_SCHEMA_PATH,
) -> dict[str, Any]:
    """Validate an incident object and apply documented numeric defaults."""
    if not isinstance(value, dict):
        raise ValueError("Invalid incident spec: the JSON root must be an object.")

    normalized = dict(value)
    normalized.setdefault("missing_orders_in_old_snapshot", DEFAULT_MISSING_ORDERS_IN_OLD_SNAPSHOT)

    for field in ("rto_seconds", "rpo_seconds"):
        field_value = normalized.get(field)
        if isinstance(field_value, (int, float)) and not math.isfinite(field_value):
            raise ValueError(f"Invalid incident spec: {field} must be a finite number.")

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    errors = sorted(
        validator.iter_errors(normalized),
        key=lambda error: (tuple(str(part) for part in error.path), error.message),
    )
    if errors:
        messages = [
            f"{'.'.join(str(part) for part in error.path) or '<root>'}: {error.message}"
            for error in errors
        ]
        raise ValueError("Invalid incident spec: " + "; ".join(messages))
    return normalized


def load_incident_spec(path: Path) -> dict[str, Any]:
    """Read, validate, and normalize an incident JSON file."""
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"Cannot read incident spec '{path}': {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in incident spec '{path}': {exc}") from exc
    return validate_incident_spec(value)
