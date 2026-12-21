from __future__ import annotations

import copy

import pytest

from niko.incident_spec import validate_incident_spec
from niko.shop.seed import DEFAULT_MISSING_ORDERS_IN_OLD_SNAPSHOT


VALID_INCIDENT = {
    "title": "Orders missing",
    "description": "Recent confirmed orders are absent after recovery.",
    "faults": ["missing_transactions"],
    "rto_seconds": 60,
    "rpo_seconds": 300,
}


def test_incident_spec_accepts_valid_input_and_applies_defaults() -> None:
    incident = validate_incident_spec(VALID_INCIDENT)

    assert incident["faults"] == ["missing_transactions"]
    assert incident["missing_orders_in_old_snapshot"] == DEFAULT_MISSING_ORDERS_IN_OLD_SNAPSHOT
    assert incident["rto_seconds"] == 60
    assert incident["rpo_seconds"] == 300


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("faults", ["unknown_fault"], "unknown_fault"),
        ("rto_seconds", 0, "rto_seconds"),
        ("rpo_seconds", float("inf"), "finite number"),
        ("missing_orders_in_old_snapshot", -1, "missing_orders_in_old_snapshot"),
        ("title", "x" * 81, "title"),
        ("description", "x" * 501, "description"),
    ],
)
def test_incident_spec_rejects_invalid_values(field, value, message) -> None:
    incident = copy.deepcopy(VALID_INCIDENT)
    incident[field] = value

    with pytest.raises(ValueError, match=message):
        validate_incident_spec(incident)
