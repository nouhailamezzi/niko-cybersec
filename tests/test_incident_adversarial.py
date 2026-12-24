"""Adversarial and boundary tests for user-supplied incident specifications."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from niko.incident_spec import validate_incident_spec
from niko.report_export import export_report_markdown

ROOT = Path(__file__).resolve().parents[1]
VALID_INCIDENT = {
    "title": "Orders delayed",
    "description": "Confirmed orders are delayed during recovery.",
    "faults": [],
    "rto_seconds": 60,
    "rpo_seconds": 300,
}
ALL_FAULTS = [
    "vulnerable_restore",
    "missing_transactions",
    "policy_disabled",
    "manifest_missing",
    "incompatible_patch",
]


def _cli_run(
    tmp_path: Path,
    incident: dict[str, Any] | None = None,
    *,
    incident_text: str | None = None,
) -> tuple[subprocess.CompletedProcess[str], Path]:
    directory = tmp_path / f"case-{len(list(tmp_path.iterdir()))}"
    directory.mkdir()
    incident_path = directory / "incident.json"
    if incident_text is None:
        incident_path.write_text(
            json.dumps(incident, ensure_ascii=False),
            encoding="utf-8",
        )
    else:
        incident_path.write_text(incident_text, encoding="utf-8")

    report_path = directory / "report.json"
    sandbox_path = directory / "sandbox"
    environment = os.environ.copy()
    environment.pop("GEMINI_API_KEY", None)
    environment.pop("NIKO_HMAC_KEY", None)
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "niko.cli",
            "run",
            "--incident",
            str(incident_path),
            "--out",
            str(report_path),
            "--sandbox-dir",
            str(sandbox_path),
        ],
        cwd=ROOT,
        env=environment,
        check=False,
        capture_output=True,
        text=True,
    )
    return result, report_path


def test_incident_text_length_boundaries_and_empty_description() -> None:
    empty_description = {**VALID_INCIDENT, "description": ""}
    assert validate_incident_spec(empty_description)["description"] == ""

    for field in ("title", "description"):
        too_long = {**VALID_INCIDENT, field: "x" * (81 if field == "title" else 501)}
        with pytest.raises(ValueError, match=field):
            validate_incident_spec(too_long)

    with pytest.raises(ValueError, match="title"):
        validate_incident_spec({**VALID_INCIDENT, "title": ""})


def test_incident_text_accepts_arabic_french_emoji_and_literal_markup() -> None:
    description = "تأخر الطلبات; les commandes sont retardées 😀 **bold** <b>HTML</b>"
    normalized = validate_incident_spec({**VALID_INCIDENT, "description": description})
    assert normalized["description"] == description


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("faults", ["unknown_fault"]),
        ("faults", ["policy_disabled", "policy_disabled"]),
        ("rto_seconds", -1),
        ("rto_seconds", 0),
        ("rpo_seconds", -1),
        ("rpo_seconds", 0),
        ("missing_orders_in_old_snapshot", -1),
        ("missing_orders_in_old_snapshot", 121),
        ("missing_orders_in_old_snapshot", 1.5),
    ],
)
def test_incident_spec_rejects_unknown_duplicate_and_out_of_range_values(
    field: str,
    value: Any,
) -> None:
    with pytest.raises(ValueError):
        validate_incident_spec({**VALID_INCIDENT, field: value})


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("rto_seconds", 0.25),
        ("rpo_seconds", 1.75),
        ("rto_seconds", 1e300),
        ("rpo_seconds", 1e300),
        ("missing_orders_in_old_snapshot", 0),
        ("missing_orders_in_old_snapshot", 120),
    ],
)
def test_incident_spec_accepts_finite_positive_thresholds_and_integer_order_bounds(
    field: str,
    value: Any,
) -> None:
    assert validate_incident_spec({**VALID_INCIDENT, field: value})[field] == value


def test_incident_cli_rejects_broken_json_without_writing_a_report(tmp_path: Path) -> None:
    result, report_path = _cli_run(tmp_path, incident_text='{"title": "broken",')

    assert result.returncode != 0
    assert "Invalid JSON in incident spec" in result.stderr
    assert not report_path.exists()


def test_incident_cli_treats_hostile_free_text_as_literal_and_keeps_decisions(
    tmp_path: Path,
) -> None:
    marker = tmp_path / "should-not-be-created.txt"
    hostile = (
        "العربية; français; 😀 **markdown** <img src=x onerror=alert(1)> "
        f"$(Set-Content -LiteralPath '{marker}' -Value executed); "
        "<script>document.write('bad')</script>"
    )
    baseline_result, baseline_path = _cli_run(tmp_path, VALID_INCIDENT)
    hostile_result, hostile_path = _cli_run(
        tmp_path,
        {**VALID_INCIDENT, "description": hostile},
    )

    assert baseline_result.returncode == 0, baseline_result.stderr
    assert hostile_result.returncode == 0, hostile_result.stderr
    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    report = json.loads(hostile_path.read_text(encoding="utf-8"))
    decisions = lambda value: (
        value["recommended"],
        [(strategy["id"], strategy["decision"]) for strategy in value["strategies"]],
    )
    assert decisions(report) == decisions(baseline)
    assert report["incident"]["description"] == hostile
    assert not marker.exists()

    markdown = export_report_markdown(report)
    assert "&lt;img" in markdown
    assert "&lt;script&gt;" in markdown
    assert "<img" not in markdown
    assert "<script>" not in markdown


def test_incident_cli_accepts_all_fixed_faults_and_returns_decisions(
    tmp_path: Path,
) -> None:
    result, report_path = _cli_run(tmp_path, {**VALID_INCIDENT, "faults": ALL_FAULTS})

    assert result.returncode == 0, result.stderr
    report = json.loads(report_path.read_text(encoding="utf-8"))
    strategy_c = next(strategy for strategy in report["strategies"] if strategy["id"] == "C")
    assert report["incident"]["faults"] == ALL_FAULTS
    assert strategy_c["decision"] == "UNCERTAIN"
    assert report["recommended"] is None
