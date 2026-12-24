"""Tests for Markdown decision report exports."""

from __future__ import annotations

import json
from pathlib import Path

from niko.report_export import export_report_markdown

ROOT = Path(__file__).resolve().parents[1]


def test_markdown_export_includes_decisions_and_available_analysis_sections() -> None:
    report = json.loads((ROOT / "fixtures" / "default.json").read_text(encoding="utf-8"))

    markdown = export_report_markdown(report)

    assert "# NIKO Recovery Decision Report" in markdown
    assert "## Strategy decisions" in markdown
    assert "### C · Verified recovery" in markdown
    assert "## Restore points" in markdown
    assert "## Version options" in markdown
    assert "## SBOM" in markdown
    assert "## Impact analysis" in markdown


def test_markdown_table_cells_escape_pipe_and_newline() -> None:
    markdown = export_report_markdown(
        {
            "strategies": [
                {
                    "id": "A",
                    "name": "Example",
                    "checks": [
                        {
                            "id": "service_health",
                            "critical": True,
                            "status": "pass",
                            "detail": "first | second\nthird",
                        }
                    ],
                    "metrics": {},
                }
            ]
        }
    )

    assert "first \\| second third" in markdown


def test_markdown_export_includes_incident_labels_and_selected_faults() -> None:
    markdown = export_report_markdown(
        {
            "scenario": "incident",
            "incident": {
                "title": "Orders missing",
                "description": "Recent orders are absent.",
                "faults": ["missing_transactions"],
            },
            "strategies": [],
        }
    )

    assert "## Incident input" in markdown
    assert "- Title: Orders missing" in markdown
    assert "- Description: Recent orders are absent\\." in markdown
    assert "- Faults: missing_transactions" in markdown


def test_incident_labels_are_rendered_as_literal_text() -> None:
    markdown = export_report_markdown(
        {
            "incident": {
                "title": "# <b>Incident</b>",
                "description": "[text](https://example.invalid)",
                "faults": [],
            },
            "strategies": [],
        }
    )

    assert "- Title: \\# &lt;b&gt;Incident&lt;/b&gt;" in markdown
    assert "- Description: \\[text\\]\\(https://example\\.invalid\\)" in markdown


def test_markdown_export_includes_plan_source_rationale_and_step_log() -> None:
    markdown = export_report_markdown(
        {
            "strategies": [
                {
                    "id": "P1",
                    "name": "Rules recovery plan",
                    "decision": "GO",
                    "duration_seconds": 0.4,
                    "checks": [],
                    "metrics": {},
                    "reasons": [],
                    "source": "rules",
                    "rationale": "Restore an observed clean snapshot.",
                    "steps": [
                        {
                            "action": "restore_snapshot",
                            "params": {"snapshot_id": "snapshot_latest"},
                        }
                    ],
                    "step_log": [
                        {
                            "action": "restore_snapshot",
                            "result": "Restored snapshot_latest",
                            "seconds": 0.1,
                        }
                    ],
                }
            ]
        }
    )

    assert "- Planner source: rules" in markdown
    assert "- Rationale: Restore an observed clean snapshot\\." in markdown
    assert "| 1 | restore_snapshot |" in markdown
    assert "Restored snapshot_latest" in markdown
