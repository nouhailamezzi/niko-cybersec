"""Tests for recovery runbook generation from NIKO reports."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from streamlit.testing.v1 import AppTest

from niko import runbook as runbook_module
from niko.runbook import generate_runbook

ROOT = Path(__file__).resolve().parents[1]


def _report_from_cli(tmp_path: Path, scenario: str) -> dict:
    report_path = tmp_path / scenario / "report.json"
    sandbox_path = tmp_path / scenario / "sandbox"
    environment = os.environ.copy()
    environment.pop("NIKO_HMAC_KEY", None)
    environment.pop("GEMINI_API_KEY", None)
    subprocess.run(
        [
            sys.executable,
            "-m",
            "niko.cli",
            "run",
            "--scenario",
            scenario,
            "--out",
            str(report_path),
            "--sandbox-dir",
            str(sandbox_path),
        ],
        cwd=ROOT,
        env=environment,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(report_path.read_text(encoding="utf-8"))


def test_default_cli_report_generates_recommended_recovery_steps(tmp_path: Path) -> None:
    report = _report_from_cli(tmp_path, "default")

    markdown = generate_runbook(report)

    assert report["recommended"] == "C"
    assert "**Recommended strategy:** C — Verified recovery" in markdown
    assert "Restore the snapshot designated by this strategy" in markdown
    assert "Replay the transaction journal" in markdown
    assert "Apply the reported vulnerable-lib version" in markdown
    assert "Restore the baseline access policies" in markdown
    assert "Obtain explicit human approval" in markdown
    assert markdown.index("Restore the snapshot") < markdown.index("Replay the transaction journal")
    assert markdown.index("Replay the transaction journal") < markdown.index("Apply the reported")
    assert markdown.index("Apply the reported") < markdown.index("Restore the baseline access policies")


def test_missing_manifest_cli_report_does_not_approve_recovery(tmp_path: Path) -> None:
    report = _report_from_cli(tmp_path, "c_manifest_missing")

    markdown = generate_runbook(report)

    strategy_c = next(strategy for strategy in report["strategies"] if strategy["id"] == "C")
    assert report["recommended"] is None
    assert strategy_c["decision"] == "UNCERTAIN"
    assert "**No recovery is approved by this report.**" in markdown
    assert "manifest_available error" in markdown
    assert "Trusted manifest not found" in markdown
    assert "### Ordered recovery steps" not in markdown


def test_legacy_fixture_without_optional_sections_renders_cleanly() -> None:
    fixture_path = ROOT / "fixtures" / "restricted_rto.json"
    report = json.loads(fixture_path.read_text(encoding="utf-8"))

    markdown = generate_runbook(report)

    assert "## Strategy decisions" in markdown
    assert "## Not verified / limits" in markdown
    assert "## Rollback plan" not in markdown
    assert "## Business continuity" not in markdown
    assert "## Restore points" not in markdown
    assert "## Version options" not in markdown
    assert "## SBOM findings" not in markdown


def test_markdown_table_cells_escape_pipes_and_line_breaks() -> None:
    markdown = generate_runbook(
        {
            "scenario": "demo | shop\ncontinued",
            "strategies": [
                {
                    "id": "A",
                    "name": "Restore",
                    "decision": "NO-GO",
                    "reasons": ["first | reason\nsecond line"],
                }
            ],
            "recommended": None,
            "human_approval_required": True,
        }
    )

    assert "demo \\| shop continued" in markdown
    assert "first \\| reason second line" in markdown


def test_runbook_includes_incident_labels_and_selected_faults() -> None:
    markdown = generate_runbook(
        {
            "scenario": "incident",
            "incident": {
                "title": "Orders missing",
                "description": "Recent orders are absent.",
                "faults": ["missing_transactions"],
            },
            "strategies": [],
            "recommended": None,
        }
    )

    assert "### Incident input" in markdown
    assert "- Title: Orders missing" in markdown
    assert "- Description: Recent orders are absent\\." in markdown
    assert "- Faults: missing_transactions" in markdown


def test_runbook_renders_incident_labels_as_literal_text() -> None:
    markdown = generate_runbook(
        {
            "incident": {
                "title": "# <b>Incident</b>",
                "description": "[text](https://example.invalid)",
                "faults": [],
            },
            "strategies": [],
            "recommended": None,
        }
    )

    assert "- Title: \\# &lt;b&gt;Incident&lt;/b&gt;" in markdown
    assert "- Description: \\[text\\]\\(https://example\\.invalid\\)" in markdown


def test_runbook_includes_plan_source_rationale_and_timed_steps() -> None:
    markdown = generate_runbook(
        {
            "strategies": [
                {
                    "id": "P1",
                    "name": "Rules recovery plan",
                    "decision": "GO",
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
            ],
            "recommended": "P1",
        }
    )

    assert "## Proposed recovery plans" in markdown
    assert "- Source: rules" in markdown
    assert "- Rationale: Restore an observed clean snapshot\\." in markdown
    assert "`restore_snapshot`" in markdown
    assert "Restored snapshot_latest" in markdown
    assert "0.1 seconds" in markdown


def test_dashboard_exposes_recovery_runbook_download() -> None:
    app = AppTest.from_file(str(ROOT / "dashboard" / "app.py"), default_timeout=30)
    app.run()
    next(
        item
        for item in app.checkbox
        if item.label == "Open existing fixed-strategy dashboard"
    ).check().run()

    assert not app.exception
    download_labels = [button.label for button in app.get("download_button")]
    assert "Download decision report" in download_labels
    assert "Download recovery runbook" in download_labels


def _dashboard_with_report(monkeypatch, report: dict) -> tuple[AppTest, list[dict], list[str]]:
    report_path = ROOT / "reports" / "latest.json"
    original_read_text = Path.read_text
    report_json = json.dumps(report)

    def read_report(path, *args, **kwargs):
        if path == report_path:
            return report_json
        return original_read_text(path, *args, **kwargs)

    generated_reports = []
    generated_markdown = []
    original_generate_runbook = runbook_module.generate_runbook

    def capture_runbook(loaded_report):
        generated_reports.append(loaded_report)
        markdown = original_generate_runbook(loaded_report)
        generated_markdown.append(markdown)
        return markdown

    monkeypatch.setattr(Path, "read_text", read_report)
    monkeypatch.setattr(runbook_module, "generate_runbook", capture_runbook)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    app = AppTest.from_file(str(ROOT / "dashboard" / "app.py"), default_timeout=30)
    app.run()
    next(
        item
        for item in app.checkbox
        if item.label == "Open existing fixed-strategy dashboard"
    ).check().run()
    return app, generated_reports, generated_markdown


def test_dashboard_runbook_download_handles_report_without_optional_sections(
    monkeypatch, tmp_path: Path
) -> None:
    report = _report_from_cli(tmp_path, "default")
    optional_sections = {
        "rollback_plan",
        "continuity",
        "restore_points",
        "version_options",
        "sbom",
        "impact",
    }
    for section in optional_sections:
        report.pop(section, None)

    app, generated_reports, generated_markdown = _dashboard_with_report(
        monkeypatch, report
    )

    assert not app.exception
    assert generated_reports == [report]
    assert "Download recovery runbook" in [
        button.label for button in app.get("download_button")
    ]
    assert len(generated_markdown) == 1
    assert "**Recommended strategy:** C — Verified recovery" in generated_markdown[0]
    assert "### Ordered recovery steps" in generated_markdown[0]
    assert "## Restore points" not in generated_markdown[0]
    assert "## Business continuity" not in generated_markdown[0]


def test_dashboard_runbook_download_handles_uncertain_report(
    monkeypatch, tmp_path: Path
) -> None:
    report = _report_from_cli(tmp_path, "c_manifest_missing")
    strategy_c = next(strategy for strategy in report["strategies"] if strategy["id"] == "C")

    app, generated_reports, generated_markdown = _dashboard_with_report(
        monkeypatch, report
    )

    assert report["recommended"] is None
    assert strategy_c["decision"] == "UNCERTAIN"
    assert not app.exception
    assert generated_reports == [report]
    assert "Download recovery runbook" in [
        button.label for button in app.get("download_button")
    ]
    assert len(generated_markdown) == 1
    assert "**No recovery is approved by this report.**" in generated_markdown[0]
    assert "### Ordered recovery steps" not in generated_markdown[0]
    assert "manifest_available error" in generated_markdown[0]
