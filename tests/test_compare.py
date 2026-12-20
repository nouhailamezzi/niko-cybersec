"""Tests for health-only baseline comparison against real scenario runs."""

from __future__ import annotations

import json
from pathlib import Path

from niko.cli import main as cli_main


def test_compare_cli_runs_all_scenarios_and_derives_totals(tmp_path: Path) -> None:
    out_path = tmp_path / "comparison.json"
    sandbox_dir = tmp_path / "comparison-sandbox"

    assert cli_main(
        [
            "compare",
            "--out",
            str(out_path),
            "--sandbox-dir",
            str(sandbox_dir),
        ]
    ) == 0

    comparison = json.loads(out_path.read_text(encoding="utf-8"))
    assert [scenario["scenario"] for scenario in comparison["scenarios"]] == [
        "default",
        "c_incompatible_patch",
        "c_vulnerable_restore",
        "c_missing_transactions",
        "c_policy_disabled",
        "c_manifest_missing",
    ]
    assert sum(len(s["strategies"]) for s in comparison["scenarios"]) == 18
    assert comparison["totals"] == {
        "unsafe_approved_by_baseline": 15,
        "blocked_by_niko": 16,
        "uncertain": 1,
        "baseline_wrong": 15,
        "niko_wrong": 0,
        "false_blocks": 0,
    }
