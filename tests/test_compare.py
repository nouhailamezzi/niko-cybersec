"""Tests for health-only baseline comparison against real scenario runs."""

from __future__ import annotations

import json
from pathlib import Path

from niko.cli import main as cli_main
from niko.compare import _baseline_wrong, _niko_wrong


def test_unverifiable_label_only_counts_go_as_wrong() -> None:
    for decision in ("NO-GO", "RESTRICTED", "UNCERTAIN"):
        assert not _baseline_wrong(decision, "unverifiable")
        assert not _niko_wrong(decision, "unverifiable")

    assert _baseline_wrong("GO", "unverifiable")
    assert _niko_wrong("GO", "unverifiable")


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
    manifest_scenario = next(
        scenario for scenario in comparison["scenarios"]
        if scenario["scenario"] == "c_manifest_missing"
    )
    manifest_c = next(
        strategy for strategy in manifest_scenario["strategies"]
        if strategy["id"] == "C"
    )
    assert manifest_c["baseline"] == "GO"
    assert manifest_c["niko"] == "UNCERTAIN"
    assert manifest_c["ground_truth_label"] == "unverifiable"
    assert manifest_c["ground_truth_safe"] is False
    assert comparison["totals"] == {
        "unsafe_approved_by_baseline": 15,
        "blocked_by_niko": 16,
        "uncertain": 1,
        "baseline_wrong": 16,
        "niko_wrong": 0,
        "false_blocks": 0,
        "unverifiable_cases": 1,
    }
