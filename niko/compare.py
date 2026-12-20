"""Compare health-only approval with NIKO decisions across the known scenarios."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from niko.config import DEFAULT_SANDBOX_DIR
from niko.ground_truth import GROUND_TRUTH, GroundTruthLabel
from niko.runner import list_scenarios, run_scenario


def _baseline_wrong(decision: str, ground_truth_label: GroundTruthLabel) -> bool:
    if ground_truth_label == "unverifiable":
        return decision == "GO"
    return (decision == "GO") != (ground_truth_label == "safe")


def _niko_wrong(decision: str, ground_truth_label: GroundTruthLabel) -> bool:
    if ground_truth_label == "unverifiable":
        return decision == "GO"
    if ground_truth_label == "safe":
        return decision in ("NO-GO", "RESTRICTED")
    return decision == "GO"


def compare_scenarios(
    *,
    sandbox_dir: Path = DEFAULT_SANDBOX_DIR / "comparison",
    out_path: Path | None = None,
) -> dict[str, Any]:
    """Run each registered scenario and calculate comparison totals from its report."""
    scenarios: list[dict[str, Any]] = []
    strategy_rows: list[dict[str, Any]] = []

    for scenario_name in list_scenarios():
        if scenario_name not in GROUND_TRUTH:
            raise ValueError(f"No ground truth labels defined for scenario '{scenario_name}'")
        report = run_scenario(
            scenario_name,
            sandbox_dir=sandbox_dir / scenario_name,
        )
        rows: list[dict[str, Any]] = []
        for strategy in report["strategies"]:
            strategy_id = strategy["id"]
            truth = GROUND_TRUTH[scenario_name].get(strategy_id)
            if truth is None:
                raise ValueError(
                    f"No ground truth label defined for {scenario_name}/{strategy_id}"
                )
            health = next(
                (check for check in strategy["checks"] if check.get("id") == "service_health"),
                None,
            )
            baseline = "GO" if health and health.get("status") == "pass" else "NO-GO"
            row = {
                "id": strategy_id,
                "baseline": baseline,
                "niko": strategy["decision"],
                "ground_truth_label": truth.label,
                "ground_truth_safe": truth.label == "safe",
                "differs": baseline != strategy["decision"],
            }
            rows.append(row)
            strategy_rows.append(row)
        scenarios.append({"scenario": scenario_name, "strategies": rows})

    totals = {
        "unsafe_approved_by_baseline": sum(
            row["baseline"] == "GO" and row["ground_truth_label"] == "unsafe"
            for row in strategy_rows
        ),
        "blocked_by_niko": sum(
            row["baseline"] == "GO" and row["niko"] != "GO" for row in strategy_rows
        ),
        "uncertain": sum(row["niko"] == "UNCERTAIN" for row in strategy_rows),
        "baseline_wrong": sum(
            _baseline_wrong(row["baseline"], row["ground_truth_label"])
            for row in strategy_rows
        ),
        "niko_wrong": sum(
            _niko_wrong(row["niko"], row["ground_truth_label"]) for row in strategy_rows
        ),
        "false_blocks": sum(
            row["ground_truth_label"] == "safe"
            and row["niko"] in ("NO-GO", "RESTRICTED")
            for row in strategy_rows
        ),
        "unverifiable_cases": sum(
            row["ground_truth_label"] == "unverifiable" for row in strategy_rows
        ),
    }
    comparison: dict[str, Any] = {"scenarios": scenarios, "totals": totals}

    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(comparison, indent=2) + "\n", encoding="utf-8")
    return comparison
