"""End-to-end scenario, CLI, and JSON schema validation tests."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from niko import strategies
from niko.cli import main as cli_main
from niko.incident_spec import SCENARIO_EXAMPLES
from niko.runner import list_scenarios, run_incident, run_scenario
from niko.schema_validation import validate_report

TEST_HMAC_KEY = "scenario-test-hmac-key"


def _strategy_map(report: dict) -> dict[str, dict]:
    return {s["id"]: s for s in report["strategies"]}


def _check_map(strategy: dict) -> dict[str, dict]:
    return {c["id"]: c for c in strategy["checks"]}


def test_default_scenario_e2e(tmp_path: Path) -> None:
    out_path = tmp_path / "reports" / "default.json"
    report = run_scenario(
        "default",
        sandbox_dir=tmp_path / "sandbox",
        out_path=out_path,
        hmac_key=TEST_HMAC_KEY,
    )
    validate_report(report)
    assert out_path.exists()
    assert report["recommended"] == "C"
    assert report["human_approval_required"] is True
    assert report["timing_mode"] == "real"
    assert report["constraints"]["source"] == "data/constraints.json"
    assert report["constraints"]["items"] == [
        {"id": "service_health", "critical": True, "enabled": True},
        {"id": "patch_present", "critical": True, "enabled": True},
        {"id": "transactions_intact", "critical": True, "enabled": True},
        {"id": "policies_conformant", "critical": True, "enabled": True},
        {"id": "manifest_available", "critical": True, "enabled": True},
        {"id": "rto_met", "critical": False, "enabled": True},
        {"id": "rpo_met", "critical": False, "enabled": True},
    ]
    assert report["rollback_plan"]["for"] == "C"
    assert report["rollback_plan"]["steps"]

    by_id = _strategy_map(report)
    assert by_id["A"]["decision"] == "NO-GO"
    assert _check_map(by_id["A"])["patch_present"]["status"] == "fail"
    assert _check_map(by_id["A"])["transactions_intact"]["status"] == "pass"

    assert by_id["B"]["decision"] == "NO-GO"
    assert _check_map(by_id["B"])["patch_present"]["status"] == "pass"
    assert _check_map(by_id["B"])["transactions_intact"]["status"] == "fail"
    assert _check_map(by_id["B"])["policies_conformant"]["status"] == "fail"
    assert _check_map(by_id["B"])["rpo_met"]["status"] == "fail"
    assert by_id["B"]["metrics"]["orders_lost"] == 15

    assert by_id["C"]["decision"] == "GO"
    assert by_id["C"]["metrics"] == {
        "orders_expected": 120,
        "orders_lost": 0,
        "data_loss_seconds": 0.0,
    }


def test_slow_scenario_reports_delays_and_keeps_timing_mode_optional(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    requested_delays: list[float] = []
    monkeypatch.setattr(strategies.time, "sleep", requested_delays.append)

    report = run_scenario(
        "default",
        sandbox_dir=tmp_path / "sandbox",
        hmac_key=TEST_HMAC_KEY,
        slow=True,
    )

    assert requested_delays == [3.0, 12.0, 25.0]
    assert report["timing_mode"] == "simulated_delay"
    validate_report(report)

    legacy_report = copy.deepcopy(report)
    del legacy_report["timing_mode"]
    del legacy_report["constraints"]
    del legacy_report["rollback_plan"]
    validate_report(legacy_report)


@pytest.mark.parametrize(
    ("scenario_name", "expected_c_decision", "expected_check_id", "expected_check_status"),
    [
        ("c_incompatible_patch", "NO-GO", "service_health", "fail"),
        ("c_vulnerable_restore", "NO-GO", "patch_present", "fail"),
        ("c_missing_transactions", "NO-GO", "transactions_intact", "fail"),
        ("c_policy_disabled", "NO-GO", "policies_conformant", "fail"),
        ("c_manifest_missing", "UNCERTAIN", "manifest_available", "error"),
    ],
)
def test_fault_injection_scenarios_e2e(
    tmp_path: Path,
    scenario_name: str,
    expected_c_decision: str,
    expected_check_id: str,
    expected_check_status: str,
) -> None:
    report = run_scenario(
        scenario_name,
        sandbox_dir=tmp_path / "sandbox",
        hmac_key=TEST_HMAC_KEY,
    )
    validate_report(report)
    assert report["scenario"] == scenario_name
    assert report["recommended"] is None
    assert "rollback_plan" not in report
    assert report["human_approval_required"] is True

    by_id = _strategy_map(report)
    assert by_id["A"]["decision"] == "NO-GO"
    assert by_id["B"]["decision"] == "NO-GO"
    assert by_id["C"]["decision"] == expected_c_decision
    assert _check_map(by_id["C"])[expected_check_id]["status"] == expected_check_status


def test_schema_validation_rejects_invalid_reports(tmp_path: Path) -> None:
    valid = run_scenario(
        "default",
        sandbox_dir=tmp_path / "sandbox",
        hmac_key=TEST_HMAC_KEY,
    )
    validate_report(valid)

    # human_approval_required must be true
    bad_approval = copy.deepcopy(valid)
    bad_approval["human_approval_required"] = False
    with pytest.raises(ValueError, match="schema validation"):
        validate_report(bad_approval)

    # Unknown check id rejected
    bad_check = copy.deepcopy(valid)
    bad_check["strategies"][0]["checks"][0]["id"] = "invented_check"
    with pytest.raises(ValueError, match="schema validation"):
        validate_report(bad_check)

    # Unknown decision rejected
    bad_decision = copy.deepcopy(valid)
    bad_decision["strategies"][0]["decision"] = "MAYBE"
    with pytest.raises(ValueError, match="schema validation"):
        validate_report(bad_decision)

    # Extra root field rejected
    bad_extra = copy.deepcopy(valid)
    bad_extra["extra"] = 123
    with pytest.raises(ValueError, match="schema validation"):
        validate_report(bad_extra)

    # Invalid timestamp rejected
    bad_ts = copy.deepcopy(valid)
    bad_ts["generated_at"] = "not-a-timestamp"
    with pytest.raises(ValueError):
        validate_report(bad_ts)

    bad_timing_mode = copy.deepcopy(valid)
    bad_timing_mode["timing_mode"] = "unknown"
    with pytest.raises(ValueError, match="schema validation"):
        validate_report(bad_timing_mode)


def test_cli_list_scenarios_and_run(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = cli_main(["list-scenarios"])
    assert exit_code == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed == list_scenarios()
    assert set(printed) == {
        "default",
        "c_incompatible_patch",
        "c_vulnerable_restore",
        "c_missing_transactions",
        "c_policy_disabled",
        "c_manifest_missing",
    }

    out_path = tmp_path / "cli_report.json"
    exit_code = cli_main(
        [
            "run",
            "--scenario",
            "default",
            "--out",
            str(out_path),
            "--sandbox-dir",
            str(tmp_path / "cli_sandbox"),
        ]
    )
    assert exit_code == 0
    assert out_path.exists()
    data = json.loads(out_path.read_text(encoding="utf-8"))
    validate_report(data)
    assert data["recommended"] == "C"


@pytest.mark.parametrize(
    ("scenario_name", "expected_c"),
    [
        ("default", "GO"),
        ("c_incompatible_patch", "NO-GO"),
        ("c_vulnerable_restore", "NO-GO"),
        ("c_missing_transactions", "NO-GO"),
        ("c_policy_disabled", "NO-GO"),
        ("c_manifest_missing", "UNCERTAIN"),
    ],
)
def test_named_scenario_decisions_are_preserved(
    tmp_path: Path, scenario_name: str, expected_c: str
) -> None:
    report_path = tmp_path / f"{scenario_name}.json"
    exit_code = cli_main(
        [
            "run",
            "--scenario",
            scenario_name,
            "--planner",
            "legacy",
            "--out",
            str(report_path),
            "--sandbox-dir",
            str(tmp_path / f"{scenario_name}-sandbox"),
        ]
    )

    assert exit_code == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert {
        strategy["id"]: strategy["decision"] for strategy in report["strategies"]
    } == {"A": "NO-GO", "B": "NO-GO", "C": expected_c}


@pytest.mark.parametrize(
    ("example", "matching_scenario"),
    [
        ("c_vulnerable_restore", "c_vulnerable_restore"),
        ("two_faults", "c_policy_disabled"),
    ],
)
def test_incident_cli_c_decision_matches_named_fault_scenario(
    tmp_path: Path, example: str, matching_scenario: str
) -> None:
    incident = (
        {
            **SCENARIO_EXAMPLES[example],
            "rto_seconds": 60,
            "rpo_seconds": 300,
        }
        if example in SCENARIO_EXAMPLES
        else {
            "title": "Combined faults",
            "description": "Two fixed-list faults are selected.",
            "faults": ["vulnerable_restore", "policy_disabled"],
            "rto_seconds": 60,
            "rpo_seconds": 300,
        }
    )
    incident_path = tmp_path / f"{example}.json"
    incident_path.write_text(json.dumps(incident), encoding="utf-8")
    output_path = tmp_path / f"{example}-report.json"

    exit_code = cli_main(
        [
            "run",
            "--incident",
            str(incident_path),
            "--out",
            str(output_path),
            "--sandbox-dir",
            str(tmp_path / f"{example}-sandbox"),
        ]
    )

    assert exit_code == 0
    report = json.loads(output_path.read_text(encoding="utf-8"))
    named_report = run_scenario(
        matching_scenario,
        sandbox_dir=tmp_path / "named-sandbox",
        hmac_key=TEST_HMAC_KEY,
    )
    assert _strategy_map(report)["C"]["decision"] == _strategy_map(named_report)["C"]["decision"]
    assert report["incident"]["faults"] == incident["faults"]


def test_incident_runner_uses_custom_snapshot_order_gap(tmp_path: Path) -> None:
    incident = {
        "title": "Smaller snapshot gap",
        "description": "Custom old snapshot order count.",
        "faults": [],
        "missing_orders_in_old_snapshot": 3,
        "rto_seconds": 60,
        "rpo_seconds": 300,
    }

    report = run_incident(
        incident,
        sandbox_dir=tmp_path / "sandbox",
        hmac_key=TEST_HMAC_KEY,
    )

    strategy_b = _strategy_map(report)["B"]
    assert strategy_b["metrics"]["orders_lost"] == 3


def test_two_scenario_runs_execute_side_by_side_with_isolated_outputs(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    def _run_one(name: str, out_name: str, sb_name: str) -> tuple[str, Path]:
        out_path = tmp_path / out_name
        sb_path = tmp_path / sb_name
        run_scenario(
            name,
            sandbox_dir=sb_path,
            out_path=out_path,
            hmac_key=TEST_HMAC_KEY,
        )
        return name, out_path

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_run_one, "default", "run1/report.json", "run1/sandbox")
        f2 = pool.submit(_run_one, "c_manifest_missing", "run2/report.json", "run2/sandbox")
        _, path1 = f1.result(timeout=60)
        _, path2 = f2.result(timeout=60)

    assert path1 != path2
    report1 = json.loads(path1.read_text(encoding="utf-8"))
    report2 = json.loads(path2.read_text(encoding="utf-8"))
    assert report1["scenario"] == "default"
    assert _strategy_map(report1)["C"]["decision"] == "GO"
    assert report2["scenario"] == "c_manifest_missing"
    assert _strategy_map(report2)["C"]["decision"] == "UNCERTAIN"
