from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import google
import pytest

from niko.cli import main as cli_main
from niko.executor import execute_plan
from niko.incident import simulate_ransomware_incident
from niko.observe import build_observation
from niko.plan_validation import validate_plan
from niko.planner import plan_with_ai
from niko.runner import run_incident, run_incident_with_planner, run_scenario
from niko.rules_planner import build_rule_plans
from niko.shop.seed import seed_sandbox
from niko.strategies import StrategyFaults

TEST_HMAC_KEY = "plan-test-hmac-key"
TEST_INCIDENT = {
    "title": "Recovery planning test",
    "description": "Use the observed facts to plan a sandbox recovery.",
    "faults": [],
    "rto_seconds": 60,
    "rpo_seconds": 300,
}
TEST_OBSERVATION = {
    "snapshots": [
        {
            "id": "snapshot_old",
            "age_minutes": 15,
            "clean": False,
            "missing_confirmed_orders": 2,
            "policy_differences": [],
            "vulnerable_lockfile": True,
            "health": "pass",
        }
    ],
    "journal_available": True,
    "manifest_available": True,
    "vulnerable_packages": [],
    "packages_in_lockfile": ["vulnerable-lib"],
    "health": {"live": "error"},
}
VALID_PLAN = {
    "name": "Restore observed snapshot",
    "rationale": "This observed snapshot can be restored in the isolated sandbox.",
    "steps": [
        {
            "action": "restore_snapshot",
            "params": {"snapshot_id": "snapshot_old"},
        }
    ],
}


def _mock_genai(monkeypatch, response_or_error):
    class FakeClient:
        def __init__(self, api_key):
            self.models = SimpleNamespace(generate_content=self.generate_content)

        def generate_content(self, *, model, contents):
            if isinstance(response_or_error, Exception):
                raise response_or_error
            return response_or_error

    monkeypatch.setattr(google, "genai", SimpleNamespace(Client=FakeClient), raising=False)


def test_plan_validation_rejects_unknown_action_and_snapshot() -> None:
    bad_action = json.loads(json.dumps(VALID_PLAN))
    bad_action["steps"][0]["action"] = "run_shell"
    with pytest.raises(ValueError, match="Invalid recovery plan"):
        validate_plan(bad_action, TEST_OBSERVATION)

    bad_snapshot = json.loads(json.dumps(VALID_PLAN))
    bad_snapshot["steps"][0]["params"]["snapshot_id"] = "C:\\outside"
    with pytest.raises(ValueError, match="not in the observation"):
        validate_plan(bad_snapshot, TEST_OBSERVATION)


@pytest.mark.parametrize(
    "step",
    [
        {"action": "replay_journal", "params": {"command": "anything"}},
        {
            "action": "patch_dependency",
            "params": {"package": "vulnerable-lib", "mode": "install"},
        },
        {
            "action": "patch_dependency",
            "params": {"package": 4, "mode": "roll_forward"},
        },
    ],
)
def test_plan_validation_rejects_bad_action_params(step) -> None:
    plan = {**VALID_PLAN, "steps": [step]}
    with pytest.raises(ValueError, match="Invalid recovery plan"):
        validate_plan(plan, TEST_OBSERVATION)


def test_plan_validation_rejects_more_than_eight_steps() -> None:
    plan = {
        **VALID_PLAN,
        "steps": [{"action": "replay_journal", "params": {}}] * 9,
    }

    with pytest.raises(ValueError, match="at most 8"):
        validate_plan(plan, TEST_OBSERVATION)


def test_planner_returns_valid_ai_candidates_and_uses_cache(monkeypatch, tmp_path: Path) -> None:
    calls = []

    def generate_content(*, model, contents):
        calls.append((model, contents))
        return SimpleNamespace(text=json.dumps({"plans": [VALID_PLAN]}))

    class FakeClient:
        def __init__(self, api_key):
            self.models = SimpleNamespace(generate_content=generate_content)

    monkeypatch.setattr(google, "genai", SimpleNamespace(Client=FakeClient), raising=False)
    monkeypatch.setenv("GEMINI_API_KEY", "mocked-key")
    monkeypatch.setenv("GEMINI_MODEL", "mock-planner-model")

    plans, source = plan_with_ai(
        TEST_INCIDENT,
        TEST_OBSERVATION,
        cache_dir=tmp_path,
    )

    assert plans == [VALID_PLAN]
    assert source == "ai"
    assert calls[0][0] == "mock-planner-model"
    assert "Never decide or state GO or NO-GO" in calls[0][1]
    assert "restore_snapshot(snapshot_id)" in calls[0][1]
    assert len(list(tmp_path.glob("*.json"))) == 1

    monkeypatch.delenv("GEMINI_API_KEY")
    cached_plans, cached_source = plan_with_ai(
        TEST_INCIDENT,
        TEST_OBSERVATION,
        cache_dir=tmp_path,
    )
    assert cached_plans == [VALID_PLAN]
    assert cached_source == "cache"


def test_planner_falls_back_to_rules_without_key(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    plans, source = plan_with_ai(
        TEST_INCIDENT,
        TEST_OBSERVATION,
        cache_dir=tmp_path,
    )

    assert source == "rules"
    assert plans[0]["steps"][0]["action"] == "restore_snapshot"


@pytest.mark.parametrize(
    "failure",
    [
        RuntimeError("quota exceeded"),
        ConnectionError("network unavailable"),
        SimpleNamespace(text="not-json"),
        SimpleNamespace(
            text=json.dumps(
                {
                    "plans": [
                        {
                            **VALID_PLAN,
                            "steps": [
                                {
                                    "action": "restore_snapshot",
                                    "params": {"snapshot_id": "unobserved"},
                                }
                            ],
                        }
                    ]
                }
            )
        ),
    ],
)
def test_planner_falls_back_without_raising_on_ai_failures(
    monkeypatch, tmp_path: Path, failure
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "mocked-key")
    _mock_genai(monkeypatch, failure)

    plans, source = plan_with_ai(
        TEST_INCIDENT,
        TEST_OBSERVATION,
        cache_dir=tmp_path,
    )

    assert source == "rules"
    assert plans and plans[0]["steps"]


def test_observation_contains_only_sandbox_evidence(tmp_path: Path) -> None:
    layout = seed_sandbox(tmp_path / "sandbox", hmac_key=TEST_HMAC_KEY)
    simulate_ransomware_incident(layout)

    observation = build_observation(layout, hmac_key=TEST_HMAC_KEY)
    rendered = json.dumps(observation)

    assert observation["journal_available"] is True
    assert observation["manifest_available"] is True
    assert observation["health"]["live"] != "pass"
    assert {snapshot["id"] for snapshot in observation["snapshots"]} == {
        "snapshot_old",
        "snapshot_latest",
    }
    assert all(
        {"age_minutes", "vulnerable_lockfile", "missing_confirmed_orders", "policy_differences"}
        <= snapshot.keys()
        for snapshot in observation["snapshots"]
    )
    assert all(
        {"fixed_version", "safe_older_version"} <= package.keys()
        for package in observation["vulnerable_packages"]
    )
    assert str(layout.root) not in rendered
    assert TEST_HMAC_KEY not in rendered


def test_fixed_actions_reproduce_default_strategy_c(tmp_path: Path) -> None:
    layout = seed_sandbox(tmp_path / "plan-sandbox", hmac_key=TEST_HMAC_KEY)
    simulate_ransomware_incident(layout)
    observation = build_observation(layout, hmac_key=TEST_HMAC_KEY)
    plan = build_rule_plans(TEST_INCIDENT, observation)[0]
    validate_plan(plan, observation)
    planned = execute_plan(
        plan,
        plan_id="P1",
        source="rules",
        layout=layout,
        hmac_key=TEST_HMAC_KEY,
        rto_seconds=60,
        rpo_seconds=300,
        faults=StrategyFaults(),
    )
    legacy = run_scenario(
        "default",
        sandbox_dir=tmp_path / "legacy-sandbox",
        hmac_key=TEST_HMAC_KEY,
    )
    strategy_c = next(item for item in legacy["strategies"] if item["id"] == "C")

    assert planned["decision"] == strategy_c["decision"] == "GO"
    assert planned["metrics"] == strategy_c["metrics"]
    assert [
        (check["id"], check["status"]) for check in planned["checks"]
    ] == [
        (check["id"], check["status"]) for check in strategy_c["checks"]
    ]
    assert [entry["action"] for entry in planned["step_log"]] == [
        step["action"] for step in plan["steps"]
    ]


def test_executor_records_a_failed_step_as_evidence(tmp_path: Path) -> None:
    layout = seed_sandbox(tmp_path / "sandbox", hmac_key=TEST_HMAC_KEY)
    simulate_ransomware_incident(layout)
    observation = build_observation(layout, hmac_key=TEST_HMAC_KEY)
    plan = {
        "name": "Patch before restore",
        "rationale": "The first action intentionally cannot access a workspace lockfile.",
        "steps": [
            {
                "action": "patch_dependency",
                "params": {"package": "vulnerable-lib", "mode": "roll_forward"},
            },
            {
                "action": "restore_snapshot",
                "params": {"snapshot_id": "snapshot_old"},
            },
        ],
    }
    validate_plan(plan, observation)

    result = execute_plan(
        plan,
        plan_id="P1",
        source="rules",
        layout=layout,
        hmac_key=TEST_HMAC_KEY,
        rto_seconds=60,
        rpo_seconds=300,
        faults=StrategyFaults(),
    )

    assert result["step_log"][0]["result"].startswith("failed:")
    assert result["step_log"][0]["seconds"] >= 0
    assert result["decision"] in {"NO-GO", "UNCERTAIN"}


@pytest.mark.parametrize(
    ("faults", "expected"),
    [
        ([], "GO"),
        (["incompatible_patch"], "NO-GO"),
        (["vulnerable_restore"], "NO-GO"),
        (["missing_transactions"], "NO-GO"),
        (["policy_disabled"], "NO-GO"),
        (["manifest_missing"], "UNCERTAIN"),
    ],
)
def test_rules_planner_matches_legacy_c_decisions(
    tmp_path: Path, faults: list[str], expected: str
) -> None:
    incident = {
        **TEST_INCIDENT,
        "faults": faults,
    }

    report = run_incident_with_planner(
        incident,
        planner="rules",
        sandbox_dir=tmp_path / "sandbox",
        hmac_key=TEST_HMAC_KEY,
    )

    assert report["strategies"][0]["decision"] == expected
    assert report["strategies"][0]["source"] == "rules"
    assert report["recommended"] == ("P1" if expected == "GO" else None)
    assert report["repair_rounds"] == (0 if expected == "GO" else 1)


@pytest.mark.parametrize(
    "faults",
    [
        ["missing_transactions"],
        ["missing_transactions", "policy_disabled"],
    ],
)
def test_rules_planner_cli_matches_legacy_incident_c(
    tmp_path: Path, faults: list[str]
) -> None:
    incident_path = tmp_path / "incident.json"
    incident_path.write_text(
        json.dumps({**TEST_INCIDENT, "faults": faults}),
        encoding="utf-8",
    )
    planned_report_path = tmp_path / "planned-report.json"
    exit_code = cli_main(
        [
            "run",
            "--incident",
            str(incident_path),
            "--planner",
            "rules",
            "--out",
            str(planned_report_path),
            "--sandbox-dir",
            str(tmp_path / "planned-sandbox"),
        ]
    )
    assert exit_code == 0
    planned_report = json.loads(planned_report_path.read_text(encoding="utf-8"))

    legacy_report = run_incident(
        {**TEST_INCIDENT, "faults": faults},
        sandbox_dir=tmp_path / "legacy-sandbox",
        hmac_key=TEST_HMAC_KEY,
    )
    legacy_c = next(
        strategy for strategy in legacy_report["strategies"] if strategy["id"] == "C"
    )
    assert planned_report["strategies"][0]["decision"] == legacy_c["decision"]


def test_planner_repair_round_sends_failed_check_evidence_once(
    tmp_path: Path, monkeypatch
) -> None:
    import niko.runner as runner

    incident = {**TEST_INCIDENT, "faults": ["manifest_missing"]}
    observation_layout = seed_sandbox(
        tmp_path / "observation-sandbox",
        hmac_key=TEST_HMAC_KEY,
    )
    simulate_ransomware_incident(observation_layout)
    observation = build_observation(
        observation_layout,
        hmac_key=TEST_HMAC_KEY,
        incident_faults=incident["faults"],
    )
    plans = build_rule_plans(incident, observation)
    calls = []

    def fake_plan_with_ai(received_incident, received_observation, **kwargs):
        calls.append(kwargs)
        return plans, "ai"

    monkeypatch.setattr(runner, "plan_with_ai", fake_plan_with_ai)
    report = runner.run_incident_with_planner(
        incident,
        planner="ai",
        sandbox_dir=tmp_path / "run-sandbox",
        hmac_key=TEST_HMAC_KEY,
    )

    assert len(calls) == 2
    assert "failed_checks" not in calls[0]
    assert calls[1]["max_candidates"] == 1
    assert calls[1]["failed_checks"]
    assert report["repair_rounds"] == 1
    assert len(report["strategies"]) == 2
