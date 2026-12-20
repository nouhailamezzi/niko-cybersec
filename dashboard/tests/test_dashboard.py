import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "dashboard"))
import app
from app import load_report
from explainer import explain
from streamlit.testing.v1 import AppTest

def test_valid_report():
    report, source, error = load_report(ROOT / "fixtures" / "default.json")
    assert report["recommended"] == "C" and source == "fixtures/default.json" and error is None

def test_missing_and_malformed_fall_back(tmp_path):
    report, source, error = load_report(tmp_path / "missing.json")
    assert report["scenario"] == "default" and source == "fixtures/default.json" and error
    broken = tmp_path / "broken.json"
    broken.write_text("{bad", encoding="utf-8")
    assert load_report(broken)[0]["scenario"] == "default"

def test_template_and_disk_cache(monkeypatch, tmp_path):
    import explainer
    monkeypatch.setattr(explainer, "CACHE", tmp_path)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    strategy = json.loads((ROOT / "fixtures" / "default.json").read_text())["strategies"][0]
    text, source = explain(strategy)
    assert source == "template" and "NO-GO" in text
    text2, source2 = explain(strategy)
    assert (text2, source2) == (text, source)

def test_approval_write_shape(tmp_path, monkeypatch):
    monkeypatch.setattr(app, "REPORTS", tmp_path)
    app.save_approval({"scenario":"default","recommended":"C"}, "Approve", "demo")
    path = tmp_path / "approvals.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["strategy"] == "C" and data["decision"] == "approve"


def test_timing_label_only_marks_simulated_delay():
    assert app.duration_timing_label({"timing_mode":"simulated_delay"}) == "simulated delay for demo"
    assert app.duration_timing_label({"timing_mode":"real"}) is None


def test_slow_duration_chart_keeps_rto_line_in_view():
    chart = app.build_duration_chart(
        {"rto_seconds":60},
        [
            {"id":"A","decision":"NO-GO","duration_seconds":3},
            {"id":"B","decision":"NO-GO","duration_seconds":12},
            {"id":"C","decision":"GO","duration_seconds":25},
        ],
    )
    assert chart.layout.yaxis.range[1] >= 60
    assert chart.layout.shapes[0].y0 == 60


def test_slow_demo_runs_project_cli_and_dependency_graph(monkeypatch):
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        if "list-scenarios" in command:
            return subprocess.CompletedProcess(command, 0, stdout=json.dumps(["default"]), stderr="")
        return subprocess.CompletedProcess(command, 0, stdout="complete", stderr="")

    monkeypatch.setattr(app.subprocess, "run", fake_run)
    test_app = AppTest.from_file(str(ROOT / "dashboard" / "app.py")).run()
    test_app.checkbox[0].check()
    next(button for button in test_app.button if button.label == "Run scenario").click().run()

    run_calls = [(command, kwargs) for command, kwargs in calls if command[3:4] == ["run"]]
    assert run_calls, (calls, [button.label for button in test_app.button])
    command, kwargs = run_calls[0]
    assert command[:3] == [sys.executable, "-m", "niko.cli"]
    assert command[-1] == "--slow"
    assert kwargs["cwd"] == ROOT
    assert any("Recovery dependency path" in item.value for item in test_app.subheader)
    assert len(test_app.get("plotly_chart")) == 2
    assert not test_app.exception
