import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "dashboard"))
import app
from app import load_report
from explainer import explain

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
