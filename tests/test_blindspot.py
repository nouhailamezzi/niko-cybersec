"""Tests for static import inventory and the isolated demo-seed blind spot."""

from __future__ import annotations

import ast
from pathlib import Path

from niko.runner import run_scenario

ROOT = Path(__file__).resolve().parents[1]
TEST_HMAC_KEY = "blindspot-test-key"


def _imports(source_path: Path) -> set[str]:
    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imported.add(node.module)
                imported.update(
                    f"{node.module}.{alias.name}"
                    for alias in node.names
                    if node.module == "niko.shop"
                )
            elif node.level == 1 and source_path.parent.name == "shop":
                imported.update(f"niko.shop.{alias.name}" for alias in node.names)
    return imported


def test_report_includes_demo_import_without_runtime_spof(tmp_path: Path) -> None:
    report = run_scenario(
        "default",
        sandbox_dir=tmp_path / "sandbox",
        hmac_key=TEST_HMAC_KEY,
    )
    blindspot = report["blindspot"]

    assert blindspot["observed_not_declared"] == ["demo-seed-unlisted-library"]
    assert blindspot["declared_not_observed"] == [
        "httpx",
        "safe-utils",
        "shop-core",
        "starlette",
        "typing-extensions",
        "unsafe-utils",
        "uvicorn",
        "vulnerable-lib",
    ]
    assert blindspot["spof"] == []

    demo_seed = ROOT / "niko" / "shop" / "demo_seed.py"
    assert "DEMO SEED ONLY" in demo_seed.read_text(encoding="utf-8")
    runtime_files = (ROOT / "niko").rglob("*.py")
    runtime_imports = set().union(
        *(_imports(path) for path in runtime_files if path != demo_seed)
    )
    assert "niko.shop.demo_seed" not in runtime_imports
