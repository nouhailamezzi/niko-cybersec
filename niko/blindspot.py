"""Static comparison of shop imports with the pinned Python lockfile."""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SHOP_SOURCE_DIR = PROJECT_ROOT / "niko" / "shop"
_DEMO_SEED_MODULE = SHOP_SOURCE_DIR / "demo_seed.py"


def _normalize_package(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _locked_packages(lockfile_path: Path) -> set[str]:
    packages: set[str] = set()
    for line in lockfile_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "==" not in stripped:
            continue
        name, _ = stripped.split("==", 1)
        packages.add(_normalize_package(name.strip()))
    return packages


def _third_party_imports(source_path: Path) -> set[str]:
    tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            module_names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level or not node.module:
                continue
            module_names = [node.module]
        else:
            continue

        for module_name in module_names:
            top_level = module_name.split(".", 1)[0]
            if top_level == "niko" or top_level in sys.stdlib_module_names:
                continue
            imports.add(_normalize_package(top_level))
    return imports


def build_blindspot(
    lockfile_path: Path,
    shop_source_dir: Path = SHOP_SOURCE_DIR,
) -> dict[str, Any]:
    """Compare statically observed third-party packages against pinned dependencies."""
    declared = _locked_packages(lockfile_path)
    observed: set[str] = set()
    runtime_observed: set[str] = set()
    source_files = sorted(shop_source_dir.rglob("*.py"))
    for source_path in source_files:
        imports = _third_party_imports(source_path)
        observed.update(imports)
        if source_path.resolve() != _DEMO_SEED_MODULE.resolve():
            runtime_observed.update(imports)

    return {
        "observed_not_declared": sorted(observed - declared),
        "declared_not_observed": sorted(declared - observed),
        "spof": sorted(runtime_observed - declared),
    }
