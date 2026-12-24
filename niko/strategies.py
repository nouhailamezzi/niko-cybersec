"""Executable recovery strategies A, B, and C running inside isolated sandbox dirs."""

from __future__ import annotations

import json
import re
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from niko.config import ADVISORIES_PATH, POLICY_BASELINE_PATH, ensure_within_dir
from niko.shop.db import fetch_policies, insert_orders, replace_policies
from niko.shop.seed import SandboxLayout, load_policy_baseline

SLOW_DELAYS_SECONDS = {
    "A": 3.0,
    "B": 12.0,
    "C": 25.0,
}


@dataclass(frozen=True)
class StrategyFaults:
    """Fault injection flags used by scenarios (applied only inside the strategy workspace)."""

    incompatible_patch: bool = False
    vulnerable_restore: bool = False
    drop_recent_confirmed: int = 0
    disable_policy_endpoint: str | None = None
    manifest_missing: bool = False


@dataclass
class StrategyExecution:
    id: str
    name: str
    workspace_dir: Path
    db_path: Path
    lockfile_path: Path
    manifest_path: Path
    duration_seconds: float
    actions: list[str] = field(default_factory=list)


def _load_fixed_version(advisories_path: Path, package_name: str = "vulnerable-lib") -> str:
    advisories = json.loads(advisories_path.read_text(encoding="utf-8"))
    for adv in advisories:
        if str(adv.get("package", "")).lower() == package_name.lower():
            return str(adv["fixed_version"])
    raise ValueError(f"No advisory found for package '{package_name}'")


def _patch_lockfile(lockfile_path: Path, package_name: str, target_version: str) -> None:
    content = lockfile_path.read_text(encoding="utf-8")
    pattern = re.compile(rf"^({re.escape(package_name)}==)[^\s#]+", re.IGNORECASE | re.MULTILINE)
    if pattern.search(content):
        updated = pattern.sub(rf"\g<1>{target_version}", content)
    else:
        updated = content.rstrip("\n") + f"\n{package_name}=={target_version}\n"
    lockfile_path.write_text(updated, encoding="utf-8")


def patch_vulnerable_packages(
    lockfile_path: Path,
    advisories_path: Path = ADVISORIES_PATH,
    *,
    exclude_package: str | None = None,
) -> list[tuple[str, str]]:
    """Patch pinned versions that match an advisory; return package/version pairs."""
    advisories = json.loads(advisories_path.read_text(encoding="utf-8"))
    pinned: dict[str, str] = {}
    for line in lockfile_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "==" in stripped:
            package, version = stripped.split("==", 1)
            pinned[package.strip().lower()] = version.strip()

    changed: list[tuple[str, str]] = []
    for advisory in advisories:
        package = str(advisory.get("package", "")).lower()
        if not package or package == (exclude_package or "").lower():
            continue
        vulnerable_versions = {
            str(version) for version in advisory.get("vulnerable_versions", [])
        }
        version = pinned.get(package)
        if version in vulnerable_versions:
            fixed_version = str(advisory["fixed_version"])
            _patch_lockfile(lockfile_path, package, fixed_version)
            changed.append((package, fixed_version))
    return changed


def _replay_journal(journal_path: Path, db_path: Path, drop_last_confirmed: int = 0) -> int:
    """Replay JSONL transaction journal onto SQLite DB. Returns count of replayed records."""
    entries: list[dict[str, Any]] = []
    for line in journal_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        entries.append(json.loads(stripped))

    if drop_last_confirmed > 0:
        confirmed_indices = [
            idx
            for idx, item in enumerate(entries)
            if item.get("order", {}).get("status") == "confirmed"
        ]
        drop_set = set(confirmed_indices[-drop_last_confirmed:])
        entries = [item for idx, item in enumerate(entries) if idx not in drop_set]

    orders_to_replay = [
        item["order"]
        for item in entries
        if item.get("op") == "upsert_order" and isinstance(item.get("order"), dict)
    ]
    insert_orders(db_path, orders_to_replay)
    return len(orders_to_replay)


def _disable_policy(db_path: Path, endpoint: str) -> bool:
    policies = fetch_policies(db_path)
    changed = False
    for policy in policies:
        if policy["endpoint"] == endpoint:
            policy["enabled"] = False
            changed = True
    replace_policies(db_path, policies)
    return changed


def restore_snapshot_files(
    layout: SandboxLayout,
    snapshot_id: str,
    db_path: Path,
    lockfile_path: Path,
) -> None:
    """Copy one of the sandbox's fixed snapshots into a strategy workspace."""
    snapshot_paths = {
        "snapshot_latest": (layout.snapshot_latest_db, layout.snapshot_latest_lockfile),
        "snapshot_old": (layout.snapshot_old_db, layout.snapshot_old_lockfile),
    }
    if snapshot_id not in snapshot_paths:
        raise ValueError(f"Unknown snapshot '{snapshot_id}'")
    source_db, source_lockfile = snapshot_paths[snapshot_id]
    shutil.copy2(source_db, db_path)
    shutil.copy2(source_lockfile, lockfile_path)


def restore_baseline_policies(
    db_path: Path,
    policy_baseline_path: Path = POLICY_BASELINE_PATH,
) -> None:
    """Replace recovered database policies with the configured baseline."""
    replace_policies(db_path, load_policy_baseline(policy_baseline_path))


def inject_incompatible_patch_fault(
    sandbox_root: Path,
    workspace_dir: Path,
    fixed_version: str,
) -> None:
    fault_file = ensure_within_dir(workspace_dir / "runtime_fault.json", sandbox_root)
    fault_file.write_text(
        json.dumps(
            {
                "incompatible_patch": True,
                "reason": (
                    f"vulnerable-lib {fixed_version} introduced incompatible API change; "
                    "shop failed /health"
                ),
            },
            indent=2,
        ),
        encoding="utf-8",
    )


def _prepare_strategy_dir(layout: SandboxLayout, strategy_id: str) -> tuple[Path, Path, Path]:
    ws = ensure_within_dir(layout.runs_dir / f"strategy_{strategy_id}", layout.root)
    if ws.exists():
        shutil.rmtree(ws)
    ws.mkdir(parents=True, exist_ok=True)
    return ws, ws / "shop.db", ws / "requirements.lock"


def execute_strategy_a(
    layout: SandboxLayout,
    *,
    slow: bool = False,
    advisories_path: Path = ADVISORIES_PATH,
    policy_baseline_path: Path = POLICY_BASELINE_PATH,
    faults: StrategyFaults | None = None,
) -> StrategyExecution:
    """Strategy A: Restore latest snapshot (fast, orders intact, policies OK, lockfile vulnerable)."""
    del advisories_path, policy_baseline_path, faults  # unused for A
    ws, db_path, lockfile_path = _prepare_strategy_dir(layout, "A")
    actions: list[str] = []

    t0 = time.perf_counter()
    restore_snapshot_files(layout, "snapshot_latest", db_path, lockfile_path)
    actions.append("restored snapshot_latest/shop.db")
    actions.append("restored snapshot_latest/requirements.lock (unpatched)")
    if slow:
        time.sleep(SLOW_DELAYS_SECONDS["A"])
    duration = time.perf_counter() - t0

    return StrategyExecution(
        id="A",
        name="Restore latest snapshot",
        workspace_dir=ws,
        db_path=db_path,
        lockfile_path=lockfile_path,
        manifest_path=layout.manifest_path,
        duration_seconds=round(duration, 4),
        actions=actions,
    )


def execute_strategy_b(
    layout: SandboxLayout,
    *,
    slow: bool = False,
    advisories_path: Path = ADVISORIES_PATH,
    policy_baseline_path: Path = POLICY_BASELINE_PATH,
    faults: StrategyFaults | None = None,
) -> StrategyExecution:
    """Strategy B: Patch + restore old snapshot (misses recent orders, migration disables policy)."""
    del policy_baseline_path, faults  # unused for B
    ws, db_path, lockfile_path = _prepare_strategy_dir(layout, "B")
    actions: list[str] = []

    t0 = time.perf_counter()
    restore_snapshot_files(layout, "snapshot_old", db_path, lockfile_path)
    actions.append("restored snapshot_old/shop.db")
    patched_packages = patch_vulnerable_packages(lockfile_path, advisories_path)
    actions.extend(f"patched {package} to {version}" for package, version in patched_packages)
    _disable_policy(db_path, "/admin/export")
    actions.append("patch migration disabled access policy /admin/export")
    if slow:
        time.sleep(SLOW_DELAYS_SECONDS["B"])
    duration = time.perf_counter() - t0

    return StrategyExecution(
        id="B",
        name="Patch + restore old snapshot",
        workspace_dir=ws,
        db_path=db_path,
        lockfile_path=lockfile_path,
        manifest_path=layout.manifest_path,
        duration_seconds=round(duration, 4),
        actions=actions,
    )


def execute_strategy_c(
    layout: SandboxLayout,
    *,
    slow: bool = False,
    advisories_path: Path = ADVISORIES_PATH,
    policy_baseline_path: Path = POLICY_BASELINE_PATH,
    faults: StrategyFaults | None = None,
) -> StrategyExecution:
    """Strategy C: Verified recovery (old snapshot + journal replay + patch + baseline policies)."""
    active_faults = faults or StrategyFaults()
    ws, db_path, lockfile_path = _prepare_strategy_dir(layout, "C")
    actions: list[str] = []
    fixed_version = _load_fixed_version(advisories_path, "vulnerable-lib")
    manifest_path = layout.manifest_path
    if active_faults.manifest_missing:
        manifest_path = ensure_within_dir(ws / "missing_manifest.json", layout.root)
        if manifest_path.exists():
            manifest_path.unlink()
        actions.append("fault injected: trusted manifest missing for verification")

    t0 = time.perf_counter()
    restore_snapshot_files(layout, "snapshot_old", db_path, lockfile_path)
    actions.append("restored snapshot_old/shop.db")

    replayed = _replay_journal(
        layout.journal_path,
        db_path,
        drop_last_confirmed=active_faults.drop_recent_confirmed,
    )
    if active_faults.drop_recent_confirmed > 0:
        actions.append(
            f"replayed {replayed} journal records (fault: dropped {active_faults.drop_recent_confirmed} confirmed)"
        )
    else:
        actions.append(f"replayed {replayed} journal records")

    if active_faults.vulnerable_restore:
        actions.append("fault injected: lockfile remained on vulnerable version")
    else:
        patched_packages = patch_vulnerable_packages(lockfile_path, advisories_path)
        actions.extend(
            f"patched {package} to {version}" for package, version in patched_packages
        )

    if active_faults.incompatible_patch:
        inject_incompatible_patch_fault(layout.root, ws, fixed_version)
        actions.append("fault injected: incompatible patch breaks runtime health")

    restore_baseline_policies(db_path, policy_baseline_path)
    actions.append("restored baseline access policies")

    if active_faults.disable_policy_endpoint:
        _disable_policy(db_path, active_faults.disable_policy_endpoint)
        actions.append(f"fault injected: disabled policy {active_faults.disable_policy_endpoint}")

    if slow:
        time.sleep(SLOW_DELAYS_SECONDS["C"])
    duration = time.perf_counter() - t0

    return StrategyExecution(
        id="C",
        name="Verified recovery",
        workspace_dir=ws,
        db_path=db_path,
        lockfile_path=lockfile_path,
        manifest_path=manifest_path,
        duration_seconds=round(duration, 4),
        actions=actions,
    )


STRATEGY_EXECUTORS = {
    "A": execute_strategy_a,
    "B": execute_strategy_b,
    "C": execute_strategy_c,
}
