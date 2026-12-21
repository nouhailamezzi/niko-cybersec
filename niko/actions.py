"""Fixed, sandbox-only recovery actions used by executable plans."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from niko.config import ADVISORIES_PATH, POLICY_BASELINE_PATH, ensure_within_dir
from niko.shop.seed import SandboxLayout
from niko.strategies import (
    StrategyFaults,
    _patch_lockfile,
    _replay_journal,
    restore_baseline_policies,
    restore_snapshot_files,
)

ACTION_NAMES = (
    "restore_snapshot",
    "replay_journal",
    "patch_dependency",
    "restore_policies",
)


@dataclass(frozen=True)
class ActionContext:
    layout: SandboxLayout
    workspace_dir: Path
    db_path: Path
    lockfile_path: Path
    advisories_path: Path = ADVISORIES_PATH
    policy_baseline_path: Path = POLICY_BASELINE_PATH
    faults: StrategyFaults = StrategyFaults()


def _lockfile_packages(lockfile_path: Path) -> set[str]:
    packages: set[str] = set()
    for line in lockfile_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "==" in stripped:
            packages.add(stripped.split("==", 1)[0].strip().lower())
    return packages


def restore_snapshot(snapshot_id: str, context: ActionContext) -> str:
    """Restore a known sandbox snapshot into this plan's isolated workspace."""
    snapshot_root = ensure_within_dir(context.layout.root, context.layout.root)
    if snapshot_id not in {"snapshot_old", "snapshot_latest"}:
        raise ValueError(f"Unknown snapshot '{snapshot_id}'")
    restore_snapshot_files(
        context.layout,
        snapshot_id,
        ensure_within_dir(context.db_path, snapshot_root),
        ensure_within_dir(context.lockfile_path, snapshot_root),
    )
    return f"Restored {snapshot_id}"


def replay_journal(context: ActionContext) -> str:
    """Replay the seeded journal onto this plan's isolated database."""
    journal_path = ensure_within_dir(context.layout.journal_path, context.layout.root)
    if not journal_path.is_file():
        raise FileNotFoundError("Recovery journal is unavailable")
    replayed = _replay_journal(
        journal_path,
        ensure_within_dir(context.db_path, context.layout.root),
        drop_last_confirmed=(
            context.faults.drop_recent_confirmed
        ),
    )
    return f"Replayed {replayed} journal records"


def patch_dependency(package: str, mode: str, context: ActionContext) -> str:
    """Patch one pinned package to a fixed or safe-older advisory version."""
    package_name = package.strip().lower()
    if package_name not in _lockfile_packages(context.lockfile_path):
        raise ValueError(f"Package '{package}' is not pinned in the plan lockfile")
    if mode not in {"roll_forward", "downgrade"}:
        raise ValueError(f"Unsupported patch mode '{mode}'")
    if context.faults.vulnerable_restore:
        raise RuntimeError("Injected restore fault left the package vulnerable")

    advisories = json.loads(context.advisories_path.read_text(encoding="utf-8"))
    advisory = next(
        (
            item
            for item in advisories
            if str(item.get("package", "")).strip().lower() == package_name
            and str(item.get("ecosystem", "pypi")).lower() == "pypi"
        ),
        None,
    )
    if advisory is None:
        raise ValueError(f"No supported advisory found for package '{package}'")
    target_version = (
        str(advisory["fixed_version"])
        if mode == "roll_forward"
        else str(advisory["safe_older_version"])
    )
    lockfile = ensure_within_dir(context.lockfile_path, context.layout.root)
    _patch_lockfile(lockfile, package_name, target_version)
    return f"Set {package_name} to {target_version} ({mode})"


def restore_policies(context: ActionContext) -> str:
    """Restore the configured policy baseline in this plan's isolated database."""
    db_path = ensure_within_dir(context.db_path, context.layout.root)
    restore_baseline_policies(db_path, context.policy_baseline_path)
    return "Restored baseline access policies"


def execute_action(
    action: str,
    params: dict[str, Any],
    context: ActionContext,
) -> str:
    """Dispatch a validated action name to its fixed implementation."""
    if action == "restore_snapshot":
        return restore_snapshot(params["snapshot_id"], context)
    if action == "replay_journal":
        return replay_journal(context)
    if action == "patch_dependency":
        return patch_dependency(params["package"], params["mode"], context)
    if action == "restore_policies":
        return restore_policies(context)
    raise ValueError(f"Unsupported recovery action '{action}'")
