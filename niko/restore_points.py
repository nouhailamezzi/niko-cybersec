"""Seed and verify the sandbox's example restore points."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from niko.checks import run_all_checks
from niko.config import (
    ADVISORIES_PATH,
    DEFAULT_RPO_SECONDS,
    DEFAULT_RTO_SECONDS,
    POLICY_BASELINE_PATH,
    ensure_within_dir,
)
from niko.shop.db import fetch_policies, replace_policies
from niko.shop.seed import SandboxLayout
from niko.strategies import StrategyExecution

DEFAULT_RESTORE_POINT_RETENTION_MINUTES = 60
_RESTORE_POINT_SEEDS = (
    ("latest-vulnerable", 5, "latest", False, False),
    ("missing-recent-orders", 15, "old", True, False),
    ("policy-disabled", 30, "latest", True, True),
    ("clean", 45, "latest", True, False),
)


def _fixed_version(advisories_path: Path) -> str:
    advisories = json.loads(advisories_path.read_text(encoding="utf-8"))
    for advisory in advisories:
        if str(advisory.get("package", "")).lower() == "vulnerable-lib":
            return str(advisory["fixed_version"])
    raise ValueError("No fixed version found for vulnerable-lib")


def _seed_restore_point(
    layout: SandboxLayout,
    restore_root: Path,
    point_id: str,
    snapshot: str,
    patched: bool,
    disable_policy: bool,
    fixed_version: str,
) -> tuple[Path, Path, Path]:
    point_dir = ensure_within_dir(restore_root / point_id, layout.root)
    point_dir.mkdir(parents=True, exist_ok=True)
    db_path = point_dir / "shop.db"
    lockfile_path = point_dir / "requirements.lock"
    source_db = layout.snapshot_latest_db if snapshot == "latest" else layout.snapshot_old_db
    source_lockfile = (
        layout.snapshot_latest_lockfile if snapshot == "latest" else layout.snapshot_old_lockfile
    )
    shutil.copy2(source_db, db_path)
    shutil.copy2(source_lockfile, lockfile_path)

    if patched:
        content = lockfile_path.read_text(encoding="utf-8")
        lockfile_path.write_text(
            content.replace("vulnerable-lib==1.0.0", f"vulnerable-lib=={fixed_version}"),
            encoding="utf-8",
        )
    if disable_policy:
        policies = fetch_policies(db_path)
        for policy in policies:
            if policy["endpoint"] == "/admin/export":
                policy["enabled"] = False
        replace_policies(db_path, policies)
    return point_dir, db_path, lockfile_path


def build_restore_points(
    layout: SandboxLayout,
    *,
    hmac_key: str,
    retention_minutes: int = DEFAULT_RESTORE_POINT_RETENTION_MINUTES,
    advisories_path: Path = ADVISORIES_PATH,
    policy_baseline_path: Path = POLICY_BASELINE_PATH,
) -> dict[str, Any]:
    """Create four demo snapshots, verify each with the existing checks, and select the newest clean one."""
    if retention_minutes < 0:
        raise ValueError("Restore-point retention must be non-negative")

    restore_root = ensure_within_dir(layout.root / "restore_points", layout.root)
    if restore_root.exists():
        shutil.rmtree(restore_root)
    restore_root.mkdir(parents=True, exist_ok=True)
    fixed_version = _fixed_version(advisories_path)

    points: list[dict[str, Any]] = []
    for point_id, age_minutes, snapshot, patched, disable_policy in _RESTORE_POINT_SEEDS:
        point_dir, db_path, lockfile_path = _seed_restore_point(
            layout,
            restore_root,
            point_id,
            snapshot,
            patched,
            disable_policy,
            fixed_version,
        )
        execution = StrategyExecution(
            id=point_id,
            name=f"Restore point {point_id}",
            workspace_dir=point_dir,
            db_path=db_path,
            lockfile_path=lockfile_path,
            manifest_path=layout.manifest_path,
            duration_seconds=0.0,
        )
        checks, _ = run_all_checks(
            execution,
            hmac_key=hmac_key,
            rto_seconds=DEFAULT_RTO_SECONDS,
            rpo_seconds=DEFAULT_RPO_SECONDS,
            advisories_path=advisories_path,
            policy_baseline_path=policy_baseline_path,
        )
        critical_checks = [check for check in checks if check["critical"]]
        clean = all(check["status"] == "pass" for check in checks)
        points.append(
            {
                "id": point_id,
                "age_minutes": age_minutes,
                "clean": clean,
                "checks": [{"id": check["id"], "status": check["status"]} for check in checks],
                "selected": False,
                "reason": "",
                "_critical_failures": [
                    check["id"] for check in critical_checks if check["status"] != "pass"
                ],
            }
        )

    eligible = [
        point for point in points
        if point["clean"] and point["age_minutes"] <= retention_minutes
    ]
    selected_point = min(eligible, key=lambda point: point["age_minutes"]) if eligible else None
    selected_id = selected_point["id"] if selected_point else None

    for point in points:
        failures = point.pop("_critical_failures")
        if point["id"] == selected_id:
            point["selected"] = True
            point["reason"] = (
                "Most recent clean restore point inside the retention window; age is seeded demo data."
            )
        elif not point["clean"]:
            point["reason"] = "Not clean; failed critical checks: " + ", ".join(failures)
        elif point["age_minutes"] > retention_minutes:
            point["reason"] = "Clean, but outside the retention window; age is seeded demo data."
        else:
            point["reason"] = "Clean, but older than the selected restore point."

    return {
        "retention_minutes": retention_minutes,
        "items": points,
        "selected_id": selected_id,
        "warning": (
            None
            if selected_id is not None
            else "No clean restore point is inside the retention window."
        ),
    }
