"""Build a compact, evidence-only observation of a seeded incident sandbox."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from niko.checks import check_policies_conformant, check_service_health
from niko.config import ADVISORIES_PATH, POLICY_BASELINE_PATH, ensure_within_dir
from niko.integrity import load_and_verify_manifest
from niko.shop.db import fetch_orders
from niko.shop.seed import SandboxLayout

_SNAPSHOT_AGES_MINUTES = {
    "snapshot_latest": 5,
    "snapshot_old": 15,
}


def _lockfile_packages(lockfile_path: Path) -> dict[str, str]:
    packages: dict[str, str] = {}
    for line in lockfile_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "==" in stripped:
            package, version = stripped.split("==", 1)
            packages[package.strip().lower()] = version.strip()
    return packages


def build_observation(
    layout: SandboxLayout,
    *,
    hmac_key: str,
    incident_faults: list[str] | None = None,
    advisories_path: Path = ADVISORIES_PATH,
    policy_baseline_path: Path = POLICY_BASELINE_PATH,
) -> dict[str, Any]:
    """Return no paths, credentials, or non-evidentiary sandbox details."""
    selected_faults = set(incident_faults or [])
    manifest_path = ensure_within_dir(layout.manifest_path, layout.root)
    manifest_ok, manifest, _ = load_and_verify_manifest(manifest_path, hmac_key)
    manifest_ok = manifest_ok and "manifest_missing" not in selected_faults
    expected_order_ids = (
        {
            str(entry["order"]["id"])
            for entry in manifest.get("orders", [])
            if isinstance(entry, dict)
            and isinstance(entry.get("order"), dict)
            and entry["order"].get("id") is not None
        }
        if manifest_ok and manifest is not None
        else None
    )

    snapshot_sources = {
        "snapshot_latest": (
            layout.snapshot_latest_db,
            layout.snapshot_latest_lockfile,
        ),
        "snapshot_old": (
            layout.snapshot_old_db,
            layout.snapshot_old_lockfile,
        ),
    }
    snapshots: list[dict[str, Any]] = []
    lockfile_packages: dict[str, str] = {}
    for snapshot_id, (db_path, lockfile_path) in snapshot_sources.items():
        safe_db = ensure_within_dir(db_path, layout.root)
        safe_lockfile = ensure_within_dir(lockfile_path, layout.root)
        packages = _lockfile_packages(safe_lockfile)
        lockfile_packages.update(packages)
        present_confirmed = {
            str(order["id"])
            for order in fetch_orders(safe_db, status="confirmed")
        }
        missing_count = (
            len(expected_order_ids - present_confirmed)
            if expected_order_ids is not None
            else None
        )
        policy_check = check_policies_conformant(
            safe_db,
            policy_baseline_path=policy_baseline_path,
        )
        policy_differences = policy_check.get("evidence", {}).get("differences", [])
        policy_differences = (
            policy_differences if isinstance(policy_differences, list) else []
        )
        health_check = check_service_health(
            safe_db,
            lockfile_path=safe_lockfile,
            state_dir=safe_db.parent,
        )
        snapshots.append(
            {
                "id": snapshot_id,
                "age_minutes": _SNAPSHOT_AGES_MINUTES[snapshot_id],
                "vulnerable_lockfile": False,
                "missing_confirmed_orders": missing_count,
                "policy_differences": policy_differences,
                "health": health_check["status"],
                "clean": False,
            }
        )

    advisories = json.loads(advisories_path.read_text(encoding="utf-8"))
    vulnerable_packages: dict[str, dict[str, Any]] = {}
    for advisory in advisories:
        if str(advisory.get("ecosystem", "pypi")).lower() != "pypi":
            continue
        package = str(advisory.get("package", "")).strip().lower()
        current = lockfile_packages.get(package)
        if current is None or current not in {
            str(version) for version in advisory.get("vulnerable_versions", [])
        }:
            continue
        vulnerable_packages.setdefault(
            package,
            {
                "package": package,
                "current_version": current,
                "fixed_version": str(advisory["fixed_version"]),
                "safe_older_version": str(advisory["safe_older_version"]),
            },
        )

    for snapshot in snapshots:
        _, lockfile_path = snapshot_sources[snapshot["id"]]
        package_versions = _lockfile_packages(lockfile_path)
        snapshot["vulnerable_lockfile"] = any(
            package_versions.get(package) == item["current_version"]
            for package, item in vulnerable_packages.items()
        )
        snapshot["clean"] = (
            snapshot["health"] == "pass"
            and not snapshot["vulnerable_lockfile"]
            and snapshot["missing_confirmed_orders"] == 0
            and not snapshot["policy_differences"]
            and manifest_ok
        )

    live_health = check_service_health(
        ensure_within_dir(layout.live_db, layout.root),
        lockfile_path=ensure_within_dir(layout.live_lockfile, layout.root),
        state_dir=ensure_within_dir(layout.live_dir, layout.root),
    )
    return {
        "snapshots": snapshots,
        "journal_available": ensure_within_dir(
            layout.journal_path, layout.root
        ).is_file(),
        "manifest_available": manifest_ok,
        "vulnerable_packages": list(vulnerable_packages.values()),
        "packages_in_lockfile": sorted(lockfile_packages),
        "health": {"live": live_health["status"]},
    }
