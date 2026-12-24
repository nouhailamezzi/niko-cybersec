"""Isolated package-version checks for roll-forward and downgrade options."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from typing import Any

from niko.checks import check_patch_present, check_service_health
from niko.config import ADVISORIES_PATH, ensure_within_dir
from niko.strategies import StrategyExecution, patch_vulnerable_packages


def _lockfile_versions(lockfile_path: Path) -> dict[str, str]:
    versions: dict[str, str] = {}
    for line in lockfile_path.read_text(encoding="utf-8").splitlines():
        if "==" not in line or line.lstrip().startswith("#"):
            continue
        package, version = line.split("==", 1)
        versions[package.strip().lower()] = version.strip()
    return versions


def _write_version(lockfile_path: Path, package: str, version: str) -> None:
    pattern = re.compile(
        rf"^({re.escape(package)}==)[^\s#]+",
        flags=re.IGNORECASE | re.MULTILINE,
    )
    content = lockfile_path.read_text(encoding="utf-8")
    updated, count = pattern.subn(rf"\g<1>{version}", content)
    if count != 1:
        raise ValueError(f"Expected one {package} pin in version option lockfile, found {count}")
    lockfile_path.write_text(updated, encoding="utf-8")


def build_version_options(
    execution: StrategyExecution,
    *,
    sandbox_root: Path,
    advisories_path: Path = ADVISORIES_PATH,
) -> dict[str, Any]:
    """Test both versions in independent copies and prefer a healthy roll-forward."""
    advisories = json.loads(advisories_path.read_text(encoding="utf-8"))
    advisory = next(
        (
            item for item in advisories
            if str(item.get("package", "")).lower() == "vulnerable-lib"
        ),
        None,
    )
    if advisory is None:
        raise ValueError("No advisory found for vulnerable-lib")

    package = str(advisory["package"])
    current = _lockfile_versions(execution.lockfile_path).get(package.lower())
    if current is None:
        raise ValueError(f"Current version for {package} is missing from strategy lockfile")
    choices = (
        ("roll_forward", str(advisory["fixed_version"])),
        ("downgrade", str(advisory["safe_older_version"])),
    )

    option_root = ensure_within_dir(sandbox_root / "runs" / "version_options", sandbox_root)
    option_root.mkdir(parents=True, exist_ok=True)
    options: list[dict[str, Any]] = []
    for kind, version in choices:
        option_dir = ensure_within_dir(option_root / kind, sandbox_root)
        if option_dir.exists():
            shutil.rmtree(option_dir)
        option_dir.mkdir(parents=True, exist_ok=True)
        db_path = option_dir / "shop.db"
        lockfile_path = option_dir / "requirements.lock"
        shutil.copy2(execution.db_path, db_path)
        shutil.copy2(execution.lockfile_path, lockfile_path)
        patch_vulnerable_packages(
            lockfile_path,
            advisories_path,
            exclude_package=package,
        )
        _write_version(lockfile_path, package, version)

        # A patch-incompatibility marker applies only to the roll-forward candidate.
        fault_marker = execution.workspace_dir / "runtime_fault.json"
        if kind == "roll_forward" and fault_marker.is_file():
            shutil.copy2(
                fault_marker,
                ensure_within_dir(option_dir / "runtime_fault.json", sandbox_root),
            )

        health_check = check_service_health(db_path, lockfile_path, state_dir=option_dir)
        patch_check = check_patch_present(lockfile_path, advisories_path=advisories_path)
        options.append(
            {
                "kind": kind,
                "version": version,
                "service_health": health_check["status"],
                "patch_present": patch_check["status"],
                "detail": (
                    f"service_health: {health_check['status']}; "
                    f"patch_present: {patch_check['status']}"
                ),
            }
        )

    passed = {
        option["kind"]: (
            option["service_health"] == "pass" and option["patch_present"] == "pass"
        )
        for option in options
    }
    if passed["roll_forward"]:
        recommended = "roll_forward"
        reason = "Roll-forward passed both checks and is preferred when compatible."
    elif passed["downgrade"]:
        recommended = "downgrade"
        reason = "Roll-forward did not pass both checks; downgrade passed both."
    else:
        recommended = None
        reason = "Neither version option passed both service_health and patch_present."

    return {
        "package": package,
        "current": current,
        "options": options,
        "recommended": recommended,
        "reason": reason,
    }
