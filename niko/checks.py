"""Verification checks executed against each recovered strategy workspace."""

from __future__ import annotations

import hmac
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from niko.config import ADVISORIES_PATH, POLICY_BASELINE_PATH
from niko.constraints import load_constraints
from niko.integrity import compute_order_hmac, load_and_verify_manifest
from niko.shop.app import create_app
from niko.shop.db import fetch_orders, fetch_policies
from niko.shop.seed import load_policy_baseline
from niko.strategies import StrategyExecution


def _make_check(
    check_id: str,
    critical: bool,
    status: str,
    detail: str,
    evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "id": check_id,
        "critical": critical,
        "status": status,
        "detail": detail,
        "evidence": evidence if evidence is not None else {},
    }


def _parse_iso_utc(ts: str) -> datetime:
    normalized = ts.replace("Z", "+00:00")
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_lockfile(lockfile_path: Path) -> dict[str, str]:
    packages: dict[str, str] = {}
    for line in lockfile_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "==" not in stripped:
            continue
        name, version = stripped.split("==", 1)
        packages[name.strip().lower()] = version.strip()
    return packages


def check_service_health(
    db_path: Path,
    lockfile_path: Path | None = None,
    state_dir: Path | None = None,
) -> dict[str, Any]:
    """Check that the mini shop app starts and /health returns HTTP 200."""
    try:
        app = create_app(db_path=db_path, lockfile_path=lockfile_path, state_dir=state_dir)
        with TestClient(app) as client:
            response = client.get("/health")
    except Exception as exc:
        return _make_check(
            "service_health",
            True,
            "error",
            f"Could not evaluate service health: {exc}",
            {"error": str(exc)},
        )

    try:
        body = response.json()
    except Exception:
        body = {"raw": response.text[:200]}

    if response.status_code == 200:
        return _make_check(
            "service_health",
            True,
            "pass",
            "App started and /health returned 200",
            {"status_code": response.status_code, "response": body},
        )
    detail_msg = body.get("detail") if isinstance(body, dict) else None
    suffix = f": {detail_msg}" if detail_msg else ""
    return _make_check(
        "service_health",
        True,
        "fail",
        f"/health returned {response.status_code}{suffix}",
        {"status_code": response.status_code, "response": body},
    )


def check_patch_present(
    lockfile_path: Path,
    advisories_path: Path = ADVISORIES_PATH,
) -> dict[str, Any]:
    """Check that no pinned lockfile package version is listed as vulnerable in advisories."""
    try:
        if not lockfile_path.exists():
            return _make_check(
                "patch_present",
                True,
                "error",
                f"Lockfile not found at {lockfile_path.name}",
                {"lockfile": lockfile_path.name},
            )
        if not advisories_path.exists():
            return _make_check(
                "patch_present",
                True,
                "error",
                f"Advisories DB not found at {advisories_path.name}",
                {"advisories": advisories_path.name},
            )
        packages = _parse_lockfile(lockfile_path)
        advisories = json.loads(advisories_path.read_text(encoding="utf-8"))
        if not isinstance(advisories, list):
            raise ValueError("Advisories JSON must be a list")
    except Exception as exc:
        return _make_check(
            "patch_present",
            True,
            "error",
            f"Could not evaluate patch status: {exc}",
            {"error": str(exc)},
        )

    findings: list[dict[str, Any]] = []
    checked_versions: dict[str, str] = {}
    for adv in advisories:
        if str(adv.get("ecosystem", "pypi")).strip().lower() != "pypi":
            continue
        pkg = str(adv.get("package", "")).strip().lower()
        if not pkg:
            continue
        pinned = packages.get(pkg)
        if pinned is None:
            return _make_check(
                "patch_present",
                True,
                "error",
                f"Advisory package '{pkg}' missing from lockfile",
                {"package": pkg},
            )
        checked_versions[pkg] = pinned
        vuln_versions = {str(v).strip() for v in adv.get("vulnerable_versions", [])}
        if pinned in vuln_versions:
            findings.append(
                {
                    "package": pkg,
                    "version": pinned,
                    "fixed_version": str(adv.get("fixed_version", "")),
                    "advisory_id": str(adv.get("id", "")),
                }
            )

    if findings:
        first = findings[0]
        return _make_check(
            "patch_present",
            True,
            "fail",
            f"{first['package']} {first['version']} is listed as vulnerable (fixed in {first['fixed_version']})",
            {
                "package": first["package"],
                "version": first["version"],
                "fixed_version": first["fixed_version"],
                "advisory_id": first["advisory_id"],
                "findings": findings,
            },
        )

    return _make_check(
        "patch_present",
        True,
        "pass",
        "All advisory-tracked packages are on non-vulnerable versions",
        {"checked_versions": checked_versions},
    )


def check_manifest_available(
    manifest_path: Path,
    hmac_key: str,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Verify trusted manifest exists, parses, and HMAC signature validates."""
    ok, manifest_data, detail = load_and_verify_manifest(manifest_path, hmac_key)
    if ok and manifest_data is not None:
        return (
            _make_check(
                "manifest_available",
                True,
                "pass",
                detail,
                {
                    "manifest_file": manifest_path.name,
                    "orders_count": len(manifest_data["orders"]),
                    "algorithm": manifest_data.get("algorithm", "HMAC-SHA256"),
                },
            ),
            manifest_data,
        )
    return (
        _make_check(
            "manifest_available",
            True,
            "error",
            detail,
            {"manifest_file": manifest_path.name},
        ),
        None,
    )


def check_transactions_intact(
    db_path: Path,
    manifest: dict[str, Any] | None,
    hmac_key: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Check every order in the trusted manifest exists in DB with matching HMAC.

    Returns (check_result, metrics_dict).
    """
    if manifest is None:
        return (
            _make_check(
                "transactions_intact",
                True,
                "error",
                "Cannot verify transactions because trusted manifest is unavailable",
                {"reason": "manifest_unavailable"},
            ),
            {"orders_expected": 0, "orders_lost": 0, "data_loss_seconds": 0.0},
        )

    try:
        if not db_path.exists():
            raise FileNotFoundError(f"Database not found at {db_path.name}")
        db_orders = {str(row["id"]): row for row in fetch_orders(db_path)}
    except (sqlite3.DatabaseError, FileNotFoundError, OSError) as exc:
        expected_count = len(manifest.get("orders", []))
        return (
            _make_check(
                "transactions_intact",
                True,
                "error",
                f"Could not read orders from DB: {exc}",
                {"error": str(exc)},
            ),
            {"orders_expected": expected_count, "orders_lost": 0, "data_loss_seconds": 0.0},
        )

    entries = manifest.get("orders", [])
    orders_expected = len(entries)
    missing_ids: list[str] = []
    mismatched_ids: list[str] = []
    expected_timestamps: list[datetime] = []
    present_valid_timestamps: list[datetime] = []

    for entry in entries:
        expected_order = entry["order"]
        expected_hmac = str(entry["hmac"])
        order_id = str(expected_order["id"])
        ts = _parse_iso_utc(str(expected_order["created_at"]))
        expected_timestamps.append(ts)

        actual_order = db_orders.get(order_id)
        if actual_order is None:
            missing_ids.append(order_id)
            continue

        actual_hmac = compute_order_hmac(actual_order, hmac_key)
        if not hmac.compare_digest(actual_hmac, expected_hmac):
            mismatched_ids.append(order_id)
            continue

        present_valid_timestamps.append(ts)

    orders_lost = len(missing_ids) + len(mismatched_ids)
    if orders_expected == 0:
        data_loss_seconds = 0.0
    elif orders_lost == 0:
        data_loss_seconds = 0.0
    elif not present_valid_timestamps:
        data_loss_seconds = (max(expected_timestamps) - min(expected_timestamps)).total_seconds()
    else:
        data_loss_seconds = max(
            0.0, (max(expected_timestamps) - max(present_valid_timestamps)).total_seconds()
        )
    data_loss_seconds = round(data_loss_seconds, 2)

    metrics = {
        "orders_expected": orders_expected,
        "orders_lost": orders_lost,
        "data_loss_seconds": data_loss_seconds,
    }

    if orders_lost == 0:
        return (
            _make_check(
                "transactions_intact",
                True,
                "pass",
                f"All {orders_expected} confirmed orders verified with matching HMAC",
                {"orders_expected": orders_expected, "orders_verified": orders_expected},
            ),
            metrics,
        )

    parts = []
    if missing_ids:
        parts.append(f"{len(missing_ids)} missing")
    if mismatched_ids:
        parts.append(f"{len(mismatched_ids)} HMAC mismatch")
    detail = f"Confirmed order integrity failed ({', '.join(parts)} of {orders_expected})"
    return (
        _make_check(
            "transactions_intact",
            True,
            "fail",
            detail,
            {
                "orders_expected": orders_expected,
                "orders_lost": orders_lost,
                "missing_order_ids": missing_ids[:20],
                "mismatched_order_ids": mismatched_ids[:20],
                "data_loss_seconds": data_loss_seconds,
            },
        ),
        metrics,
    )


def check_policies_conformant(
    db_path: Path,
    policy_baseline_path: Path = POLICY_BASELINE_PATH,
) -> dict[str, Any]:
    """Check that DB access_policies match the baseline policy JSON exactly."""
    try:
        if not policy_baseline_path.exists():
            return _make_check(
                "policies_conformant",
                True,
                "error",
                f"Policy baseline not found at {policy_baseline_path.name}",
                {"baseline": policy_baseline_path.name},
            )
        baseline_list = load_policy_baseline(policy_baseline_path)
        baseline = {
            str(p["endpoint"]): {
                "endpoint": str(p["endpoint"]),
                "required_role": str(p["required_role"]),
                "enabled": bool(p["enabled"]),
            }
            for p in baseline_list
        }
        actual_list = fetch_policies(db_path)
        actual = {
            str(p["endpoint"]): {
                "endpoint": str(p["endpoint"]),
                "required_role": str(p["required_role"]),
                "enabled": bool(p["enabled"]),
            }
            for p in actual_list
        }
    except Exception as exc:
        return _make_check(
            "policies_conformant",
            True,
            "error",
            f"Could not evaluate access policies: {exc}",
            {"error": str(exc)},
        )

    diffs: list[dict[str, Any]] = []
    all_endpoints = sorted(set(baseline) | set(actual))
    for endpoint in all_endpoints:
        exp = baseline.get(endpoint)
        got = actual.get(endpoint)
        if exp != got:
            diffs.append({"endpoint": endpoint, "expected": exp, "actual": got})

    if diffs:
        summary = ", ".join(d["endpoint"] for d in diffs)
        return _make_check(
            "policies_conformant",
            True,
            "fail",
            f"Access policies diverge from baseline on: {summary}",
            {"differences": diffs},
        )

    return _make_check(
        "policies_conformant",
        True,
        "pass",
        f"All {len(baseline)} access policies match baseline",
        {"policy_count": len(baseline)},
    )


def check_rto_met(duration_seconds: float, rto_seconds: float) -> dict[str, Any]:
    """Non-critical check: measured recovery duration <= rto_seconds."""
    if duration_seconds is None or rto_seconds is None:
        return _make_check(
            "rto_met",
            False,
            "error",
            "Could not evaluate RTO: missing duration or threshold",
            {},
        )
    if duration_seconds <= rto_seconds:
        return _make_check(
            "rto_met",
            False,
            "pass",
            f"Recovery duration {duration_seconds:.4f}s <= RTO {rto_seconds:.1f}s",
            {"duration_seconds": duration_seconds, "rto_seconds": rto_seconds},
        )
    return _make_check(
        "rto_met",
        False,
        "fail",
        f"Recovery duration {duration_seconds:.4f}s exceeds RTO {rto_seconds:.1f}s",
        {"duration_seconds": duration_seconds, "rto_seconds": rto_seconds},
    )


def check_rpo_met(
    data_loss_seconds: float | None,
    rpo_seconds: float,
    *,
    manifest_ok: bool = True,
) -> dict[str, Any]:
    """Non-critical check: data-loss window <= rpo_seconds."""
    if not manifest_ok or data_loss_seconds is None:
        return _make_check(
            "rpo_met",
            False,
            "error",
            "Cannot evaluate RPO because trusted manifest is unavailable",
            {"reason": "manifest_unavailable", "rpo_seconds": rpo_seconds},
        )
    if data_loss_seconds <= rpo_seconds:
        return _make_check(
            "rpo_met",
            False,
            "pass",
            f"Data-loss window {data_loss_seconds:.2f}s <= RPO {rpo_seconds:.1f}s",
            {"data_loss_seconds": data_loss_seconds, "rpo_seconds": rpo_seconds},
        )
    return _make_check(
        "rpo_met",
        False,
        "fail",
        f"Data-loss window {data_loss_seconds:.2f}s exceeds RPO {rpo_seconds:.1f}s",
        {"data_loss_seconds": data_loss_seconds, "rpo_seconds": rpo_seconds},
    )


def run_all_checks(
    execution: StrategyExecution,
    *,
    hmac_key: str,
    rto_seconds: float,
    rpo_seconds: float,
    advisories_path: Path = ADVISORIES_PATH,
    policy_baseline_path: Path = POLICY_BASELINE_PATH,
    constraints: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run all 7 SPEC checks against a strategy execution workspace."""
    manifest_check, manifest_data = check_manifest_available(execution.manifest_path, hmac_key)
    health_check = check_service_health(
        execution.db_path,
        lockfile_path=execution.lockfile_path,
        state_dir=execution.workspace_dir,
    )
    patch_check = check_patch_present(
        execution.lockfile_path,
        advisories_path=advisories_path,
    )
    tx_check, metrics = check_transactions_intact(
        execution.db_path,
        manifest_data,
        hmac_key,
    )
    policy_check = check_policies_conformant(
        execution.db_path,
        policy_baseline_path=policy_baseline_path,
    )
    rto_check = check_rto_met(execution.duration_seconds, rto_seconds)
    rpo_check = check_rpo_met(
        metrics["data_loss_seconds"],
        rpo_seconds,
        manifest_ok=manifest_data is not None,
    )

    generated_checks = [
        health_check,
        patch_check,
        tx_check,
        policy_check,
        manifest_check,
        rto_check,
        rpo_check,
    ]
    definitions = constraints if constraints is not None else load_constraints()
    definitions_by_id = {definition["id"]: definition for definition in definitions}
    checks_by_id = {check["id"]: check for check in generated_checks}
    if set(definitions_by_id) != set(checks_by_id):
        raise ValueError("Constraints must define every implemented check exactly once")

    checks: list[dict[str, Any]] = []
    for check in generated_checks:
        definition = definitions_by_id[check["id"]]
        if not definition["enabled"]:
            continue
        check["critical"] = definition["critical"]
        checks.append(check)
    return checks, metrics
