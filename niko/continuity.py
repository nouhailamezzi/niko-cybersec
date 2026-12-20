"""Derive per-business-service reopen status from existing strategy checks."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SERVICES_PATH = PROJECT_ROOT / "dashboard" / "services.json"


def _check_status(checks: dict[str, dict[str, Any]], check_id: str) -> str:
    check = checks.get(check_id)
    if check is None:
        return "error"
    status = check.get("status")
    return status if status in {"pass", "fail", "error"} else "error"


def _policy_endpoint_status(
    checks: dict[str, dict[str, Any]],
    endpoint: str,
) -> str:
    policy_check = checks.get("policies_conformant")
    if policy_check is None:
        return "error"
    status = policy_check.get("status")
    if status in {"pass", "error"}:
        return status
    if status != "fail":
        return "error"

    differences = policy_check.get("evidence", {}).get("differences", [])
    if not differences:
        return "error"
    return "fail" if any(item.get("endpoint") == endpoint for item in differences) else "pass"


def derive_continuity(
    strategy_reports: list[dict[str, Any]],
    services_path: Path = DEFAULT_SERVICES_PATH,
) -> dict[str, Any]:
    """Derive full, degraded, or unavailable service states without changing decisions."""
    config = json.loads(services_path.read_text(encoding="utf-8"))
    if not isinstance(config, dict):
        raise ValueError("Business services configuration must be a JSON object")

    strategies: list[dict[str, Any]] = []
    for strategy in strategy_reports:
        checks = {
            str(check["id"]): check
            for check in strategy.get("checks", [])
            if isinstance(check, dict) and "id" in check
        }
        services: list[dict[str, Any]] = []
        for service_name, service_config in config.items():
            check_ids = service_config.get("check_ids", [])
            blocking_ids = set(service_config.get("blocking_check_ids", []))
            endpoint = service_config.get("policy_endpoint")
            check_statuses: dict[str, str] = {}
            for check_id in check_ids:
                if check_id == "policies_conformant" and endpoint:
                    check_statuses[check_id] = _policy_endpoint_status(checks, endpoint)
                else:
                    check_statuses[check_id] = _check_status(checks, check_id)

            failed_checks = [
                check_id for check_id, status in check_statuses.items()
                if status != "pass"
            ]
            errors = [
                check_id for check_id, status in check_statuses.items()
                if status == "error"
            ]
            blocking_failures = [
                check_id for check_id in failed_checks
                if check_id in blocking_ids
            ]
            if errors or blocking_failures:
                availability = "not_at_all"
                if errors:
                    reason = "Cannot verify required checks: " + ", ".join(errors)
                else:
                    reason = "Blocking checks failed: " + ", ".join(blocking_failures)
            elif failed_checks:
                availability = "degraded"
                reason = "Non-blocking checks failed: " + ", ".join(failed_checks)
            else:
                availability = "fully"
                reason = "All required checks passed."

            services.append(
                {
                    "service": service_name,
                    "status": availability,
                    "required_checks": list(check_ids),
                    "failed_checks": failed_checks,
                    "reason": reason,
                }
            )
        strategies.append(
            {
                "strategy": strategy.get("id"),
                "services": services,
            }
        )

    try:
        source = str(services_path.resolve().relative_to(PROJECT_ROOT))
    except ValueError:
        source = str(services_path)
    return {"source": source.replace("\\", "/"), "strategies": strategies}
