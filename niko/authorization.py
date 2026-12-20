"""In-process authorization checks compared with the demo role matrix."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from niko.config import DATA_DIR
from niko.shop.app import create_app
from niko.strategies import StrategyExecution

AUTHZ_EXPECTED_PATH = DATA_DIR / "authz_expected.json"


def build_authorization_tests(
    execution: StrategyExecution,
    expected_path: Path = AUTHZ_EXPECTED_PATH,
) -> dict[str, Any]:
    """Call every configured protected endpoint as every configured role."""
    expected = json.loads(expected_path.read_text(encoding="utf-8"))
    roles = expected.get("roles")
    endpoints = expected.get("endpoints")
    if not isinstance(roles, list) or not isinstance(endpoints, list):
        raise ValueError("Authorization expectations need roles and endpoints lists")

    app = create_app(
        db_path=execution.db_path,
        lockfile_path=execution.lockfile_path,
        state_dir=execution.workspace_dir,
    )
    items: list[dict[str, Any]] = []
    with TestClient(app) as client:
        for endpoint in endpoints:
            method = str(endpoint["method"]).upper()
            route = str(endpoint["path"])
            request_path = str(endpoint.get("test_path", route))
            expected_by_role = endpoint.get("expected_status", {})
            if set(expected_by_role) != set(roles):
                raise ValueError(f"Expected status matrix for {method} {route} must cover every role")
            for role in roles:
                payload = endpoint.get("test_payload")
                response = client.request(
                    method,
                    request_path,
                    headers={"X-Role": str(role)},
                    json=payload if method == "POST" else None,
                )
                expected_status = int(expected_by_role[role])
                actual_status = response.status_code
                items.append(
                    {
                        "endpoint": f"{method} {route}",
                        "role": str(role),
                        "expected_status": expected_status,
                        "actual_status": actual_status,
                        "status": "pass" if actual_status == expected_status else "fail",
                    }
                )

    passed = sum(item["status"] == "pass" for item in items)
    return {
        "items": items,
        "summary": {
            "total": len(items),
            "passed": passed,
            "failed": len(items) - passed,
        },
    }
