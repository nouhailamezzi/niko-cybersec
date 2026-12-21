"""FastAPI factory for the simulated mini e-commerce shop."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from niko.shop.db import connect_db, fetch_order, fetch_orders, fetch_policies, insert_order
from niko.shop.seed import INCOMPATIBLE_VULNERABLE_LIB_VERSION

ROLE_LEVELS = {
    "guest": 0,
    "customer": 1,
    "operator": 2,
    "admin": 3,
}


class OrderCreate(BaseModel):
    id: str = Field(min_length=1)
    customer: str = Field(min_length=1)
    amount: float = Field(ge=0)
    status: str = Field(default="confirmed")
    created_at: str = Field(min_length=1)


def _check_access(db_path: Path, endpoint: str, role_header: str | None) -> None:
    try:
        policies = {p["endpoint"]: p for p in fetch_policies(db_path)}
    except sqlite3.DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Database unavailable: {exc}",
        ) from exc

    policy = policies.get(endpoint)
    if policy is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"No access policy configured for {endpoint}",
        )
    if not policy["enabled"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Access policy disabled for {endpoint}",
        )

    caller_role = (role_header or "guest").strip().lower()
    required_role = policy["required_role"].strip().lower()
    if ROLE_LEVELS.get(caller_role, -1) < ROLE_LEVELS.get(required_role, 99):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role '{caller_role}' lacks required role '{required_role}' for {endpoint}",
        )


def _read_lockfile_packages(lockfile_path: Path | None) -> dict[str, str]:
    if lockfile_path is None or not lockfile_path.exists():
        return {}
    packages: dict[str, str] = {}
    for line in lockfile_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "==" in stripped:
            name, version = stripped.split("==", 1)
            packages[name.strip().lower()] = version.strip()
    return packages


def _has_runtime_incompatibility(state_dir: Path | None, lockfile_path: Path | None) -> tuple[bool, str]:
    if state_dir is not None:
        compat_file = state_dir / "runtime_fault.json"
        if compat_file.exists():
            try:
                data = json.loads(compat_file.read_text(encoding="utf-8"))
                if data.get("incompatible_patch"):
                    reason = data.get("reason", "Patched dependency incompatible with mini-shop runtime")
                    return True, str(reason)
            except Exception as exc:
                return True, f"Corrupted runtime fault marker: {exc}"
    packages = _read_lockfile_packages(lockfile_path)
    if packages.get("vulnerable-lib") == INCOMPATIBLE_VULNERABLE_LIB_VERSION:
        return True, (
            f"vulnerable-lib {INCOMPATIBLE_VULNERABLE_LIB_VERSION} crashes shop startup"
        )
    return False, ""


def create_app(
    db_path: Path,
    lockfile_path: Path | None = None,
    state_dir: Path | None = None,
) -> FastAPI:
    """Create a FastAPI mini-shop app bound to a specific sandbox DB and lockfile."""
    app = FastAPI(title="NIKO Mini Shop", version="0.1.0")
    app.state.db_path = Path(db_path)
    app.state.lockfile_path = Path(lockfile_path) if lockfile_path else None
    app.state.state_dir = Path(state_dir) if state_dir else app.state.db_path.parent

    def require_orders_access(
        request: Request,
        x_role: str | None = Header(default=None, alias="X-Role"),
    ) -> None:
        _check_access(request.app.state.db_path, "/orders", x_role)

    def require_admin_export_access(
        request: Request,
        x_role: str | None = Header(default=None, alias="X-Role"),
    ) -> None:
        _check_access(request.app.state.db_path, "/admin/export", x_role)

    def require_admin_policies_access(
        request: Request,
        x_role: str | None = Header(default=None, alias="X-Role"),
    ) -> None:
        _check_access(request.app.state.db_path, "/admin/policies", x_role)

    @app.get("/health")
    def health() -> JSONResponse:
        incompatible, reason = _has_runtime_incompatibility(
            app.state.state_dir, app.state.lockfile_path
        )
        if incompatible:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"status": "error", "detail": reason},
            )
        if not app.state.db_path.exists():
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"status": "error", "detail": "Database file missing"},
            )
        try:
            with connect_db(app.state.db_path) as conn:
                conn.execute("SELECT COUNT(*) FROM orders").fetchone()
                conn.execute("SELECT COUNT(*) FROM access_policies").fetchone()
        except sqlite3.DatabaseError as exc:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"status": "error", "detail": f"Database error: {exc}"},
            )
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "ok", "service": "niko-mini-shop"},
        )

    @app.get("/orders", dependencies=[Depends(require_orders_access)])
    def list_orders(order_status: str | None = None) -> dict[str, Any]:
        return {"orders": fetch_orders(app.state.db_path, status=order_status)}

    @app.get("/orders/{order_id}", dependencies=[Depends(require_orders_access)])
    def get_order(order_id: str) -> dict[str, Any]:
        order = fetch_order(app.state.db_path, order_id)
        if order is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Order not found")
        return order

    @app.post(
        "/orders",
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(require_orders_access)],
    )
    def create_order(payload: OrderCreate) -> dict[str, Any]:
        order = payload.model_dump()
        insert_order(app.state.db_path, order)
        return order

    @app.get("/admin/export", dependencies=[Depends(require_admin_export_access)])
    def admin_export() -> dict[str, Any]:
        orders = fetch_orders(app.state.db_path)
        return {"count": len(orders), "orders": orders}

    @app.get("/admin/policies", dependencies=[Depends(require_admin_policies_access)])
    def admin_policies() -> dict[str, Any]:
        return {"policies": fetch_policies(app.state.db_path)}

    return app
