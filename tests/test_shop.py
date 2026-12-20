"""Tests for mini shop FastAPI endpoints and sandbox safety guards."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from niko.config import ensure_within_dir
from niko.shop.app import create_app
from niko.shop.db import replace_policies
from niko.shop.seed import seed_sandbox


def test_shop_endpoints_and_role_enforcement(tmp_path: Path) -> None:
    layout = seed_sandbox(sandbox_dir=tmp_path / "sandbox", hmac_key="shop-test-key")
    app = create_app(layout.live_db, layout.live_lockfile, layout.live_dir)

    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        # Guest denied on /orders and /admin/export
        assert client.get("/orders").status_code == 403
        assert client.get("/admin/export", headers={"X-Role": "operator"}).status_code == 403
        # Operator allowed on /orders
        orders_resp = client.get("/orders", headers={"X-Role": "operator"})
        assert orders_resp.status_code == 200
        assert len(orders_resp.json()["orders"]) == 125  # 120 confirmed + 5 non-confirmed
        # Admin allowed on /admin/export and /admin/policies
        assert client.get("/admin/export", headers={"X-Role": "admin"}).status_code == 200
        assert client.get("/admin/policies", headers={"X-Role": "admin"}).status_code == 200

        # Create and fetch order
        new_order = {
            "id": "ORD-NEW-1",
            "customer": "test.user",
            "amount": 42.5,
            "status": "confirmed",
            "created_at": "2026-12-20T12:00:00Z",
        }
        assert client.post("/orders", json=new_order, headers={"X-Role": "operator"}).status_code == 201
        fetched = client.get("/orders/ORD-NEW-1", headers={"X-Role": "operator"})
        assert fetched.status_code == 200
        assert fetched.json()["customer"] == "test.user"

        # Disabling policy blocks even admin
        replace_policies(
            layout.live_db,
            [
                {"endpoint": "/orders", "required_role": "operator", "enabled": True},
                {"endpoint": "/admin/export", "required_role": "admin", "enabled": False},
                {"endpoint": "/admin/policies", "required_role": "admin", "enabled": True},
            ],
        )
        assert client.get("/admin/export", headers={"X-Role": "admin"}).status_code == 403


def test_ensure_within_dir_blocks_traversal(tmp_path: Path) -> None:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    ok = ensure_within_dir(sandbox / "live" / "shop.db", sandbox)
    assert sandbox.resolve() in ok.parents

    with pytest.raises(ValueError, match="Safety violation"):
        ensure_within_dir(sandbox / ".." / "outside.txt", sandbox)
