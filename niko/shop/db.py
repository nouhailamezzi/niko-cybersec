"""SQLite schema and query helpers for the mini shop."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS orders (
    id TEXT PRIMARY KEY,
    customer TEXT NOT NULL,
    amount REAL NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS access_policies (
    endpoint TEXT PRIMARY KEY,
    required_role TEXT NOT NULL,
    enabled INTEGER NOT NULL
);
"""


def connect_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with connect_db(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
        conn.commit()


def fetch_orders(db_path: Path, status: str | None = None) -> list[dict[str, Any]]:
    with connect_db(db_path) as conn:
        if status is not None:
            rows = conn.execute(
                "SELECT id, customer, amount, status, created_at FROM orders WHERE status = ? ORDER BY id",
                (status,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, customer, amount, status, created_at FROM orders ORDER BY id"
            ).fetchall()
    return [dict(row) for row in rows]


def fetch_order(db_path: Path, order_id: str) -> dict[str, Any] | None:
    with connect_db(db_path) as conn:
        row = conn.execute(
            "SELECT id, customer, amount, status, created_at FROM orders WHERE id = ?",
            (order_id,),
        ).fetchone()
    return dict(row) if row is not None else None


def insert_order(db_path: Path, order: dict[str, Any]) -> None:
    insert_orders(db_path, [order])


def insert_orders(db_path: Path, orders: list[dict[str, Any]]) -> None:
    """Insert or replace multiple orders in a single SQLite transaction."""
    if not orders:
        return
    rows = [
        (
            str(order["id"]),
            str(order["customer"]),
            round(float(order["amount"]), 2),
            str(order["status"]),
            str(order["created_at"]),
        )
        for order in orders
    ]
    with connect_db(db_path) as conn:
        conn.executemany(
            """
            INSERT OR REPLACE INTO orders (id, customer, amount, status, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            rows,
        )
        conn.commit()


def fetch_policies(db_path: Path) -> list[dict[str, Any]]:
    with connect_db(db_path) as conn:
        rows = conn.execute(
            "SELECT endpoint, required_role, enabled FROM access_policies ORDER BY endpoint"
        ).fetchall()
    return [
        {
            "endpoint": str(row["endpoint"]),
            "required_role": str(row["required_role"]),
            "enabled": bool(row["enabled"]),
        }
        for row in rows
    ]


def replace_policies(db_path: Path, policies: list[dict[str, Any]]) -> None:
    with connect_db(db_path) as conn:
        conn.execute("DELETE FROM access_policies")
        conn.executemany(
            """
            INSERT INTO access_policies (endpoint, required_role, enabled)
            VALUES (?, ?, ?)
            """,
            [
                (
                    str(p["endpoint"]),
                    str(p["required_role"]),
                    1 if bool(p["enabled"]) else 0,
                )
                for p in policies
            ],
        )
        conn.commit()
