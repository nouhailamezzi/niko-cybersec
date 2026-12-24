"""Seed script for the isolated NIKO CyberSec sandbox."""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from niko.config import (
    DEFAULT_SANDBOX_DIR,
    POLICY_BASELINE_PATH,
    ensure_within_dir,
    get_hmac_key,
)
from niko.integrity import write_manifest
from niko.shop.db import init_db, insert_orders, replace_policies

NUM_CONFIRMED_ORDERS = 120
OLD_SNAPSHOT_CUTOFF = 105
DEFAULT_MISSING_ORDERS_IN_OLD_SNAPSHOT = NUM_CONFIRMED_ORDERS - OLD_SNAPSHOT_CUTOFF
ORDER_INTERVAL_SECONDS = 30
BASE_TIMESTAMP = datetime(2026, 12, 20, 8, 0, 0, tzinfo=timezone.utc)

LOCKFILE_VULNERABLE = (
    "# Simulated lockfile for NIKO CyberSec mini-shop\n"
    "fastapi==0.115.0\n"
    "pydantic==2.9.0\n"
    "vulnerable-lib==1.0.0\n"
    "httpx==0.27.0\n"
    "starlette==0.41.0\n"
    "uvicorn==0.30.0\n"
    "typing-extensions==4.12.0\n"
    "safe-utils==2.4.0\n"
    "unsafe-utils==0.5.0\n"
    "shop-core==1.3.2\n"
)
INCOMPATIBLE_VULNERABLE_LIB_VERSION = "9.9.9-broken"

CUSTOMERS = (
    "alice.martin",
    "bob.chen",
    "clara.diaz",
    "david.okonkwo",
    "elena.popescu",
    "felix.weber",
    "grace.kim",
    "hassan.ali",
    "iris.santos",
    "jonas.berg",
)


@dataclass(frozen=True)
class SandboxLayout:
    root: Path
    live_dir: Path
    live_db: Path
    live_lockfile: Path
    backups_dir: Path
    snapshot_old_dir: Path
    snapshot_old_db: Path
    snapshot_old_lockfile: Path
    snapshot_latest_dir: Path
    snapshot_latest_db: Path
    snapshot_latest_lockfile: Path
    journal_path: Path
    trusted_dir: Path
    manifest_path: Path
    runs_dir: Path


def get_sandbox_layout(sandbox_dir: Path = DEFAULT_SANDBOX_DIR) -> SandboxLayout:
    root = sandbox_dir.resolve()
    live_dir = root / "live"
    backups_dir = root / "backups"
    snapshot_old_dir = backups_dir / "snapshot_old"
    snapshot_latest_dir = backups_dir / "snapshot_latest"
    trusted_dir = root / "trusted"
    return SandboxLayout(
        root=root,
        live_dir=live_dir,
        live_db=live_dir / "shop.db",
        live_lockfile=live_dir / "requirements.lock",
        backups_dir=backups_dir,
        snapshot_old_dir=snapshot_old_dir,
        snapshot_old_db=snapshot_old_dir / "shop.db",
        snapshot_old_lockfile=snapshot_old_dir / "requirements.lock",
        snapshot_latest_dir=snapshot_latest_dir,
        snapshot_latest_db=snapshot_latest_dir / "shop.db",
        snapshot_latest_lockfile=snapshot_latest_dir / "requirements.lock",
        journal_path=backups_dir / "journal.jsonl",
        trusted_dir=trusted_dir,
        manifest_path=trusted_dir / "manifest.json",
        runs_dir=root / "runs",
    )


def generate_orders() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Generate deterministic confirmed orders and a few non-confirmed orders."""
    confirmed: list[dict[str, Any]] = []
    for i in range(1, NUM_CONFIRMED_ORDERS + 1):
        ts = BASE_TIMESTAMP + timedelta(seconds=(i - 1) * ORDER_INTERVAL_SECONDS)
        amount = round(19.99 + ((i * 13) % 180) + ((i % 7) * 0.5), 2)
        confirmed.append(
            {
                "id": f"ORD-{i:04d}",
                "customer": CUSTOMERS[(i - 1) % len(CUSTOMERS)],
                "amount": amount,
                "status": "confirmed",
                "created_at": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
        )

    non_confirmed: list[dict[str, Any]] = []
    statuses = ("pending", "cancelled", "pending", "cancelled", "pending")
    offsets = (20, 60, 95, 110, 118)
    for idx, (st, offset) in enumerate(zip(statuses, offsets), start=1):
        ts = BASE_TIMESTAMP + timedelta(seconds=offset * ORDER_INTERVAL_SECONDS + 15)
        non_confirmed.append(
            {
                "id": f"ORD-TMP-{idx:02d}",
                "customer": CUSTOMERS[(idx * 3) % len(CUSTOMERS)],
                "amount": round(45.00 + idx * 12.5, 2),
                "status": st,
                "created_at": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
        )
    return confirmed, non_confirmed


def load_policy_baseline(policy_baseline_path: Path = POLICY_BASELINE_PATH) -> list[dict[str, Any]]:
    data = json.loads(policy_baseline_path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("Policy baseline must be a JSON list")
    return data


def _populate_db(db_path: Path, orders: list[dict[str, Any]], policies: list[dict[str, Any]]) -> None:
    if db_path.exists():
        db_path.unlink()
    init_db(db_path)
    insert_orders(db_path, orders)
    replace_policies(db_path, policies)


def seed_sandbox(
    sandbox_dir: Path = DEFAULT_SANDBOX_DIR,
    hmac_key: str | None = None,
    policy_baseline_path: Path = POLICY_BASELINE_PATH,
    clean: bool = True,
    missing_orders_in_old_snapshot: int = DEFAULT_MISSING_ORDERS_IN_OLD_SNAPSHOT,
) -> SandboxLayout:
    """Create a fresh seeded sandbox with live DB, snapshots, journal, and trusted manifest."""
    layout = get_sandbox_layout(sandbox_dir)
    key = get_hmac_key(hmac_key)
    policies = load_policy_baseline(policy_baseline_path)
    if (
        isinstance(missing_orders_in_old_snapshot, bool)
        or not isinstance(missing_orders_in_old_snapshot, int)
        or not 0 <= missing_orders_in_old_snapshot <= NUM_CONFIRMED_ORDERS
    ):
        raise ValueError(
            "missing_orders_in_old_snapshot must be an integer from 0 to "
            f"{NUM_CONFIRMED_ORDERS}."
        )

    if clean and layout.root.exists():
        # Safety check: only delete strictly inside sandbox_dir itself (never parent dirs)
        if layout.root.name != "sandbox" and "tmp" not in str(layout.root).lower() and "pytest" not in str(layout.root).lower():
            # Allow explicit temp dirs created by tests or folders named sandbox
            ensure_within_dir(layout.root, layout.root)
        for child in list(layout.root.iterdir()):
            ensure_within_dir(child, layout.root)
            if child.is_dir():
                shutil.rmtree(child)
            else:
                child.unlink()

    for directory in (
        layout.live_dir,
        layout.snapshot_old_dir,
        layout.snapshot_latest_dir,
        layout.trusted_dir,
        layout.runs_dir,
    ):
        ensure_within_dir(directory, layout.root)
        directory.mkdir(parents=True, exist_ok=True)

    confirmed_orders, non_confirmed_orders = generate_orders()
    all_orders = confirmed_orders + non_confirmed_orders

    retained_orders = NUM_CONFIRMED_ORDERS - missing_orders_in_old_snapshot
    cutoff_ts = (
        confirmed_orders[retained_orders - 1]["created_at"]
        if retained_orders
        else (BASE_TIMESTAMP - timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    old_snapshot_orders = [o for o in all_orders if o["created_at"] <= cutoff_ts]
    journal_orders = [o for o in all_orders if o["created_at"] > cutoff_ts]

    # Populate old snapshot with the configured recent-order gap.
    _populate_db(layout.snapshot_old_db, old_snapshot_orders, policies)
    layout.snapshot_old_lockfile.write_text(LOCKFILE_VULNERABLE, encoding="utf-8")

    # Populate latest snapshot (all 120 confirmed orders + non-confirmed; vulnerable lockfile)
    _populate_db(layout.snapshot_latest_db, all_orders, policies)
    layout.snapshot_latest_lockfile.write_text(LOCKFILE_VULNERABLE, encoding="utf-8")

    # Populate live DB (identical to latest pre-incident)
    _populate_db(layout.live_db, all_orders, policies)
    layout.live_lockfile.write_text(LOCKFILE_VULNERABLE, encoding="utf-8")

    # Write transaction journal for orders after old snapshot cutoff
    journal_lines = [
        json.dumps({"op": "upsert_order", "order": order}, sort_keys=True)
        for order in sorted(journal_orders, key=lambda o: o["created_at"])
    ]
    layout.journal_path.write_text("\n".join(journal_lines) + "\n", encoding="utf-8")

    # Write trusted integrity manifest OUTSIDE live/backup directories
    ensure_within_dir(layout.manifest_path, layout.root)
    write_manifest(layout.manifest_path, confirmed_orders, key)

    return layout


if __name__ == "__main__":
    result = seed_sandbox()
    print(f"Seeded sandbox at: {result.root}")
    print(f"  live DB: {result.live_db}")
    print(f"  snapshot_old DB: {result.snapshot_old_db}")
    print(f"  snapshot_latest DB: {result.snapshot_latest_db}")
    print(f"  journal: {result.journal_path}")
    print(f"  trusted manifest: {result.manifest_path}")
