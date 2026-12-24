"""Apply fixed-list, repairable damage to incident-mode restore sources."""

from __future__ import annotations

import json
from pathlib import Path

from niko.config import ADVISORIES_PATH
from niko.shop.db import connect_db, fetch_orders
from niko.shop.seed import INCOMPATIBLE_VULNERABLE_LIB_VERSION, SandboxLayout
from niko.strategies import _disable_policy, _patch_lockfile

_MISSING_CONFIRMED_ORDERS = 5


def apply_incident_damage(
    layout: SandboxLayout,
    faults: list[str],
    *,
    advisories_path: Path = ADVISORIES_PATH,
) -> None:
    """Inject selected damage into restore sources, not into subsequent repairs."""
    selected_faults = set(faults)
    if "vulnerable_restore" in selected_faults:
        advisories = json.loads(advisories_path.read_text(encoding="utf-8"))
        advisory = next(
            (
                item
                for item in advisories
                if str(item.get("package", "")).lower() == "vulnerable-lib"
                and item.get("vulnerable_versions")
            ),
            None,
        )
        if advisory is None:
            raise ValueError("No vulnerable version is configured for vulnerable-lib.")
        _patch_lockfile(
            layout.snapshot_latest_lockfile,
            "vulnerable-lib",
            str(advisory["vulnerable_versions"][0]),
        )

    if "missing_transactions" in selected_faults:
        confirmed_orders = fetch_orders(
            layout.snapshot_latest_db,
            status="confirmed",
        )
        missing_ids = [
            str(order["id"])
            for order in sorted(
                confirmed_orders,
                key=lambda order: str(order["created_at"]),
                reverse=True,
            )[:_MISSING_CONFIRMED_ORDERS]
        ]
        if len(missing_ids) != _MISSING_CONFIRMED_ORDERS:
            raise RuntimeError("The incident snapshot does not contain enough confirmed orders.")
        with connect_db(layout.snapshot_latest_db) as connection:
            connection.executemany(
                "DELETE FROM orders WHERE id = ?",
                [(order_id,) for order_id in missing_ids],
            )

    if "policy_disabled" in selected_faults:
        for db_path in (layout.snapshot_latest_db, layout.snapshot_old_db):
            if not _disable_policy(db_path, "/admin/export"):
                raise RuntimeError("The incident snapshot has no /admin/export policy.")

    if "incompatible_patch" in selected_faults:
        _patch_lockfile(
            layout.snapshot_latest_lockfile,
            "vulnerable-lib",
            INCOMPATIBLE_VULNERABLE_LIB_VERSION,
        )
