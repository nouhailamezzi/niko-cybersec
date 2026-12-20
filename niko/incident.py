"""Incident simulator (simulated ransomware file corruption inside ./sandbox only)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from niko.config import ensure_within_dir
from niko.shop.seed import SandboxLayout

CORRUPTION_HEADER = b"NIKO-SIMULATED-RANSOMWARE-CORRUPTION\x00"


def simulate_ransomware_incident(layout: SandboxLayout) -> dict[str, Any]:
    """Corrupt the live SQLite DB file inside the isolated sandbox.

    Strictly verifies that all modified paths stay within `layout.root`.
    Never touches backups, trusted manifest, or any file outside the sandbox.
    """
    live_db = ensure_within_dir(layout.live_db, layout.root)
    if not live_db.exists():
        raise FileNotFoundError(f"Live DB not found at {live_db}")

    original_size = live_db.stat().st_size
    # Overwrite live DB with deterministic simulated corruption payload
    payload = CORRUPTION_HEADER + (b"\xde\xad\xbe\xef" * 128)
    live_db.write_bytes(payload)

    note_path = ensure_within_dir(layout.live_dir / "INCIDENT_NOTE.txt", layout.root)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    note_path.write_text(
        "SIMULATED INCIDENT (GenHacks 2026 - NIKO CyberSec)\n"
        f"Timestamp: {timestamp}\n"
        "Target: sandbox/live/shop.db\n"
        "Effect: live SQLite database overwritten with non-SQLite bytes.\n"
        "Safety: synthetic simulation only; no real malware or encryption.\n",
        encoding="utf-8",
    )

    marker = {
        "simulated": True,
        "type": "db_file_corruption",
        "target": str(live_db.relative_to(layout.root)),
        "original_size_bytes": original_size,
        "corrupted_size_bytes": len(payload),
        "timestamp": timestamp,
    }
    marker_path = ensure_within_dir(layout.live_dir / "incident.json", layout.root)
    marker_path.write_text(json.dumps(marker, indent=2), encoding="utf-8")
    return marker
