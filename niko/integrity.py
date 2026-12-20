"""HMAC-SHA256 integrity manifest helpers."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

ORDER_CANONICAL_FIELDS = ("id", "customer", "amount", "status", "created_at")


def canonical_order_payload(order: dict[str, Any]) -> bytes:
    """Serialize an order's canonical fields deterministically for HMAC signing."""
    normalized = {
        "id": str(order["id"]),
        "customer": str(order["customer"]),
        "amount": round(float(order["amount"]), 2),
        "status": str(order["status"]),
        "created_at": str(order["created_at"]),
    }
    return json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_order_hmac(order: dict[str, Any], key: str) -> str:
    """Compute hex-encoded HMAC-SHA256 for a single order."""
    return hmac.new(
        key.encode("utf-8"),
        canonical_order_payload(order),
        hashlib.sha256,
    ).hexdigest()


def compute_manifest_hmac(orders_entries: list[dict[str, Any]], key: str) -> str:
    """Compute hex-encoded HMAC-SHA256 over the sorted manifest order entries."""
    sorted_entries = sorted(orders_entries, key=lambda e: str(e["order"]["id"]))
    payload = json.dumps(sorted_entries, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(key.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def build_manifest(confirmed_orders: list[dict[str, Any]], key: str) -> dict[str, Any]:
    """Build a signed integrity manifest for all confirmed orders."""
    entries: list[dict[str, Any]] = []
    for order in sorted(confirmed_orders, key=lambda o: str(o["id"])):
        clean_order = {
            "id": str(order["id"]),
            "customer": str(order["customer"]),
            "amount": round(float(order["amount"]), 2),
            "status": str(order["status"]),
            "created_at": str(order["created_at"]),
        }
        entries.append(
            {
                "order": clean_order,
                "hmac": compute_order_hmac(clean_order, key),
            }
        )
    return {
        "algorithm": "HMAC-SHA256",
        "orders": entries,
        "manifest_hmac": compute_manifest_hmac(entries, key),
    }


def write_manifest(manifest_path: Path, confirmed_orders: list[dict[str, Any]], key: str) -> dict[str, Any]:
    """Create and write a signed manifest JSON file outside the tested system."""
    manifest = build_manifest(confirmed_orders, key)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def load_and_verify_manifest(manifest_path: Path, key: str) -> tuple[bool, dict[str, Any] | None, str]:
    """Read and verify the trusted manifest.

    Returns (ok, manifest_dict_or_none, detail_message).
    """
    if not manifest_path.exists():
        return False, None, f"Trusted manifest not found at {manifest_path.name}"

    try:
        raw = manifest_path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except Exception as exc:
        return False, None, f"Trusted manifest could not be parsed: {exc}"

    if not isinstance(data, dict):
        return False, None, "Trusted manifest root must be a JSON object"

    entries = data.get("orders")
    expected_manifest_hmac = data.get("manifest_hmac")
    if not isinstance(entries, list) or not isinstance(expected_manifest_hmac, str):
        return False, None, "Trusted manifest missing required 'orders' or 'manifest_hmac' fields"

    try:
        actual_manifest_hmac = compute_manifest_hmac(entries, key)
    except Exception as exc:
        return False, None, f"Trusted manifest entries invalid: {exc}"

    if not hmac.compare_digest(actual_manifest_hmac, expected_manifest_hmac):
        return False, None, "Trusted manifest HMAC verification failed (possible tampering or wrong key)"

    for entry in entries:
        if not isinstance(entry, dict) or "order" not in entry or "hmac" not in entry:
            return False, None, "Trusted manifest contains malformed order entry"
        order = entry["order"]
        order_hmac = entry["hmac"]
        if not isinstance(order, dict) or not isinstance(order_hmac, str):
            return False, None, "Trusted manifest order entry has invalid types"
        expected_order_hmac = compute_order_hmac(order, key)
        if not hmac.compare_digest(expected_order_hmac, order_hmac):
            return False, None, f"Order HMAC verification failed inside manifest for order {order.get('id')}"

    return True, data, f"Trusted manifest verified ({len(entries)} confirmed orders)"
