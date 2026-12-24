"""Shared paths, constants, and safety helpers for NIKO CyberSec."""

from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data"
SCHEMA_DIR = REPO_ROOT / "schema"
DEFAULT_SANDBOX_DIR = REPO_ROOT / "sandbox"
DEFAULT_REPORTS_DIR = REPO_ROOT / "reports"

ADVISORIES_PATH = DATA_DIR / "advisories.json"
POLICY_BASELINE_PATH = DATA_DIR / "policy_baseline.json"
CONSTRAINTS_PATH = DATA_DIR / "constraints.json"
REPORT_SCHEMA_PATH = SCHEMA_DIR / "report.schema.json"
INCIDENT_SPEC_SCHEMA_PATH = SCHEMA_DIR / "incident.schema.json"
PLAN_SCHEMA_PATH = SCHEMA_DIR / "plan.schema.json"

DEFAULT_RTO_SECONDS = 60.0
DEFAULT_RPO_SECONDS = 300.0

DEMO_HMAC_KEY = "niko-local-demo-hmac-key-do-not-use-in-prod"

def get_hmac_key(explicit_key: str | None = None) -> str:
    """Return HMAC key from explicit argument, NIKO_HMAC_KEY env var, or local demo fallback."""
    if explicit_key:
        return explicit_key
    env_key = os.environ.get("NIKO_HMAC_KEY", "").strip()
    if env_key:
        return env_key
    return DEMO_HMAC_KEY


def ensure_within_dir(path: Path, base_dir: Path) -> Path:
    """Resolve both paths and raise ValueError if `path` escapes `base_dir`."""
    resolved_base = base_dir.resolve()
    resolved_path = path.resolve()
    if resolved_path != resolved_base and resolved_base not in resolved_path.parents:
        raise ValueError(
            f"Safety violation: path '{resolved_path}' is outside sandbox '{resolved_base}'"
        )
    return resolved_path
