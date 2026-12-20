"""Report JSON schema validation helpers."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from niko.config import REPORT_SCHEMA_PATH

_ISO_UTC_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)


def load_report_schema(schema_path: Path = REPORT_SCHEMA_PATH) -> dict[str, Any]:
    return json.loads(schema_path.read_text(encoding="utf-8"))


def validate_report(report: dict[str, Any], schema_path: Path = REPORT_SCHEMA_PATH) -> None:
    """Validate a report dict against schema/report.schema.json. Raises ValueError on error."""
    schema = load_report_schema(schema_path)
    format_checker = FormatChecker()
    validator = Draft202012Validator(schema, format_checker=format_checker)
    errors = sorted(validator.iter_errors(report), key=lambda e: list(e.path))
    if errors:
        messages = [f"{'.'.join(str(p) for p in err.path) or '<root>'}: {err.message}" for err in errors]
        raise ValueError("Report failed schema validation: " + "; ".join(messages))

    # Ensure generated_at matches RFC 3339 even when optional jsonschema format extras are absent.
    generated_at = report.get("generated_at", "")
    if not isinstance(generated_at, str) or not _ISO_UTC_RE.match(generated_at):
        raise ValueError(f"Invalid RFC 3339 timestamp for generated_at: {generated_at!r}")
