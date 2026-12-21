"""Read-only, bounded detection for uploaded logs and dependency manifests."""

from __future__ import annotations

import json
import hashlib
import re
from http.client import HTTPException
from pathlib import Path
from typing import Any
from urllib.request import Request, urlopen

if __package__:
    from .guided_assistant import redact_sensitive_text
else:
    from guided_assistant import redact_sensitive_text

ROOT = Path(__file__).resolve().parents[1]
ADVISORIES_PATH = ROOT / "data" / "advisories.json"
OSV_QUERY_BATCH_URL = "https://api.osv.dev/v1/querybatch"
MAX_DETECTION_FILE_BYTES = 1_000_000
OSV_BATCH_SIZE = 1_000
OSV_TIMEOUT_SECONDS = 8

_REQUIREMENT_PIN = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[A-Za-z0-9_,.-]+\])?"
    r"\s*==\s*([A-Za-z0-9][A-Za-z0-9.!+_-]*)\s*$"
)
_FAILED_LOGIN = re.compile(
    r"(?:\b(?:failed|failure|invalid|unsuccessful)\b.{0,50}"
    r"\b(?:login|log[- ]?in|auth(?:entication)?|password)\b|"
    r"\b(?:login|log[- ]?in|auth(?:entication)?|password)\b.{0,50}"
    r"\b(?:failed|failure|invalid|unsuccessful)\b)",
    re.IGNORECASE,
)
_ADMIN_ACCESS = re.compile(
    r"(?:\b(?:GET|POST|PUT|PATCH|DELETE)\s+/admin(?:/|\b)|"
    r"\badmin(?:istrator)?\b.{0,50}\b(?:accessed|request|login|endpoint)\b)",
    re.IGNORECASE,
)
_SERVER_ERROR = re.compile(
    r"(?:\b(?:returned|response|status|HTTP)\s*(?:code\s*)?[=:]?\s*5\d{2}\b|"
    r"\bHTTP/\d(?:\.\d)?\s+5\d{2}\b|[\"']\s*5\d{2}\b|"
    r"\b(?:internal )?server error\b)",
    re.IGNORECASE,
)
_DATABASE_CORRUPTION = re.compile(
    r"(?:database disk image is malformed|"
    r"database.{0,50}\b(?:corrupt(?:ed|ion)?|malformed|checksum mismatch)\b|"
    r"\b(?:corrupt(?:ed|ion)?|malformed).{0,50}database\b|"
    r"\bintegrity check failed\b)",
    re.IGNORECASE,
)


class DetectorError(ValueError):
    """Raised when local detector data is unavailable or invalid."""


def _safe_filename(filename: str) -> str:
    name = Path(filename.replace("\\", "/")).name
    return redact_sensitive_text(re.sub(r"[\x00-\x1f\x7f]", "_", name))


def _finding(
    *,
    problem: str,
    filename: str,
    line: int,
    severity: str,
    status: str,
    source: str,
    evidence: str,
) -> dict[str, Any]:
    finding = {
        "problem": redact_sensitive_text(problem),
        "file": _safe_filename(filename),
        "line": line,
        "severity": severity,
        "status": status,
        "source": source,
        "evidence": redact_sensitive_text(evidence[:300]),
    }
    fingerprint = json.dumps(finding, sort_keys=True, ensure_ascii=False)
    finding["id"] = hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:16]
    return finding


def _log_findings(filename: str, text: str) -> list[dict[str, Any]]:
    lines = text.splitlines()
    rules = (
        (
            "repeated failed logins",
            _FAILED_LOGIN,
            3,
            "High",
            lambda count: f"{count} failed login or authentication events were logged.",
        ),
        (
            "admin access",
            _ADMIN_ACCESS,
            1,
            "Medium",
            lambda count: f"{count} admin access event(s) were logged.",
        ),
        (
            "server errors",
            _SERVER_ERROR,
            1,
            "Medium",
            lambda count: f"{count} server error event(s) were logged.",
        ),
        (
            "database corruption",
            _DATABASE_CORRUPTION,
            1,
            "Critical",
            lambda count: f"{count} database corruption indicator(s) were logged.",
        ),
    )
    findings: list[dict[str, Any]] = []
    for label, pattern, threshold, severity, describe in rules:
        matches = [
            (line_number, line)
            for line_number, line in enumerate(lines, start=1)
            if pattern.search(line)
        ]
        if len(matches) < threshold:
            continue
        line_number, evidence = matches[0]
        findings.append(
            _finding(
                problem=describe(len(matches)),
                filename=filename,
                line=line_number,
                severity=severity,
                status="confirmed",
                source=f"Fixed log rule: {label}",
                evidence=evidence,
            )
        )
    return findings


def _normalize_package_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _parse_requirements(filename: str, text: str) -> tuple[list[dict[str, Any]], list[str]]:
    packages: list[dict[str, Any]] = []
    not_checked: list[str] = []
    for line_number, original_line in enumerate(text.splitlines(), start=1):
        line = re.split(r"\s+#", original_line, maxsplit=1)[0].strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        match = _REQUIREMENT_PIN.fullmatch(line)
        if not match:
            not_checked.append(
                f"{_safe_filename(filename)}:{line_number} is not an exact == version pin."
            )
            continue
        packages.append(
            {
                "name": _normalize_package_name(match.group(1)),
                "version": match.group(2),
                "ecosystem": "PyPI",
                "file": filename,
                "line": line_number,
                "evidence": original_line.strip(),
            }
        )
    return packages, not_checked


def _find_json_key_line(lines: list[str], key: str, start: int = 0) -> tuple[int, int]:
    marker = json.dumps(key)
    for index in range(start, len(lines)):
        if marker in lines[index]:
            return index + 1, index + 1
    return 1, start


def _package_lock_entries(filename: str, text: str) -> tuple[list[dict[str, Any]], list[str]]:
    try:
        lockfile = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{_safe_filename(filename)} is not valid JSON.") from exc
    if not isinstance(lockfile, dict):
        raise ValueError(f"{_safe_filename(filename)} must contain a JSON object.")

    packages: list[dict[str, Any]] = []
    lines = text.splitlines()
    not_checked: list[str] = []
    package_records = lockfile.get("packages")
    if isinstance(package_records, dict):
        for path, details in package_records.items():
            if not isinstance(path, str) or not path or not isinstance(details, dict):
                continue
            package_name = details.get("name")
            if not isinstance(package_name, str) or not package_name:
                marker = "node_modules/"
                package_name = path.rsplit(marker, 1)[-1] if marker in path else ""
            version = details.get("version")
            if not package_name or not isinstance(version, str) or not version:
                continue
            line_number, _ = _find_json_key_line(lines, path)
            packages.append(
                {
                    "name": _normalize_package_name(package_name),
                    "version": version,
                    "ecosystem": "npm",
                    "file": filename,
                    "line": line_number,
                    "evidence": f"{package_name}@{version}",
                }
            )
        return packages, not_checked

    dependencies = lockfile.get("dependencies")
    if not isinstance(dependencies, dict):
        return packages, ["package-lock.json has no supported packages or dependencies section."]

    cursor = 0

    def visit(items: dict[str, Any]) -> None:
        nonlocal cursor
        for package_name, details in items.items():
            if not isinstance(details, dict):
                continue
            line_number, cursor = _find_json_key_line(lines, package_name, cursor)
            version = details.get("version")
            if isinstance(version, str) and version:
                packages.append(
                    {
                        "name": _normalize_package_name(package_name),
                        "version": version,
                        "ecosystem": "npm",
                        "file": filename,
                        "line": line_number,
                        "evidence": f"{package_name}@{version}",
                    }
                )
            nested = details.get("dependencies")
            if isinstance(nested, dict):
                visit(nested)

    visit(dependencies)
    return packages, not_checked


def _query_osv_batch(queries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    request = Request(
        OSV_QUERY_BATCH_URL,
        data=json.dumps({"queries": queries}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(request, timeout=OSV_TIMEOUT_SECONDS) as response:
        result = json.loads(response.read().decode("utf-8"))
    if not isinstance(result, dict) or not isinstance(result.get("results"), list):
        raise ValueError("OSV returned an invalid batch response.")
    if len(result["results"]) != len(queries):
        raise ValueError("OSV response did not match the submitted query count.")
    if not all(isinstance(item, dict) for item in result["results"]):
        raise ValueError("OSV returned an invalid result item.")
    return result["results"]


def _local_advisories(path: Path) -> list[dict[str, Any]]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DetectorError("The local advisory fallback could not be read.") from exc
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise DetectorError("The local advisory fallback has an invalid format.")
    return value


def _dependency_findings(
    packages: list[dict[str, Any]],
    *,
    osv_query: Any = _query_osv_batch,
    advisory_path: Path = ADVISORIES_PATH,
) -> tuple[list[dict[str, Any]], str, list[str]]:
    if not packages:
        return [], "Not queried (no exact package versions found).", []

    queries = [
        {
            "package": {"name": package["name"], "ecosystem": package["ecosystem"]},
            "version": package["version"],
        }
        for package in packages
    ]
    try:
        results: list[dict[str, Any]] = []
        for start in range(0, len(queries), OSV_BATCH_SIZE):
            batch = queries[start : start + OSV_BATCH_SIZE]
            results.extend(osv_query(batch))
        if len(results) != len(packages):
            raise ValueError("OSV response count did not match queried packages.")
        for result in results:
            vulnerabilities = result.get("vulns", [])
            if not isinstance(vulnerabilities, list) or not all(
                isinstance(item, dict) for item in vulnerabilities
            ):
                raise ValueError("OSV returned an invalid vulnerability list.")
    except (HTTPException, OSError, TimeoutError, ValueError, TypeError):
        advisories = _local_advisories(advisory_path)
        findings = []
        for package in packages:
            for advisory in advisories:
                if (
                    str(advisory.get("package", "")).lower()
                    != package["name"].lower()
                    or str(advisory.get("ecosystem", "")).lower()
                    != package["ecosystem"].lower()
                    or package["version"]
                    not in {str(version) for version in advisory.get("vulnerable_versions", [])}
                ):
                    continue
                findings.append(
                    _finding(
                        problem=(
                            f"{package['name']} {package['version']} matches local advisory "
                            f"{advisory.get('id', 'unknown')}."
                        ),
                        filename=package["file"],
                        line=package["line"],
                        severity=str(advisory.get("severity", "Unknown")).title(),
                        status="confirmed",
                        source="Local data/advisories.json",
                        evidence=package["evidence"],
                    )
                )
        return (
            findings,
            "Local data/advisories.json (OSV API unavailable).",
            ["Online OSV data was unavailable; local advisories were used instead."],
        )

    findings = []
    for package, result in zip(packages, results):
        vulns = result.get("vulns", [])
        for vulnerability in vulns:
            if not isinstance(vulnerability, dict):
                continue
            database_specific = vulnerability.get("database_specific")
            database_specific = database_specific if isinstance(database_specific, dict) else {}
            severity = str(database_specific.get("severity", "Unknown")).title()
            summary = vulnerability.get("summary") or vulnerability.get("id") or "OSV advisory"
            findings.append(
                _finding(
                    problem=f"{package['name']} {package['version']}: {summary}",
                    filename=package["file"],
                    line=package["line"],
                    severity=severity,
                    status="confirmed",
                    source="OSV API",
                    evidence=package["evidence"],
                )
            )
    return findings, "OSV API", []


def detect_uploaded_files(
    files: list[tuple[str, bytes]],
    *,
    skipped_files: list[tuple[str, int]] | None = None,
    osv_query: Any = _query_osv_batch,
    advisory_path: Path = ADVISORIES_PATH,
) -> dict[str, Any]:
    """Inspect bounded uploaded files without executing them or sending their contents online."""
    findings: list[dict[str, Any]] = []
    packages: list[dict[str, Any]] = []
    not_checked = [
        "Other log patterns and vulnerabilities not present in the selected advisory source."
    ]
    warnings: list[str] = []
    checked_files: list[str] = []
    log_files_seen = 0
    dependency_files_seen = 0

    for filename, size in skipped_files or []:
        not_checked.append(
            f"{_safe_filename(filename)} was not checked because it exceeds the "
            f"{MAX_DETECTION_FILE_BYTES:,}-byte file limit ({size:,} bytes)."
        )

    for original_name, content in files:
        filename = _safe_filename(original_name)
        if len(content) > MAX_DETECTION_FILE_BYTES:
            not_checked.append(
                f"{filename} was not checked because it exceeds the "
                f"{MAX_DETECTION_FILE_BYTES:,}-byte file limit."
            )
            continue
        try:
            text = content.decode("utf-8-sig")
        except UnicodeDecodeError:
            warnings.append(f"{filename} was skipped because it is not valid UTF-8 text.")
            not_checked.append(f"{filename} was not checked because it could not be decoded.")
            continue

        checked_files.append(filename)
        basename = filename.lower()
        if basename == "requirements.txt":
            dependency_files_seen += 1
            parsed, skipped = _parse_requirements(filename, text)
            packages.extend(parsed)
            not_checked.extend(skipped)
        elif basename == "package-lock.json":
            dependency_files_seen += 1
            try:
                parsed, skipped = _package_lock_entries(filename, text)
            except ValueError as exc:
                warnings.append(str(exc))
                not_checked.append(f"{filename} was not checked because it is invalid JSON.")
            else:
                packages.extend(parsed)
                not_checked.extend(skipped)
        elif Path(filename).suffix.lower() in {".log", ".txt", ".json", ".jsonl", ".out"}:
            log_files_seen += 1
            findings.extend(_log_findings(filename, text))
        else:
            not_checked.append(f"{filename} has an unsupported file type.")

    dependency_findings, dependency_source, dependency_warnings = _dependency_findings(
        packages,
        osv_query=osv_query,
        advisory_path=advisory_path,
    )
    findings.extend(dependency_findings)
    warnings.extend(dependency_warnings)

    if log_files_seen == 0:
        not_checked.append("Log rules were not run because no supported log file was uploaded.")
    if dependency_files_seen == 0:
        not_checked.append(
            "Dependency versions were not checked because no supported manifest was uploaded."
        )
    if not packages and dependency_files_seen:
        not_checked.append(
            "No exact package versions were found; range-only and unpinned dependencies were skipped."
        )

    findings.sort(key=lambda item: (item["file"].lower(), item["line"], item["problem"]))
    return {
        "findings": findings,
        "source_used": dependency_source,
        "checked_files": checked_files,
        "not_checked": not_checked,
        "warnings": warnings,
    }


def input_fingerprint(
    description: str,
    files: list[tuple[str, bytes]],
    skipped_files: list[tuple[str, int]] | None = None,
) -> str:
    """Hash current inputs so stale findings cannot be reused after edits."""
    digest = hashlib.sha256()
    digest.update(description.encode("utf-8"))
    for filename, content in files:
        digest.update(b"\0")
        digest.update(filename.encode("utf-8"))
        digest.update(b"\0")
        digest.update(content)
    for filename, size in skipped_files or []:
        digest.update(b"\0")
        digest.update(filename.encode("utf-8"))
        digest.update(str(size).encode("ascii"))
    return digest.hexdigest()
