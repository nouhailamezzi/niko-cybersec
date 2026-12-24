"""Read-only, bounded detection for uploaded logs and dependency manifests."""

from __future__ import annotations

import hashlib
import json
import re
from http.client import HTTPException
from pathlib import Path
from typing import Any
from urllib.parse import quote
from urllib.request import Request, urlopen

if __package__:
    from .guided_assistant import redact_sensitive_text
else:
    from guided_assistant import redact_sensitive_text

ROOT = Path(__file__).resolve().parents[1]
ADVISORIES_PATH = ROOT / "data" / "advisories.json"
OSV_QUERY_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULNERABILITY_URL = "https://api.osv.dev/v1/vulns/"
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
_ADMIN_DENIED = re.compile(
    r"(?:^|\s)(?:401|403)\b|\b(?:denied|forbidden|blocked|unauthorized)\b",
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
_EXPLICIT_DATABASE_ERROR = re.compile(
    r"(?:database disk image is malformed|"
    r"(?:database|sqlite).{0,50}\b(?:corrupt(?:ed)?|corruption detected|"
    r"malformed|checksum mismatch|integrity check failed)\b|"
    r"\b(?:corrupt(?:ed)?|corruption detected|malformed|checksum mismatch|"
    r"integrity check failed).{0,50}\b(?:database|sqlite)\b)",
    re.IGNORECASE,
)
_NEGATION_SUBJECT = re.compile(
    r"\b(?:failed|failure|invalid|unsuccessful|login|log[- ]?in|auth(?:entication)?|"
    r"password|admin|access|server error|5\d{2}|database|db|corrupt(?:ion|ed)?|"
    r"malformed|checksum mismatch|integrity check)\b",
    re.IGNORECASE,
)
_NEGATION_PREFIX = re.compile(
    r"(?:\b(?:no|none|not|without|never|zero|negative)\b|(?<![.\w:/=-])0(?![.\w:/-]))",
    re.IGNORECASE,
)
_USER_NOT_FOUND = re.compile(
    r"\b(?:user(?:name)?|account)\s+not\s+found\b",
    re.IGNORECASE,
)
_NEGATION_SUFFIX = re.compile(
    r"\b(?:none(?: found)?|not found|not detected|not present|absent|ruled out|"
    r"passed|healthy|normal|successful|success|no issues|no errors|"
    r"(?:count|events?|attempts?)\s*[:=]?\s*0)\b",
    re.IGNORECASE,
)
_HEALTHY_LINE = re.compile(
    r"\b(?:healthy|health check passed|all checks? passed|no issues found|no errors found|"
    r"no problems found)\b",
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
    summary: str = "unknown",
    fixed_version: str = "unknown",
    nearby_log_context: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    finding = {
        "problem": redact_sensitive_text(problem),
        "file": _safe_filename(filename),
        "line": line,
        "severity": severity,
        "status": status,
        "source": source,
        "evidence": redact_sensitive_text(evidence[:300]),
        "summary": redact_sensitive_text(summary),
        "fixed_version": redact_sensitive_text(fixed_version),
    }
    if nearby_log_context is not None:
        finding["nearby_log_context"] = nearby_log_context
    fingerprint = json.dumps(finding, sort_keys=True, ensure_ascii=False)
    finding["id"] = hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:16]
    return finding


def _is_negated_or_healthy(line: str) -> bool:
    if _HEALTHY_LINE.search(line):
        return True
    # Preserve real auth/error lines that include "user not found" as a failure reason.
    sanitized = _USER_NOT_FOUND.sub("user missing", line)
    subjects = list(_NEGATION_SUBJECT.finditer(sanitized))
    for subject in subjects:
        before = sanitized[max(0, subject.start() - 60) : subject.start()]
        after = sanitized[subject.end() : subject.end() + 60]
        if _NEGATION_PREFIX.search(before) or _NEGATION_SUFFIX.search(after):
            return True
    return False


def _nearby_log_context(lines: list[str], line_number: int) -> list[dict[str, Any]]:
    start = max(1, line_number - 10)
    end = min(len(lines), line_number + 3)
    return [
        {
            "line": index,
            "text": redact_sensitive_text(lines[index - 1])[:500],
        }
        for index in range(start, end + 1)
    ]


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
            "admin endpoint requests",
            _ADMIN_ACCESS,
            1,
            "Medium",
            lambda count: f"{count} admin endpoint request(s) were logged.",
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
            if pattern.search(line) and not _is_negated_or_healthy(line)
        ]
        if len(matches) < threshold:
            continue
        if label == "database corruption":
            match_groups = [
                (
                    [
                        item
                        for item in matches
                        if not _EXPLICIT_DATABASE_ERROR.search(item[1])
                    ],
                    "suspected",
                ),
                (
                    [
                        item
                        for item in matches
                        if _EXPLICIT_DATABASE_ERROR.search(item[1])
                    ],
                    "confirmed",
                ),
            ]
        elif label == "admin endpoint requests":
            match_groups = [
                (
                    [item for item in matches if _ADMIN_DENIED.search(item[1])],
                    "suspected",
                ),
                (
                    [item for item in matches if not _ADMIN_DENIED.search(item[1])],
                    "suspected",
                ),
            ]
        else:
            match_groups = [(matches, "suspected")]

        for grouped_matches, status in match_groups:
            if not grouped_matches:
                continue
            line_number, evidence = grouped_matches[0]
            if label == "admin endpoint requests":
                if _ADMIN_DENIED.search(evidence):
                    problem = (
                        f"{len(grouped_matches)} denied admin endpoint request attempt(s) "
                        "were logged; access is not confirmed."
                    )
                    source = "Fixed log rule: admin endpoint access attempt"
                else:
                    problem = (
                        f"{len(grouped_matches)} admin endpoint request(s) were logged; "
                        "access is not confirmed."
                    )
                    source = "Fixed log rule: admin endpoint request"
            else:
                problem = describe(len(grouped_matches))
                source = f"Fixed log rule: {label}"
            findings.append(
                _finding(
                    problem=problem,
                    filename=filename,
                    line=line_number,
                    severity=severity,
                    status=status,
                    source=source,
                    evidence=evidence,
                    nearby_log_context=_nearby_log_context(lines, line_number),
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
        if packages:
            return packages, not_checked

    dependencies = lockfile.get("dependencies")
    if not isinstance(dependencies, dict):
        if isinstance(package_records, dict):
            return packages, not_checked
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


def _query_osv_vulnerability(vulnerability_id: str) -> dict[str, Any]:
    request = Request(
        OSV_VULNERABILITY_URL + quote(vulnerability_id, safe=""),
        headers={"Accept": "application/json"},
        method="GET",
    )
    with urlopen(request, timeout=OSV_TIMEOUT_SECONDS) as response:
        result = json.loads(response.read().decode("utf-8"))
    if not isinstance(result, dict):
        raise ValueError("OSV returned an invalid vulnerability detail.")
    return result


def _local_advisories(path: Path) -> list[dict[str, Any]]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DetectorError("The local advisory fallback could not be read.") from exc
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise DetectorError("The local advisory fallback has an invalid format.")
    return value


def _local_dependency_findings(
    packages: list[dict[str, Any]],
    advisories: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    findings = []
    for package in packages:
        for advisory in advisories:
            versions = advisory.get("vulnerable_versions", [])
            if not isinstance(versions, list):
                continue
            if (
                str(advisory.get("package", "")).lower()
                != package["name"].lower()
                or str(advisory.get("ecosystem", "")).lower()
                != package["ecosystem"].lower()
                or package["version"] not in {str(version) for version in versions}
            ):
                continue
            synthetic = advisory.get("synthetic") is True
            summary = advisory.get("summary")
            summary = summary.strip() if isinstance(summary, str) else ""
            summary = summary or "unknown"
            fixed_version = advisory.get("fixed_version")
            fixed_version = (
                fixed_version.strip()
                if isinstance(fixed_version, str) and fixed_version.strip()
                else "unknown"
            )
            advisory_id = advisory.get("id")
            advisory_label = (
                str(advisory_id).strip()
                if isinstance(advisory_id, str) and advisory_id.strip()
                else "unknown"
            )
            severity = advisory.get("severity")
            severity = (
                severity.strip().title()
                if isinstance(severity, str) and severity.strip()
                else "unknown"
            )
            findings.append(
                _finding(
                    problem=(
                        f"{'Demo advisory' if synthetic else 'Local advisory'} "
                        f"{advisory_label}: {package['name']} {package['version']} — {summary}"
                    ),
                    filename=package["file"],
                    line=package["line"],
                    severity=severity,
                    status="suspected" if synthetic else "confirmed",
                    source=(
                        "Demo data: data/advisories.json"
                        if synthetic
                        else "Local data: data/advisories.json"
                    ),
                    evidence=package["evidence"],
                    summary=summary,
                    fixed_version=fixed_version,
                )
            )
    return findings


def _osv_severity(details: dict[str, Any]) -> str:
    database_specific = details.get("database_specific")
    if isinstance(database_specific, dict):
        value = database_specific.get("severity")
        if isinstance(value, str) and value.strip():
            return value.strip()
    severity_entries = details.get("severity")
    if isinstance(severity_entries, list):
        for entry in severity_entries:
            if not isinstance(entry, dict):
                continue
            score = entry.get("score")
            if isinstance(score, str) and score.strip():
                kind = entry.get("type")
                if isinstance(kind, str) and kind.strip():
                    return f"{kind.strip()}: {score.strip()}"
                return score.strip()
    return "unknown"


def _osv_fixed_versions(details: dict[str, Any]) -> str:
    fixed_versions = set()
    affected = details.get("affected")
    if isinstance(affected, list):
        for package in affected:
            if not isinstance(package, dict):
                continue
            ranges = package.get("ranges")
            if not isinstance(ranges, list):
                continue
            for version_range in ranges:
                if not isinstance(version_range, dict):
                    continue
                events = version_range.get("events")
                if not isinstance(events, list):
                    continue
                for event in events:
                    if not isinstance(event, dict):
                        continue
                    version = event.get("fixed")
                    if isinstance(version, str) and version.strip():
                        fixed_versions.add(version.strip())
    return ", ".join(sorted(fixed_versions)) if fixed_versions else "unknown"


def _dependency_findings(
    packages: list[dict[str, Any]],
    *,
    osv_query: Any = _query_osv_batch,
    osv_vulnerability_query: Any = _query_osv_vulnerability,
    advisory_path: Path = ADVISORIES_PATH,
) -> tuple[list[dict[str, Any]], str, list[str]]:
    if not packages:
        return [], "Not queried (no exact package versions found).", []

    advisories = _local_advisories(advisory_path)
    findings = _local_dependency_findings(packages, advisories)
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
        return (
            findings,
            "OSV unavailable; demo advisories (data/advisories.json) checked.",
            ["OSV query failed; matching local advisories are labeled demo data."],
        )

    warnings = []
    for package, result in zip(packages, results):
        for vulnerability in result.get("vulns", []):
            vulnerability_id = vulnerability.get("id")
            if not isinstance(vulnerability_id, str) or not vulnerability_id.strip():
                warnings.append("OSV returned a match without an ID; its details were skipped.")
                continue
            try:
                details = osv_vulnerability_query(vulnerability_id)
                if not isinstance(details, dict):
                    raise ValueError("OSV returned an invalid vulnerability detail.")
            except (HTTPException, OSError, TimeoutError, ValueError, TypeError):
                details = {}
                warnings.append(
                    f"OSV details for {vulnerability_id} could not be loaded; "
                    "summary, severity, and fixed version are unknown."
                )
            summary = details.get("summary")
            summary = summary.strip() if isinstance(summary, str) else ""
            summary = summary or "unknown"
            fixed_version = _osv_fixed_versions(details)
            findings.append(
                _finding(
                    problem=(
                        f"{package['name']} {package['version']}: {summary} "
                        f"(fixed version: {fixed_version})"
                    ),
                    filename=package["file"],
                    line=package["line"],
                    severity=_osv_severity(details),
                    status="confirmed",
                    source=f"OSV: {vulnerability_id}",
                    evidence=package["evidence"],
                    summary=summary,
                    fixed_version=fixed_version,
                )
            )
    return (
        findings,
        "OSV querybatch/details + demo advisories (data/advisories.json)",
        warnings,
    )


def detect_uploaded_files(
    files: list[tuple[str, bytes]],
    *,
    skipped_files: list[tuple[str, int]] | None = None,
    osv_query: Any = _query_osv_batch,
    osv_vulnerability_query: Any = _query_osv_vulnerability,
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

        basename = filename.lower()
        if basename == "requirements.txt":
            checked_files.append(filename)
            dependency_files_seen += 1
            parsed, skipped = _parse_requirements(filename, text)
            packages.extend(parsed)
            not_checked.extend(skipped)
        elif basename == "package-lock.json":
            try:
                parsed, skipped = _package_lock_entries(filename, text)
            except ValueError as exc:
                warnings.append(str(exc))
                not_checked.append(f"{filename} was not checked because it is invalid JSON.")
            else:
                checked_files.append(filename)
                dependency_files_seen += 1
                packages.extend(parsed)
                not_checked.extend(skipped)
        elif Path(filename).suffix.lower() in {".log", ".txt", ".json", ".jsonl", ".out"}:
            checked_files.append(filename)
            log_files_seen += 1
            findings.extend(_log_findings(filename, text))
        else:
            not_checked.append(f"{filename} has an unsupported file type.")

    dependency_findings, dependency_source, dependency_warnings = _dependency_findings(
        packages,
        osv_query=osv_query,
        osv_vulnerability_query=osv_vulnerability_query,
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
