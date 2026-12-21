from __future__ import annotations

import json

from dashboard import problem_detector as detector


def test_log_rules_scan_full_bounded_file_and_report_line_and_severity():
    prefix = "routine health check\n" * 15_000
    log = (
        prefix
        + "failed login for user one\n"
        + "authentication failed for user two\n"
        + "invalid password login for user three\n"
        + "GET /admin/export 403\n"
        + 'GET /orders HTTP/1.1" 500 0\n'
        + "sqlite database disk image is malformed\n"
    ).encode()

    result = detector.detect_uploaded_files(
        [("server.log", log)],
        osv_query=lambda queries: [{"vulns": []} for _ in queries],
    )

    by_source = {item["source"].split(": ")[-1]: item for item in result["findings"]}
    assert by_source["repeated failed logins"]["line"] == 15_001
    assert by_source["repeated failed logins"]["severity"] == "High"
    assert by_source["admin access"]["line"] == 15_004
    assert by_source["server errors"]["line"] == 15_005
    assert by_source["database corruption"]["line"] == 15_006
    assert all(item["status"] == "confirmed" for item in result["findings"])


def test_dependency_files_query_osv_and_report_source_lines():
    requirements = b"# project dependencies\nvulnerable-lib==1.0.0\n"
    package_lock = b'''{
  "name": "sample",
  "packages": {
    "": {"name": "sample"},
    "node_modules/checkout-ui": {
      "version": "1.0.0"
    }
  }
}'''
    query_calls = []

    def osv_query(queries):
        query_calls.extend(queries)
        return [
            {
                "vulns": [
                    {"id": "OSV-TEST-1", "summary": "Test package issue"}
                ]
            },
            {
                "vulns": [
                    {"id": "OSV-TEST-2", "summary": "Test npm issue"}
                ]
            },
        ]

    result = detector.detect_uploaded_files(
        [
            ("requirements.txt", requirements),
            ("package-lock.json", package_lock),
        ],
        osv_query=osv_query,
    )

    assert result["source_used"] == "OSV API"
    assert [(query["package"]["ecosystem"], query["version"]) for query in query_calls] == [
        ("PyPI", "1.0.0"),
        ("npm", "1.0.0"),
    ]
    findings_by_file = {item["file"]: item for item in result["findings"]}
    assert findings_by_file["requirements.txt"]["line"] == 2
    assert findings_by_file["package-lock.json"]["line"] == 5
    assert all(item["status"] == "confirmed" for item in result["findings"])
    assert all(item["source"] == "OSV API" for item in result["findings"])


def test_osv_offline_uses_local_advisories(tmp_path):
    advisory_path = tmp_path / "advisories.json"
    advisory_path.write_text(
        json.dumps(
            [
                {
                    "id": "LOCAL-1",
                    "ecosystem": "PyPI",
                    "package": "vulnerable-lib",
                    "vulnerable_versions": ["1.0.0"],
                    "severity": "critical",
                    "summary": "Local test advisory",
                }
            ]
        ),
        encoding="utf-8",
    )

    result = detector.detect_uploaded_files(
        [("requirements.txt", b"vulnerable-lib==1.0.0\n")],
        osv_query=lambda queries: (_ for _ in ()).throw(OSError("offline")),
        advisory_path=advisory_path,
    )

    assert result["source_used"] == "Local data/advisories.json (OSV API unavailable)."
    assert any("Online OSV data was unavailable" in item for item in result["warnings"])
    assert result["findings"][0]["source"] == "Local data/advisories.json"
    assert result["findings"][0]["severity"] == "Critical"


def test_invalid_manifest_does_not_block_log_checks_and_limits_are_reported():
    result = detector.detect_uploaded_files(
        [
            ("package-lock.json", b"{broken json"),
            ("service.log", b"GET /health returned 503\n"),
            ("large.log", b"x" * (detector.MAX_DETECTION_FILE_BYTES + 1)),
        ],
        osv_query=lambda queries: [{"vulns": []} for _ in queries],
    )

    assert any(item["file"] == "service.log" for item in result["findings"])
    assert any("package-lock.json is not valid JSON" in item for item in result["warnings"])
    assert any("large.log was not checked" in item for item in result["not_checked"])


def test_range_only_requirements_are_listed_as_not_checked():
    result = detector.detect_uploaded_files(
        [("requirements.txt", b"requests>=2.0\n")],
        osv_query=lambda queries: [],
    )

    assert result["findings"] == []
    assert any("requirements.txt:1" in item for item in result["not_checked"])
    assert "Not queried (no exact package versions found)." == result["source_used"]
