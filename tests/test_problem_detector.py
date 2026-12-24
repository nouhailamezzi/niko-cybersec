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
    admin_attempt = next(
        item
        for item in result["findings"]
        if item["source"] == "Fixed log rule: admin endpoint access attempt"
    )
    assert admin_attempt["line"] == 15_004
    assert "attempt" in admin_attempt["problem"]
    assert "access is not confirmed" in admin_attempt["problem"]
    assert admin_attempt["status"] == "suspected"
    assert by_source["server errors"]["line"] == 15_005
    assert by_source["database corruption"]["line"] == 15_006
    assert by_source["repeated failed logins"]["status"] == "suspected"
    assert by_source["server errors"]["status"] == "suspected"
    assert by_source["database corruption"]["status"] == "confirmed"


def test_log_rules_ignore_negated_and_healthy_lines_and_suspect_keywords():
    result = detector.detect_uploaded_files(
        [
            (
                "status.log",
                b"database corruption check: none found\n"
                b"GET /admin/status health check passed\n"
                b"database corruption mentioned in a ticket\n"
                b"database corruption detected by sqlite\n"
                b"0 failed login attempts were found\n"
                b"server errors: none\n",
            )
        ],
        osv_query=lambda queries: [{"vulns": []} for _ in queries],
    )

    findings_by_line = {item["line"]: item for item in result["findings"]}
    assert set(findings_by_line) == {3, 4}
    assert findings_by_line[3]["status"] == "suspected"
    assert findings_by_line[4]["status"] == "confirmed"


def test_denied_admin_request_is_a_suspected_attempt_not_access():
    result = detector.detect_uploaded_files(
        [("access.log", b"GET /admin/settings HTTP/1.1 403 Forbidden\n")],
        osv_query=lambda queries: [{"vulns": []} for _ in queries],
    )

    finding = result["findings"][0]
    assert finding["status"] == "suspected"
    assert finding["source"] == "Fixed log rule: admin endpoint access attempt"
    assert "attempt" in finding["problem"]
    assert "not confirmed" in finding["problem"]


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
            {"vulns": [{"id": "OSV-TEST-1", "modified": "2026-01-01T00:00:00Z"}]},
            {"vulns": [{"id": "OSV-TEST-2", "modified": "2026-01-01T00:00:00Z"}]},
        ]

    detail_calls = []

    def osv_vulnerability_query(vulnerability_id):
        detail_calls.append(vulnerability_id)
        return {
            "id": vulnerability_id,
            "summary": f"Details for {vulnerability_id}",
            "database_specific": {"severity": "HIGH"},
            "affected": [
                {
                    "ranges": [
                        {
                            "events": [
                                {"introduced": "0"},
                                {"fixed": "1.2.3"},
                            ]
                        }
                    ]
                }
            ],
        }

    result = detector.detect_uploaded_files(
        [
            ("requirements.txt", requirements),
            ("package-lock.json", package_lock),
        ],
        osv_query=osv_query,
        osv_vulnerability_query=osv_vulnerability_query,
    )

    assert "OSV querybatch/details" in result["source_used"]
    assert "demo advisories (data/advisories.json)" in result["source_used"]
    assert [(query["package"]["ecosystem"], query["version"]) for query in query_calls] == [
        ("PyPI", "1.0.0"),
        ("npm", "1.0.0"),
    ]
    assert detail_calls == ["OSV-TEST-1", "OSV-TEST-2"]
    osv_findings = [item for item in result["findings"] if item["source"].startswith("OSV:")]
    demo_findings = [
        item for item in result["findings"] if item["source"].startswith("Demo data:")
    ]
    assert len(osv_findings) == len(demo_findings) == 2
    assert {item["file"]: item["line"] for item in osv_findings} == {
        "requirements.txt": 2,
        "package-lock.json": 5,
    }
    assert all(item["summary"].startswith("Details for OSV-TEST") for item in osv_findings)
    assert all(item["severity"] == "HIGH" for item in osv_findings)
    assert all(item["fixed_version"] == "1.2.3" for item in osv_findings)
    assert all(item["status"] == "confirmed" for item in osv_findings)
    assert all(item["status"] == "suspected" for item in demo_findings)
    assert all("Demo advisory" in item["problem"] for item in demo_findings)


def test_missing_osv_detail_fields_are_reported_as_unknown():
    result = detector.detect_uploaded_files(
        [("requirements.txt", b"unknown-package==1.0.0\n")],
        osv_query=lambda queries: [{"vulns": [{"id": "OSV-MISSING-FIELDS"}]}],
        osv_vulnerability_query=lambda vulnerability_id: {"id": vulnerability_id},
    )

    finding = result["findings"][0]
    assert finding["summary"] == "unknown"
    assert finding["severity"] == "unknown"
    assert finding["fixed_version"] == "unknown"
    assert "unknown" in finding["problem"]


def test_osv_vulnerability_details_use_get_and_a_timeout(monkeypatch):
    observed = {}

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return b'{"id":"OSV-TEST"}'

    def fake_urlopen(request, timeout):
        observed["method"] = request.get_method()
        observed["url"] = request.full_url
        observed["timeout"] = timeout
        return Response()

    monkeypatch.setattr(detector, "urlopen", fake_urlopen)
    details = detector._query_osv_vulnerability("OSV-TEST")

    assert details == {"id": "OSV-TEST"}
    assert observed == {
        "method": "GET",
        "url": detector.OSV_VULNERABILITY_URL + "OSV-TEST",
        "timeout": detector.OSV_TIMEOUT_SECONDS,
    }


def test_osv_offline_uses_local_advisories(tmp_path):
    advisory_path = tmp_path / "advisories.json"
    advisory_path.write_text(
        json.dumps(
            [
                {
                    "id": "LOCAL-1",
                    "ecosystem": "PyPI",
                    "synthetic": True,
                    "package": "vulnerable-lib",
                    "vulnerable_versions": ["1.0.0"],
                    "severity": "critical",
                    "summary": "Local test advisory",
                    "fixed_version": "1.2.0",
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

    assert result["source_used"] == (
        "OSV unavailable; demo advisories (data/advisories.json) checked."
    )
    assert any("OSV query failed" in item for item in result["warnings"])
    assert result["findings"][0]["source"] == "Demo data: data/advisories.json"
    assert result["findings"][0]["severity"] == "Critical"
    assert result["findings"][0]["status"] == "suspected"
    assert result["findings"][0]["fixed_version"] == "1.2.0"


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
    assert "package-lock.json" not in result["checked_files"]
    assert "service.log" in result["checked_files"]
    assert any("package-lock.json is not valid JSON" in item for item in result["warnings"])
    assert any(
        "package-lock.json was not checked because it is invalid JSON" in item
        for item in result["not_checked"]
    )
    assert any("large.log was not checked" in item for item in result["not_checked"])


def test_negation_does_not_suppress_ipv4_zero_octet_or_user_not_found():
    log = (
        b"2026-01-20T10:00:01Z WARN 10.0.0.5 failed login for qa-alice\n"
        b"2026-01-20T10:00:02Z WARN failed login for qa-bob: user not found\n"
        b"2026-01-20T10:00:03Z WARN user not found: authentication failed for qa-carol\n"
        b"2026-01-20T10:00:04Z ERROR 10.0.0.5 GET /orders returned 500: user not found\n"
        b"2026-01-20T10:00:05Z INFO 0 failed login attempts were found\n"
        b"2026-01-20T10:00:06Z INFO database corruption not found\n"
    )
    result = detector.detect_uploaded_files(
        [("auth.log", log)],
        osv_query=lambda queries: [{"vulns": []} for _ in queries],
    )

    by_source = {item["source"]: item for item in result["findings"]}
    assert "Fixed log rule: repeated failed logins" in by_source
    assert (
        by_source["Fixed log rule: repeated failed logins"]["problem"]
        == "3 failed login or authentication events were logged."
    )
    assert "Fixed log rule: server errors" in by_source
    assert by_source["Fixed log rule: server errors"]["line"] == 4
    assert "Fixed log rule: database corruption" not in by_source


def test_package_lock_empty_packages_falls_back_to_dependencies():
    payload = json.dumps(
        {
            "name": "v2-app",
            "lockfileVersion": 2,
            "packages": {},
            "dependencies": {
                "lodash": {"version": "4.17.15"},
            },
        },
        indent=2,
    ).encode("utf-8")

    result = detector.detect_uploaded_files(
        [("package-lock.json", payload)],
        osv_query=lambda queries: [{"vulns": [{"id": "OSV-LODASH-1"}]} for _ in queries],
        osv_vulnerability_query=lambda vid: {
            "id": vid,
            "summary": "Prototype pollution",
            "database_specific": {"severity": "HIGH"},
            "affected": [{"ranges": [{"events": [{"fixed": "4.17.21"}]}]}],
        },
    )

    assert result["checked_files"] == ["package-lock.json"]
    assert len(result["findings"]) == 1
    assert result["findings"][0]["source"] == "OSV: OSV-LODASH-1"
    assert result["findings"][0]["fixed_version"] == "4.17.21"


def test_range_only_requirements_are_listed_as_not_checked():
    result = detector.detect_uploaded_files(
        [("requirements.txt", b"requests>=2.0\n")],
        osv_query=lambda queries: [],
    )

    assert result["findings"] == []
    assert any("requirements.txt:1" in item for item in result["not_checked"])
    assert "Not queried (no exact package versions found)." == result["source_used"]
