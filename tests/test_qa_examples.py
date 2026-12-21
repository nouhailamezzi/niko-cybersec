from __future__ import annotations

from pathlib import Path

import pytest

from dashboard import problem_detector as detector

ROOT = Path(__file__).resolve().parents[1]
QA_DIR = ROOT / "data" / "examples" / "qa"

MOCK_OSV_ADVISORIES = {
    ("PyPI", "urllib3", "1.25.8"): {
        "id": "GHSA-q2q7-5pp4-w6pg",
        "summary": "Mocked OSV advisory: urllib3 prior to 1.26.5 mishandles redirects.",
        "severity": "HIGH",
        "fixed": "1.26.5",
    },
    ("npm", "lodash", "4.17.15"): {
        "id": "GHSA-35jh-r3h4-6jhm",
        "summary": "Mocked OSV advisory: lodash prior to 4.17.21 allows prototype pollution.",
        "severity": "HIGH",
        "fixed": "4.17.21",
    },
}


def _mock_osv_query(queries: list[dict]) -> list[dict]:
    results = []
    for query in queries:
        pkg = query.get("package", {})
        key = (pkg.get("ecosystem"), pkg.get("name"), query.get("version"))
        advisory = MOCK_OSV_ADVISORIES.get(key)
        if advisory:
            results.append({"vulns": [{"id": advisory["id"]}]})
        else:
            results.append({"vulns": []})
    return results


def _mock_osv_detail(vulnerability_id: str) -> dict:
    for advisory in MOCK_OSV_ADVISORIES.values():
        if advisory["id"] == vulnerability_id:
            return {
                "id": advisory["id"],
                "summary": advisory["summary"],
                "database_specific": {"severity": advisory["severity"]},
                "affected": [
                    {
                        "ranges": [
                            {
                                "events": [
                                    {"introduced": "0"},
                                    {"fixed": advisory["fixed"]},
                                ]
                            }
                        ]
                    }
                ],
            }
    return {"id": vulnerability_id}


def test_qa_expected_doc_lists_all_six_fixtures():
    expected_doc = (QA_DIR / "EXPECTED.md").read_text(encoding="utf-8")
    for rel in (
        "vulnerable/requirements.txt",
        "clean/requirements.txt",
        "package-lock.json",
        "clean.log",
        "failed-logins.log",
        "broken.log",
    ):
        assert (QA_DIR / rel).is_file(), f"Missing QA fixture: {rel}"
        assert rel in expected_doc


def test_qa_vulnerable_requirements_detects_osv_finding():
    content = (QA_DIR / "vulnerable" / "requirements.txt").read_bytes()
    result = detector.detect_uploaded_files(
        [("requirements.txt", content)],
        osv_query=_mock_osv_query,
        osv_vulnerability_query=_mock_osv_detail,
    )

    assert result["checked_files"] == ["requirements.txt"]
    assert result["warnings"] == []
    assert "OSV querybatch/details" in result["source_used"]
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["file"] == "requirements.txt"
    assert finding["line"] == 2
    assert finding["status"] == "confirmed"
    assert finding["source"] == "OSV: GHSA-q2q7-5pp4-w6pg"
    assert finding["severity"] == "HIGH"
    assert finding["fixed_version"] == "1.26.5"
    assert finding["evidence"] == "urllib3==1.25.8"


def test_qa_clean_requirements_reports_no_findings():
    content = (QA_DIR / "clean" / "requirements.txt").read_bytes()
    result = detector.detect_uploaded_files(
        [("requirements.txt", content)],
        osv_query=_mock_osv_query,
        osv_vulnerability_query=_mock_osv_detail,
    )

    assert result["checked_files"] == ["requirements.txt"]
    assert result["warnings"] == []
    assert result["findings"] == []
    assert "OSV querybatch/details" in result["source_used"]
    assert any("Log rules were not run" in item for item in result["not_checked"])


def test_qa_vulnerable_package_lock_detects_osv_finding():
    content = (QA_DIR / "package-lock.json").read_bytes()
    result = detector.detect_uploaded_files(
        [("package-lock.json", content)],
        osv_query=_mock_osv_query,
        osv_vulnerability_query=_mock_osv_detail,
    )

    assert result["checked_files"] == ["package-lock.json"]
    assert result["warnings"] == []
    assert "OSV querybatch/details" in result["source_used"]
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["file"] == "package-lock.json"
    assert finding["line"] == 11
    assert finding["status"] == "confirmed"
    assert finding["source"] == "OSV: GHSA-35jh-r3h4-6jhm"
    assert finding["severity"] == "HIGH"
    assert finding["fixed_version"] == "4.17.21"
    assert finding["evidence"] == "lodash@4.17.15"


def test_qa_clean_log_reports_no_findings():
    content = (QA_DIR / "clean.log").read_bytes()
    result = detector.detect_uploaded_files(
        [("clean.log", content)],
        osv_query=_mock_osv_query,
        osv_vulnerability_query=_mock_osv_detail,
    )

    assert result["checked_files"] == ["clean.log"]
    assert result["warnings"] == []
    assert result["findings"] == []
    assert result["source_used"] == "Not queried (no exact package versions found)."


def test_qa_failed_logins_log_detects_repeated_failed_logins():
    content = (QA_DIR / "failed-logins.log").read_bytes()
    result = detector.detect_uploaded_files(
        [("failed-logins.log", content)],
        osv_query=_mock_osv_query,
        osv_vulnerability_query=_mock_osv_detail,
    )

    assert result["checked_files"] == ["failed-logins.log"]
    assert result["warnings"] == []
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["file"] == "failed-logins.log"
    assert finding["line"] == 1
    assert finding["severity"] == "High"
    assert finding["status"] == "suspected"
    assert finding["source"] == "Fixed log rule: repeated failed logins"
    assert finding["problem"] == "4 failed login or authentication events were logged."


def test_qa_broken_non_utf8_file_warns_and_records_not_checked():
    content = (QA_DIR / "broken.log").read_bytes()
    result = detector.detect_uploaded_files(
        [("broken.log", content)],
        osv_query=_mock_osv_query,
        osv_vulnerability_query=_mock_osv_detail,
    )

    assert result["checked_files"] == []
    assert result["findings"] == []
    assert result["warnings"] == [
        "broken.log was skipped because it is not valid UTF-8 text."
    ]
    assert any(
        "broken.log was not checked because it could not be decoded." in item
        for item in result["not_checked"]
    )


@pytest.mark.xfail(
    reason="BUG-1 in docs/PREP_BUGS.md: _NEGATION_PREFIX matches .0. in IPv4 addresses like 10.0.0.5",
    strict=True,
)
def test_qa_bug_ipv4_zero_octet_suppresses_failed_login():
    log = (
        b"2026-01-20T10:00:01Z WARN 10.0.0.5 failed login for user qa-alice\n"
        b"2026-01-20T10:00:02Z WARN 10.0.0.5 authentication failed for user qa-bob\n"
        b"2026-01-20T10:00:03Z WARN 10.0.0.5 invalid password for user qa-charlie\n"
    )
    result = detector.detect_uploaded_files(
        [("auth.log", log)],
        osv_query=_mock_osv_query,
    )
    assert len(result["findings"]) == 1


@pytest.mark.xfail(
    reason="BUG-1 in docs/PREP_BUGS.md: _NEGATION_SUFFIX matches 'not found' in 'failed login: user not found'",
    strict=True,
)
def test_qa_bug_user_not_found_suppresses_failed_login():
    log = (
        b"2026-01-20T10:00:01Z WARN failed login for qa-alice: user not found\n"
        b"2026-01-20T10:00:02Z WARN failed login for qa-bob: user not found\n"
        b"2026-01-20T10:00:03Z WARN failed login for qa-charlie: user not found\n"
    )
    result = detector.detect_uploaded_files(
        [("auth.log", log)],
        osv_query=_mock_osv_query,
    )
    assert len(result["findings"]) == 1


@pytest.mark.xfail(
    reason="BUG-2 in docs/PREP_BUGS.md: empty packages {} in lockfile v2 skips dependencies fallback",
    strict=True,
)
def test_qa_bug_lockfile_v2_empty_packages_skips_dependencies():
    payload = (
        b'{"name": "app", "lockfileVersion": 2, "packages": {}, '
        b'"dependencies": {"lodash": {"version": "4.17.15"}}}'
    )
    result = detector.detect_uploaded_files(
        [("package-lock.json", payload)],
        osv_query=_mock_osv_query,
        osv_vulnerability_query=_mock_osv_detail,
    )
    assert len(result["findings"]) == 1


@pytest.mark.xfail(
    reason="BUG-3 in docs/PREP_BUGS.md: invalid/truncated package-lock.json is still added to checked_files",
    strict=True,
)
def test_qa_bug_truncated_package_lock_marked_checked():
    result = detector.detect_uploaded_files(
        [("package-lock.json", b'{"name": "app", "packages": {')],
        osv_query=_mock_osv_query,
    )
    assert "package-lock.json" not in result["checked_files"]
