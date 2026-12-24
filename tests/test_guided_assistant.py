from __future__ import annotations

import copy
import json
from types import SimpleNamespace

import google
import pytest

from dashboard import guided_assistant as assistant
from dashboard import problem_detector as detector


def _option(option_id: str, strategy_id: str) -> dict:
    return {
        "id": option_id,
        "title": f"Option {option_id}",
        "approach": "Use the existing recovery path after checking its evidence.",
        "strategy_id": strategy_id,
        "pros": ["Uses a known recovery path."],
        "cons": ["Requires human review."],
        "effort": "medium",
        "downtime": "unknown",
        "data_loss_risk": "unknown",
        "rollback": "Return to the recorded pre-change state.",
    }


def _diagnosis(evidence: str = "Order 41 returned 500.") -> dict:
    return {
        "summary": "The provided text may indicate a recovery transaction issue.",
        "likely_causes": [
            {
                "cause": "A confirmed order may not have been replayed.",
                "confidence": 0.72,
                "status": "unconfirmed",
                "evidence": [evidence],
                "missing_information": ["The order's current database status."],
                "safe_read_only_check": "Review the local transaction records for the order.",
                "supported_fault": "missing_transactions",
            }
        ],
        "solutions": [
            _option("O1", "A"),
            _option("O2", "B"),
            _option("O3", "C"),
        ],
        "recommended_option_id": "O3",
        "recommendation_reason": "This option addresses the reported recovery path.",
    }


def _mock_genai(monkeypatch, response_or_error, calls=None):
    responses = (
        iter(response_or_error)
        if isinstance(response_or_error, list)
        else None
    )

    class FakeClient:
        def __init__(self, api_key):
            self.models = SimpleNamespace(generate_content=self.generate_content)

        def generate_content(self, *, model, contents, **kwargs):
            if calls is not None:
                calls.append((model, contents, kwargs))
            response = next(responses) if responses is not None else response_or_error
            if isinstance(response, Exception):
                raise response
            return response

    monkeypatch.setattr(google, "genai", SimpleNamespace(Client=FakeClient), raising=False)


class _QuotaError(Exception):
    code = 429


def test_redaction_masks_emails_passwords_bearers_and_known_key_shapes():
    masked = assistant.redact_sensitive_text(
        "contact sam@example.invalid password=demo-value "
        "Authorization: Bearer abc.def token=sample-token "
        'and {"apiKey":"json-value"}'
    )

    assert "sam@example.invalid" not in masked
    assert "demo-value" not in masked
    assert "abc.def" not in masked
    assert "sample-token" not in masked
    assert "json-value" not in masked
    assert "[REDACTED_EMAIL]" in masked
    assert masked.count("[REDACTED]") >= 3


def test_user_input_is_bounded_and_required():
    with pytest.raises(assistant.GuidedAssistantError, match="Enter a problem"):
        assistant.prepare_user_text("  ")
    with pytest.raises(assistant.GuidedAssistantError, match="limit"):
        assistant.prepare_user_text("x" * (assistant.MAX_INPUT_CHARS + 1))


def test_selected_detector_evidence_is_redacted_before_diagnosis():
    value = assistant.build_diagnosis_input(
        "Checkout is failing.",
        [
            {
                "severity": "High",
                "status": "suspected",
                "problem": "A login event contains password=private-value.",
                "file": "api.log",
                "line": 4,
                "source": "Fixed log rule",
                "evidence": "failed login for sam@example.invalid password=private-value",
            }
        ],
    )

    assert "[REDACTED_EMAIL]" in value
    assert "private-value" not in value
    assert "api.log:4" in value


def test_selected_log_finding_adds_redacted_bounded_surrounding_context():
    lines = [
        f"routine record {index} " + ("x" * 540)
        for index in range(1, 19)
    ]
    lines[10] = (
        "failed login for sam@example.invalid password=synthetic-secret "
        + ("a" * 500)
    )
    lines[11] = "failed login for user two " + ("b" * 500)
    lines[12] = "invalid password login for user three " + ("c" * 500)
    detection = detector.detect_uploaded_files(
        [("auth.log", ("\n".join(lines)).encode("utf-8"))],
        osv_query=lambda queries: [{"vulns": []} for _ in queries],
    )
    finding = next(
        item
        for item in detection["findings"]
        if item["source"] == "Fixed log rule: repeated failed logins"
    )

    diagnosis_input = assistant.build_diagnosis_input(
        "Several authentication attempts failed.",
        [finding],
        limit=1_800,
    )

    assert len(diagnosis_input) <= 1_800
    assert "Line 1: routine record 1" in diagnosis_input
    assert "Line 10: routine record 10" in diagnosis_input
    assert "Line 11: failed login" in diagnosis_input
    assert "Line 14: routine record 14" in diagnosis_input
    assert "Line 15:" not in diagnosis_input
    assert "[REDACTED_EMAIL]" in diagnosis_input
    assert "synthetic-secret" not in diagnosis_input
    assert "[truncated]" in diagnosis_input


def test_imported_logs_are_combined_with_source_names_and_bad_files_are_skipped():
    combined, warnings = assistant.combine_problem_input(
        "Checkout is failing.",
        [
            ("logs\\api.log", b"Order 41 returned 500 for sam@example.invalid."),
            ("broken.log", b"\xff\xfe"),
            ("proxy.log", b"GET /health returned 503."),
        ],
    )
    redacted = assistant.prepare_user_text(combined)

    assert "Imported log file: api.log" in redacted
    assert "Order 41 returned 500" in redacted
    assert "[REDACTED_EMAIL]" in redacted
    assert "Imported log file: proxy.log" in redacted
    assert "sam@example.invalid" not in redacted
    assert len(warnings) == 1
    assert "broken.log" in warnings[0]


def test_imported_logs_share_the_input_limit_and_can_be_the_only_input():
    combined, warnings = assistant.combine_problem_input(
        "",
        [("service.log", b"Service unavailable.")],
    )

    assert warnings == []
    assert "Service unavailable." in combined
    with pytest.raises(assistant.GuidedAssistantError, match="Combined.*limit"):
        assistant.combine_problem_input(
            "Description",
            [("service.log", b"x" * 100)],
            limit=50,
        )


def test_diagnosis_is_schema_validated_redacted_and_grounded(monkeypatch):
    calls = []
    user_text = "Order 41 returned 500. Contact sam@example.invalid password=demo-value."
    raw_json = json.dumps(_diagnosis())
    _mock_genai(
        monkeypatch,
        SimpleNamespace(text=f"```json\n{raw_json}\n```"),
        calls,
    )
    monkeypatch.setenv("GEMINI_API_KEY", "test-value")

    case, error = assistant.diagnose_problem(user_text)

    assert error is None
    assert case["input"] == (
        "Order 41 returned 500. Contact [REDACTED_EMAIL] password=[REDACTED]."
    )
    assert case["diagnosis"]["likely_causes"][0]["status"] == "unconfirmed"
    assert calls and "sam@example.invalid" not in calls[0][1]
    assert "demo-value" not in calls[0][1]
    assert "untrusted evidence" in calls[0][1]
    assert calls[0][2]["config"] == {"response_mime_type": "application/json"}


@pytest.mark.parametrize(
    ("response", "safe_reason", "raw_reason"),
    [
        (_QuotaError("private quota response"), "quota error", "private quota response"),
        (ConnectionError("private network response"), "network error", "private network response"),
        (RuntimeError("private model response"), "API or model error", "private model response"),
    ],
)
def test_diagnosis_api_failures_show_safe_reason(monkeypatch, response, safe_reason, raw_reason):
    _mock_genai(monkeypatch, response)
    monkeypatch.setenv("GEMINI_API_KEY", "test-value")

    case, error = assistant.diagnose_problem("Order 41 returned 500.")

    assert case is None
    assert error and safe_reason in error
    assert raw_reason not in error
    assert "test-value" not in error


def test_diagnosis_retries_invalid_json_once_with_feedback(monkeypatch):
    calls = []
    _mock_genai(
        monkeypatch,
        [
            SimpleNamespace(text="not-json"),
            SimpleNamespace(text=json.dumps(_diagnosis())),
        ],
        calls,
    )
    monkeypatch.setenv("GEMINI_API_KEY", "test-value")

    case, error = assistant.diagnose_problem("Order 41 returned 500.")

    assert error is None
    assert case is not None
    assert len(calls) == 2
    assert "previous response was not valid JSON" in calls[1][1]
    assert all(
        call[2]["config"] == {"response_mime_type": "application/json"}
        for call in calls
    )


def test_diagnosis_reports_invalid_json_after_one_retry(monkeypatch):
    calls = []
    _mock_genai(monkeypatch, SimpleNamespace(text="not-json"), calls)
    monkeypatch.setenv("GEMINI_API_KEY", "test-value")

    case, error = assistant.diagnose_problem("Order 41 returned 500.")

    assert case is None
    assert len(calls) == 2
    assert error and "invalid JSON after one retry" in error
    assert "not-json" not in error


def test_diagnosis_retries_schema_failure_once_and_reports_field(monkeypatch):
    calls = []
    invalid = copy.deepcopy(_diagnosis())
    invalid["likely_causes"][0]["confidence"] = 1.5
    _mock_genai(
        monkeypatch,
        [
            SimpleNamespace(text=json.dumps(invalid)),
            SimpleNamespace(text=json.dumps(invalid)),
        ],
        calls,
    )
    monkeypatch.setenv("GEMINI_API_KEY", "test-value")

    case, error = assistant.diagnose_problem("Order 41 returned 500.")

    assert case is None
    assert len(calls) == 2
    assert "likely_causes[0].confidence" in calls[1][1]
    assert error and "schema field 'likely_causes[0].confidence'" in error
    assert "1.5" not in error
    assert "test-value" not in error


def test_unquoted_evidence_is_dropped_and_supported_fault_cleared(monkeypatch):
    diagnosis = _diagnosis("Not present in the input.")
    _mock_genai(monkeypatch, SimpleNamespace(text=json.dumps(diagnosis)))
    monkeypatch.setenv("GEMINI_API_KEY", "test-value")

    case, error = assistant.diagnose_problem("A problem was reported.")

    assert error is None
    assert case["diagnosis"]["likely_causes"][0]["evidence"] == []
    assert case["diagnosis"]["likely_causes"][0]["supported_fault"] is None


def test_unquoted_evidence_is_removed_while_matching_quotes_are_kept(monkeypatch):
    diagnosis = _diagnosis()
    diagnosis["likely_causes"][0]["evidence"] = [
        "Order 41 returned 500.",
        "This quote is absent from the input.",
    ]
    _mock_genai(monkeypatch, SimpleNamespace(text=json.dumps(diagnosis)))
    monkeypatch.setenv("GEMINI_API_KEY", "test-value")

    case, error = assistant.diagnose_problem("Order 41 returned 500.")

    assert error is None
    assert case["diagnosis"]["likely_causes"][0]["evidence"] == [
        "Order 41 returned 500."
    ]
    assert (
        case["diagnosis"]["likely_causes"][0]["supported_fault"]
        == "missing_transactions"
    )


def test_diagnosis_without_key_is_clear_and_does_not_raise(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    case, error = assistant.diagnose_problem("A database recovery failed.")

    assert case is None
    assert error and "not configured" in error


def test_supported_faults_run_existing_fixed_checks_and_recommend_only_from_results(monkeypatch):
    commands = []
    original_run = assistant.subprocess.run

    def spy_run(command, **kwargs):
        commands.append(command)
        return original_run(command, **kwargs)

    monkeypatch.setattr(assistant.subprocess, "run", spy_run)
    diagnosis = _diagnosis()

    testing = assistant.run_supported_tests(
        "Order 41 returned 500.",
        diagnosis,
    )

    assert commands and "--planner" in commands[0]
    assert commands[0][commands[0].index("--planner") + 1] == "rules"
    assert testing["label"] == "Tested in the local sandbox"
    assert testing["status"] == "GO"
    assert testing["recommended_option_id"] == "O3"
    assert testing["options"]
    assert all(option["checks"] for option in testing["options"])


def test_supported_fault_manifest_missing_stays_uncertain():
    diagnosis = _diagnosis("Trusted manifest is unavailable.")
    diagnosis["likely_causes"][0]["supported_fault"] = "manifest_missing"

    testing = assistant.run_supported_tests(
        "Trusted manifest is unavailable.",
        diagnosis,
    )

    assert testing["label"] == "Tested in the local sandbox"
    assert testing["status"] == "UNCERTAIN"
    assert testing["recommended_option_id"] is None
    assert testing["options"]


def test_wrong_plan_report_returns_no_go(monkeypatch):
    from pathlib import Path
    import subprocess

    diagnosis = _diagnosis()

    def fake_run(command, **kwargs):
        out_path = Path(command[command.index("--out") + 1])
        out_path.write_text(
            json.dumps(
                {
                    "strategies": [
                        {
                            "id": "P1",
                            "name": "Wrong plan",
                            "decision": "NO-GO",
                            "duration_seconds": 0.01,
                            "checks": [
                                {
                                    "id": "patch_present",
                                    "status": "fail",
                                    "detail": "vulnerable-lib 1.0.0 is still pinned",
                                }
                            ],
                        }
                    ],
                    "recommended": None,
                }
            ),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(command, 0, stdout="done", stderr="")

    monkeypatch.setattr(assistant.subprocess, "run", fake_run)

    testing = assistant.run_supported_tests("Order 41 returned 500.", diagnosis)

    assert testing["status"] == "NO-GO"
    assert testing["recommended_option_id"] is None
    assert testing["options"][0]["decision"] == "NO-GO"


def test_unsupported_issue_is_uncertain_and_never_runs_sandbox(monkeypatch):
    diagnosis = _diagnosis()
    diagnosis["likely_causes"][0]["supported_fault"] = None

    def forbidden(*args, **kwargs):
        raise AssertionError("sandbox must not run without an evidenced supported fault")

    monkeypatch.setattr(assistant.subprocess, "run", forbidden)

    testing = assistant.run_supported_tests("A service is slow.", diagnosis)

    assert testing["status"] == "UNCERTAIN"
    assert testing["label"] == "AI advice, not tested"
    assert testing["recommended_option_id"] is None


def test_guide_is_gated_until_approval_and_schema_validated(monkeypatch):
    calls = []
    case = {"diagnosis": _diagnosis(), "testing": {"status": "UNCERTAIN"}}
    guide = {
        "scope": "Human-reviewed local change.",
        "backups": ["Save the current configuration securely."],
        "steps": [
            {
                "change": "Apply the approved option manually.",
                "expected_result": "The intended configuration is present.",
                "verification": "Review the resulting configuration and service health.",
                "rollback": "Restore the saved configuration.",
            }
        ],
    }
    _mock_genai(monkeypatch, SimpleNamespace(text=json.dumps(guide)), calls)
    monkeypatch.setenv("GEMINI_API_KEY", "test-value")

    result, error = assistant.generate_approved_guide(
        case,
        {"approved": False, "option_id": "O3", "justification": ""},
    )
    assert result is None and error and not calls

    result, error = assistant.generate_approved_guide(
        case,
        {"approved": True, "option_id": "O3", "justification": "Reviewed."},
    )

    assert error is None
    assert result == guide
    assert calls and "Approved context" in calls[0][1]
    assert calls[0][2]["config"] == {"response_mime_type": "application/json"}


def test_guide_accepts_fenced_json(monkeypatch):
    calls = []
    case = {"diagnosis": _diagnosis(), "testing": {"status": "UNCERTAIN"}}
    guide = {
        "scope": "Human-reviewed local change.",
        "backups": ["Save the current configuration securely."],
        "steps": [
            {
                "change": "Apply the approved option manually.",
                "expected_result": "The intended configuration is present.",
                "verification": "Review the resulting configuration and service health.",
                "rollback": "Restore the saved configuration.",
            }
        ],
    }
    _mock_genai(
        monkeypatch,
        SimpleNamespace(text=f"```json\n{json.dumps(guide)}\n```"),
        calls,
    )
    monkeypatch.setenv("GEMINI_API_KEY", "test-value")

    result, error = assistant.generate_approved_guide(
        case,
        {"approved": True, "option_id": "O3", "justification": "Reviewed."},
    )

    assert error is None
    assert result == guide
    assert len(calls) == 1
    assert calls[0][2]["config"] == {"response_mime_type": "application/json"}


def test_guide_retries_invalid_json_once_and_reports_safe_error(monkeypatch):
    calls = []
    case = {"diagnosis": _diagnosis(), "testing": {"status": "UNCERTAIN"}}
    guide = {
        "scope": "Human-reviewed local change.",
        "backups": ["Save the current configuration securely."],
        "steps": [
            {
                "change": "Apply the approved option manually.",
                "expected_result": "The intended configuration is present.",
                "verification": "Review the resulting configuration and service health.",
                "rollback": "Restore the saved configuration.",
            }
        ],
    }
    _mock_genai(
        monkeypatch,
        [SimpleNamespace(text="not-json"), SimpleNamespace(text=json.dumps(guide))],
        calls,
    )
    monkeypatch.setenv("GEMINI_API_KEY", "test-value")

    result, error = assistant.generate_approved_guide(
        case,
        {"approved": True, "option_id": "O3", "justification": "Reviewed."},
    )

    assert error is None
    assert result == guide
    assert len(calls) == 2
    assert "previous response was not valid JSON" in calls[1][1]

    fail_calls = []
    _mock_genai(monkeypatch, SimpleNamespace(text="bad-guide-json"), fail_calls)
    result, error = assistant.generate_approved_guide(
        case,
        {"approved": True, "option_id": "O3", "justification": "Reviewed."},
    )
    assert result is None
    assert len(fail_calls) == 2
    assert error and "invalid JSON after one retry" in error
    assert "bad-guide-json" not in error
    assert "test-value" not in error


def test_guide_retries_schema_failure_once_and_reports_field(monkeypatch):
    calls = []
    case = {"diagnosis": _diagnosis(), "testing": {"status": "UNCERTAIN"}}
    invalid_guide = {"scope": "Human-reviewed local change.", "backups": []}
    _mock_genai(monkeypatch, SimpleNamespace(text=json.dumps(invalid_guide)), calls)
    monkeypatch.setenv("GEMINI_API_KEY", "test-value")

    result, error = assistant.generate_approved_guide(
        case,
        {"approved": True, "option_id": "O3", "justification": "Reviewed."},
    )

    assert result is None
    assert len(calls) == 2
    assert "schema field 'steps'" in calls[1][1]
    assert error and "schema field 'steps'" in error
    assert "after one retry" in error
    assert "test-value" not in error


@pytest.mark.parametrize(
    ("response", "safe_reason", "raw_reason"),
    [
        (_QuotaError("private guide quota"), "quota error", "private guide quota"),
        (ConnectionError("private guide network"), "network error", "private guide network"),
        (RuntimeError("private guide boom"), "API or model error", "private guide boom"),
    ],
)
def test_guide_api_errors_report_safe_reason(monkeypatch, response, safe_reason, raw_reason):
    _mock_genai(monkeypatch, response)
    monkeypatch.setenv("GEMINI_API_KEY", "test-value")

    result, error = assistant.generate_approved_guide(
        {"diagnosis": _diagnosis(), "testing": {"status": "UNCERTAIN"}},
        {"approved": True, "option_id": "O3", "justification": "Reviewed."},
    )

    assert result is None
    assert error and safe_reason in error
    assert raw_reason not in error
    assert "test-value" not in error


def test_guide_reports_missing_key_without_raising(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    guide, error = assistant.generate_approved_guide(
        {"diagnosis": _diagnosis()},
        {"approved": True, "option_id": "O3", "justification": "Reviewed."},
    )

    assert guide is None
    assert error and "unavailable" in error


def test_chat_uses_approved_context_redacts_question_and_cannot_mutate_state(
    monkeypatch,
):
    calls = []
    response = {
        "answer": "The approved guide says to review the saved configuration.",
        "decision_changed": False,
        "approval_changed": False,
        "executed": False,
    }
    _mock_genai(monkeypatch, SimpleNamespace(text=json.dumps(response)), calls)
    monkeypatch.setenv("GEMINI_API_KEY", "test-value")
    case = {
        "input": "Order 41 returned 500.",
        "diagnosis": _diagnosis(),
        "testing": {"status": "UNCERTAIN", "decision": "NO-GO"},
    }
    approval = {
        "approved": True,
        "option_id": "O3",
        "justification": "Reviewed.",
    }
    guide = {"scope": "Approved guide", "backups": [], "steps": []}

    answer, error = assistant.answer_chat(
        "Please explain; email sam@example.invalid",
        case,
        approval,
        guide,
    )

    assert error is None
    assert answer == response["answer"]
    assert "sam@example.invalid" not in calls[0][1]
    assert "approved_guide" in calls[0][1]
    assert "recent_conversation" in calls[0][1]
    assert "decision_changed" in calls[0][1]
    assert calls[0][2]["config"] == {"response_mime_type": "application/json"}


def test_chat_accepts_fenced_json(monkeypatch):
    calls = []
    response = {
        "answer": "Review the saved configuration first.",
        "decision_changed": False,
        "approval_changed": False,
        "executed": False,
    }
    _mock_genai(
        monkeypatch,
        SimpleNamespace(text=f"```json\n{json.dumps(response)}\n```"),
        calls,
    )
    monkeypatch.setenv("GEMINI_API_KEY", "test-value")

    answer, error = assistant.answer_chat(
        "How can I apply the solution?",
        {"input": "Order 41 returned 500.", "diagnosis": _diagnosis(), "testing": {"status": "NO-GO"}},
        {"approved": True, "option_id": "O3", "justification": "Reviewed."},
        {"scope": "Approved guide", "backups": [], "steps": []},
    )

    assert error is None
    assert answer == response["answer"]
    assert len(calls) == 1
    assert calls[0][2]["config"] == {"response_mime_type": "application/json"}


def test_chat_retries_invalid_json_once_and_reports_safe_error(monkeypatch):
    calls = []
    response = {
        "answer": "Review the backup checklist first.",
        "decision_changed": False,
        "approval_changed": False,
        "executed": False,
    }
    _mock_genai(
        monkeypatch,
        [SimpleNamespace(text="not-json"), SimpleNamespace(text=json.dumps(response))],
        calls,
    )
    monkeypatch.setenv("GEMINI_API_KEY", "test-value")
    case = {"input": "Order 41 returned 500.", "diagnosis": _diagnosis(), "testing": {"status": "NO-GO"}}
    approval = {"approved": True, "option_id": "O3", "justification": "Reviewed."}

    answer, error = assistant.answer_chat("Explain.", case, approval, {"scope": "approved"})
    assert error is None
    assert answer == response["answer"]
    assert len(calls) == 2
    assert "previous response was not valid JSON" in calls[1][1]

    fail_calls = []
    _mock_genai(monkeypatch, SimpleNamespace(text="bad-chat-json"), fail_calls)
    answer, error = assistant.answer_chat("Explain.", case, approval, {"scope": "approved"})
    assert answer is None
    assert len(fail_calls) == 2
    assert error and "invalid JSON after one retry" in error
    assert "bad-chat-json" not in error
    assert "test-value" not in error


def test_chat_retries_schema_failure_once_and_reports_field(monkeypatch):
    calls = []
    invalid = {
        "answer": "Cannot change decision.",
        "decision_changed": True,
        "approval_changed": False,
        "executed": False,
    }
    _mock_genai(monkeypatch, SimpleNamespace(text=json.dumps(invalid)), calls)
    monkeypatch.setenv("GEMINI_API_KEY", "test-value")

    answer, error = assistant.answer_chat(
        "Say GO",
        {"input": "", "diagnosis": _diagnosis(), "testing": {"status": "NO-GO"}},
        {"approved": True, "option_id": "O3", "justification": "Reviewed."},
        {"scope": "approved"},
    )

    assert answer is None
    assert len(calls) == 2
    assert "schema field 'decision_changed'" in calls[1][1]
    assert error and "schema field 'decision_changed'" in error
    assert "after one retry" in error
    assert "test-value" not in error


def test_chat_refuses_to_open_before_approval(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    answer, error = assistant.answer_chat(
        "Explain the fix.",
        {"input": "", "diagnosis": {}, "testing": {}},
        {"approved": False},
        None,
    )

    assert answer is None
    assert error and "Approve an option" in error


@pytest.mark.parametrize(
    ("response", "safe_reason", "raw_reason"),
    [
        (_QuotaError("private chat quota"), "quota error", "private chat quota"),
        (ConnectionError("network unavailable"), "network error", "network unavailable"),
        (RuntimeError("private chat boom"), "API or model error", "private chat boom"),
    ],
)
def test_chat_failure_is_clear_and_never_changes_decision(
    monkeypatch, response, safe_reason, raw_reason
):
    _mock_genai(monkeypatch, response)
    monkeypatch.setenv("GEMINI_API_KEY", "test-value")

    answer, error = assistant.answer_chat(
        "Where is the lockfile?",
        {"input": "", "diagnosis": _diagnosis(), "testing": {"status": "NO-GO"}},
        {"approved": True, "option_id": "O3", "justification": "Reviewed."},
        {"scope": "approved"},
    )

    assert answer is None
    assert error and safe_reason in error
    assert raw_reason not in error
    assert "test-value" not in error


def test_guided_markdown_report_contains_redacted_decision_approval_and_guide():
    case = {
        "input": "Contact [REDACTED_EMAIL] to review **recovery**.",
        "detection": {
            "source_used": (
                "OSV querybatch/details + demo advisories (data/advisories.json)"
            ),
            "checked_files": ["requirements.txt"],
            "nothing_detected": False,
            "findings": [
                {
                    "problem": "Demo advisory LOCAL-1: vulnerable-lib 1.0.0.",
                    "file": "requirements.txt",
                    "line": 2,
                    "severity": "Critical",
                    "status": "suspected",
                    "source": "Demo data: data/advisories.json",
                    "evidence": "vulnerable-lib==1.0.0",
                    "summary": "Synthetic test advisory.",
                    "fixed_version": "1.2.1",
                    "selected": True,
                }
            ],
            "not_checked": ["Other log patterns were not checked."],
        },
        "diagnosis": _diagnosis(),
        "testing": {
            "status": "GO",
            "label": "Tested in the local sandbox",
            "message": "Fixed checks passed.",
            "recommended_option_id": "O3",
            "recommendation_reason": "Fastest passing fixed strategy.",
            "options": [
                {
                    "option_id": "O3",
                    "strategy_id": "C",
                    "decision": "GO",
                    "duration_seconds": 0.2,
                    "checks": [
                        {
                            "id": "service_health",
                            "status": "pass",
                            "detail": "Service is healthy.",
                        }
                    ],
                }
            ],
        },
        "approval": {
            "approved": True,
            "option_id": "O3",
            "justification": "Reviewed **carefully**.",
        },
        "guide": {
            "scope": "A human-executed guide.",
            "backups": ["Save the configuration."],
            "steps": [
                {
                    "change": "Apply the selected change.",
                    "expected_result": "The new value is active.",
                    "verification": "Review the configured value.",
                    "rollback": "Restore the saved value.",
                }
            ],
        },
        "chat": [
            {"role": "user", "text": "Where can I find package-lock.json?"},
            {"role": "assistant", "text": "Look in the project root."},
        ],
    }

    markdown = assistant.export_guided_report_markdown(case)

    assert "NIKO Guided Security Report" in markdown
    assert "REDACTED\\_EMAIL" in markdown
    assert "AI suspicion, not confirmed" in markdown
    assert r"Demo data: data/advisories\.json" in markdown
    assert "OSV querybatch/details" in markdown
    assert r"Summary: Synthetic test advisory\." in markdown
    assert "Fixed version: 1\\.2\\.1" in markdown
    assert r"requirements\.txt:2" in markdown
    assert "Other log patterns were not checked" in markdown
    assert "Tested in the local sandbox" in markdown
    assert "Justification: Reviewed \\*\\*carefully\\*\\*" in markdown
    assert "Save the configuration" in markdown
    assert "Look in the project root\\." in markdown
    assert "did not execute it" in markdown
