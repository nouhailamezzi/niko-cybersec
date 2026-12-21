from __future__ import annotations

import json
from types import SimpleNamespace

import google
import pytest

from dashboard import guided_assistant as assistant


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
    class FakeClient:
        def __init__(self, api_key):
            self.models = SimpleNamespace(generate_content=self.generate_content)

        def generate_content(self, *, model, contents):
            if calls is not None:
                calls.append((model, contents))
            if isinstance(response_or_error, Exception):
                raise response_or_error
            return response_or_error

    monkeypatch.setattr(google, "genai", SimpleNamespace(Client=FakeClient), raising=False)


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
    _mock_genai(
        monkeypatch,
        SimpleNamespace(text=json.dumps(_diagnosis())),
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


@pytest.mark.parametrize(
    "response",
    [
        RuntimeError("quota exceeded"),
        ConnectionError("network unavailable"),
        SimpleNamespace(text="not-json"),
        SimpleNamespace(text=json.dumps(_diagnosis("not in the user input"))),
    ],
)
def test_diagnosis_errors_and_invalid_json_return_clear_messages(
    monkeypatch, response
):
    _mock_genai(monkeypatch, response)
    monkeypatch.setenv("GEMINI_API_KEY", "test-value")

    case, error = assistant.diagnose_problem("Order 41 returned 500.")

    assert case is None
    assert error and "failed or returned invalid JSON" in error
    assert "test-value" not in error


def test_diagnosis_without_key_is_clear_and_does_not_raise(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    case, error = assistant.diagnose_problem("A database recovery failed.")

    assert case is None
    assert error and "not configured" in error


def test_supported_faults_run_existing_fixed_checks_and_recommend_only_from_results():
    diagnosis = _diagnosis()

    testing = assistant.run_supported_tests(
        "Order 41 returned 500.",
        diagnosis,
    )

    assert testing["label"] == "Tested in the local sandbox"
    assert testing["status"] in {"NO-GO", "UNCERTAIN", "GO"}
    assert len(testing["options"]) == 3
    assert all(option["checks"] for option in testing["options"])
    if testing["status"] != "GO":
        assert testing["recommended_option_id"] is None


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


def test_chat_failure_is_clear_and_never_changes_decision(monkeypatch):
    _mock_genai(monkeypatch, ConnectionError("network unavailable"))
    monkeypatch.setenv("GEMINI_API_KEY", "test-value")

    answer, error = assistant.answer_chat(
        "Where is the lockfile?",
        {"input": "", "diagnosis": _diagnosis(), "testing": {"status": "NO-GO"}},
        {"approved": True, "option_id": "O3", "justification": "Reviewed."},
        {"scope": "approved"},
    )

    assert answer is None
    assert error and "failed or returned an invalid response" in error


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
