# Submission Prep Bug Log

Bugs discovered while preparing QA fixtures, detector checks, and CLI-verified shotlists on `feature/submission-prep`, and subsequently fixed on `feature/detector`.

---

## BUG-1 (Fixed on `feature/detector`): `_is_negated_or_healthy` suppressed real failed-login/error log lines containing `0` octets (e.g., `10.0.0.5`) or `"user not found"`

- **Location:** `dashboard/problem_detector.py` (`_NEGATION_PREFIX`, `_USER_NOT_FOUND`, `_is_negated_or_healthy`)
- **Resolution:** Restricted the `0` match in `_NEGATION_PREFIX` so embedded octets like `10.0.0.5` do not trigger negation, and normalized `"user/username/account not found"` before running the negation check while keeping `"0 failed login attempts were found"` and `"database corruption not found"` suppressed.
- **Verification:** `tests/test_problem_detector.py::test_negation_does_not_suppress_ipv4_zero_octet_or_user_not_found` and `tests/test_qa_examples.py` (`test_qa_bug_ipv4_zero_octet_suppresses_failed_login`, `test_qa_bug_user_not_found_suppresses_failed_login`) now pass without `xfail`.

---

## BUG-2 (Fixed on `feature/detector`): `package-lock.json` (v2) with empty `"packages": {}` skipped `"dependencies"`

- **Location:** `dashboard/problem_detector.py` (`_package_lock_entries`)
- **Resolution:** When `"packages"` yields no extracted packages (e.g., `{}`), `_package_lock_entries` now falls through to `"dependencies"`.
- **Verification:** `tests/test_problem_detector.py::test_package_lock_empty_packages_falls_back_to_dependencies` and `tests/test_qa_examples.py::test_qa_bug_lockfile_v2_empty_packages_skips_dependencies` now pass without `xfail`.

---

## BUG-3 (Fixed on `feature/detector`): Invalid/truncated `package-lock.json` was listed in `checked_files` despite failing JSON parsing

- **Location:** `dashboard/problem_detector.py` (`detect_uploaded_files`)
- **Resolution:** `checked_files.append(filename)` and `dependency_files_seen += 1` now execute only in the `else:` branch after `_package_lock_entries` succeeds, so invalid JSON `package-lock.json` files appear only in `warnings` and `not_checked`.
- **Verification:** `tests/test_problem_detector.py::test_invalid_manifest_does_not_block_log_checks_and_limits_are_reported` and `tests/test_qa_examples.py::test_qa_bug_truncated_package_lock_marked_checked` now pass without `xfail`.

---

## BUG-4 (Fixed on `feature/detector`): Guided Assistant `run_supported_tests` invoked `--planner legacy` with the fault injected, so sandbox testing could never return `GO`

- **Location:** `dashboard/guided_assistant.py` (`run_supported_tests`)
- **Resolution:** `run_supported_tests` now invokes `python -m niko.cli run --incident ... --planner rules` and maps the evaluated rules-planner strategies (`P1`, `P2`, ...) back to the guided testing payload so evidenced faults reach `GO` when checks pass, wrong/failing plans return `NO-GO`, and `manifest_missing` stays `UNCERTAIN`.
- **Verification:** `tests/test_guided_assistant.py` (`test_supported_faults_run_existing_fixed_checks_and_recommend_only_from_results`, `test_supported_fault_manifest_missing_stays_uncertain`, `test_wrong_plan_report_returns_no_go`) passes.
