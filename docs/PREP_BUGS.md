# Submission Prep Bug Log

Bugs discovered while preparing QA fixtures, detector checks, and CLI-verified shotlists on `feature/submission-prep`. None of these bugs were modified in existing code per the parallel-development rule.

---

## BUG-1: `_is_negated_or_healthy` suppresses real failed-login log lines containing `0` octets (e.g., `10.0.0.5`) or `"user not found"`

- **Location:** `dashboard/problem_detector.py` (`_NEGATION_PREFIX` line 75, `_NEGATION_SUFFIX` line 79, `_is_negated_or_healthy` lines 131-140)
- **Expected behavior:** Repeated failed-login lines such as `10.0.0.5 failed login` or `failed login for user qa-eve: user not found` should be counted toward the `repeated failed logins` rule.
- **Actual behavior:**
  - `_NEGATION_PREFIX` contains `\b0\b`, which matches `.0.` inside IPv4 addresses (like `10.0.0.5` or `192.0.2.10`) when the IP appears within 60 characters before a subject keyword (`failed`, `login`, `password`, etc.).
  - `_NEGATION_SUFFIX` contains `not found`, which matches `user not found` when it appears within 60 characters after a subject keyword.
  - Both cause `_is_negated_or_healthy(line)` to return `True`, silently dropping the log line.
- **Steps to reproduce:**
  ```powershell
  .\.venv\Scripts\python.exe -c "from dashboard.problem_detector import detect_uploaded_files; print(detect_uploaded_files([('auth.log', b'10.0.0.5 failed login\n10.0.0.5 authentication failed\n10.0.0.5 invalid password\n')], osv_query=lambda q: [])['findings'])"
  .\.venv\Scripts\python.exe -c "from dashboard.problem_detector import detect_uploaded_files; print(detect_uploaded_files([('auth.log', b'failed login: user not found\nfailed login: user not found\nfailed login: user not found\n')], osv_query=lambda q: [])['findings'])"
  ```
  Both print `[]` instead of a High-severity `repeated failed logins` finding.
- **Automated coverage:** Marked `@pytest.mark.xfail` in `tests/test_qa_examples.py`.

---

## BUG-2: `package-lock.json` (v2) with empty `"packages": {}` skips `"dependencies"`

- **Location:** `dashboard/problem_detector.py` (`_package_lock_entries`, lines 313-336)
- **Expected behavior:** If `"packages"` is an empty dict `{}` while `"dependencies"` contains pinned npm packages, the detector should fall back to `"dependencies"`.
- **Actual behavior:** `_package_lock_entries` checks `if isinstance(package_records, dict):` and returns early at line 336 even when `packages` is `{}` and yielded 0 packages.
- **Steps to reproduce:**
  ```powershell
  @'
  from dashboard.problem_detector import detect_uploaded_files
  payload = b'{"name": "app", "lockfileVersion": 2, "packages": {}, "dependencies": {"lodash": {"version": "4.17.15"}}}'
  print(detect_uploaded_files([('package-lock.json', payload)], osv_query=lambda q: [{'vulns': [{'id': 'GHSA-35jh-r3h4-6jhm'}]} for _ in q], osv_vulnerability_query=lambda vid: {'id': vid, 'summary': 'vuln'}))
  '@ | .\.venv\Scripts\python.exe -
  ```
  `findings` is `[]` and `not_checked` reports `"No exact package versions were found; range-only and unpinned dependencies were skipped."`
- **Automated coverage:** Marked `@pytest.mark.xfail` in `tests/test_qa_examples.py`.

---

## BUG-3: Invalid/truncated `package-lock.json` is listed in `checked_files` despite failing JSON parsing

- **Location:** `dashboard/problem_detector.py` (`detect_uploaded_files`, lines 642 and 651-656)
- **Expected behavior:** A file that fails JSON parsing and is explicitly recorded in `not_checked` as `"package-lock.json was not checked because it is invalid JSON."` should not also appear in `checked_files` (consistent with non-UTF-8 files, which are omitted from `checked_files`).
- **Actual behavior:** `checked_files.append(filename)` runs at line 642 before `_package_lock_entries` validates JSON at line 652, so `"package-lock.json"` is returned in both `checked_files` and `not_checked`.
- **Steps to reproduce:**
  ```powershell
  @'
  from dashboard.problem_detector import detect_uploaded_files
  res = detect_uploaded_files([('package-lock.json', b'{"name": "app", "packages": {')], osv_query=lambda q: [])
  print("checked_files:", res["checked_files"])
  print("not_checked:", res["not_checked"])
  '@ | .\.venv\Scripts\python.exe -
  ```
- **Automated coverage:** Marked `@pytest.mark.xfail` in `tests/test_qa_examples.py`.

---

## BUG-4: Guided Assistant `run_supported_tests` invokes `--planner legacy` with the fault injected, so sandbox testing can never return `GO`

- **Location:** `dashboard/guided_assistant.py` (`run_supported_tests`, lines 438-475) and `niko/runner.py` (`run_incident`, lines 264-269)
- **Expected behavior:** When a diagnosis maps evidenced findings to a supported fault (such as `vulnerable_restore` or `missing_transactions`), sandbox testing should be able to evaluate a valid recovery path (`GO`) as well as failing strategies (`NO-GO`), matching the `if testing["recommended_option_id"]:` `GO` branch in `dashboard/app.py` (lines 554-564).
- **Actual behavior:** `run_supported_tests` runs `python -m niko.cli run --incident <temp> --planner legacy`. In `run_incident`, any non-empty `faults` list injects the fault(s) directly into Strategy `C` while Strategies `A` and `B` already fail critical checks by design. As a result, all 3 strategies (`A`, `B`, `C`) return `NO-GO` (or `UNCERTAIN` for `manifest_missing`), and `run_supported_tests` never produces `status == "GO"`.
- **Steps to reproduce:**
  ```powershell
  .\.venv\Scripts\python.exe -m niko.cli run --incident data/examples/c_vulnerable_restore.json --planner legacy --out reports/repro-legacy.json --sandbox-dir sandbox/repro-legacy
  ```
  Output: `Incident input complete (A=NO-GO, B=NO-GO, C=NO-GO; recommended=None).`
  Compare with `--planner rules`, which repairs the fault:
  ```powershell
  .\.venv\Scripts\python.exe -m niko.cli run --incident data/examples/c_vulnerable_restore.json --planner rules --out reports/repro-rules.json --sandbox-dir sandbox/repro-rules
  ```
  Output: `Incident input complete (P1=GO; recommended=P1).`
