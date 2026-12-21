# QA Detector Examples — Expected Results

All 6 files in `data/examples/qa/` are synthetic fixtures containing no real secrets or customer data. They are read-only inputs for `dashboard/problem_detector.py` (`detect_uploaded_files`).

Note: `dashboard/problem_detector.py` matches `requirements.txt` and `package-lock.json` by exact basename (case-insensitive), so the two `requirements.txt` fixtures live in `vulnerable/` and `clean/` subdirectories.

## Summary table

| Fixture | Type | Expected `checked_files` | Expected findings | Expected `warnings` / `not_checked` |
|---|---|---|---|---|
| `vulnerable/requirements.txt` | PyPI manifest (vulnerable pin) | `["requirements.txt"]` | 1 confirmed OSV finding (`urllib3 1.25.8`, line 2, severity `HIGH`, fixed `1.26.5`) | `warnings`: `[]`; `not_checked` notes log rules did not run |
| `clean/requirements.txt` | PyPI manifest (clean pins) | `["requirements.txt"]` | `[]` (0 findings) | `warnings`: `[]`; `not_checked` notes log rules did not run |
| `package-lock.json` | npm lockfile v3 (vulnerable package) | `["package-lock.json"]` | 1 confirmed OSV finding (`lodash 4.17.15`, line 11, severity `HIGH`, fixed `4.17.21`) | `warnings`: `[]`; `not_checked` notes log rules did not run |
| `clean.log` | Application log (healthy/negated lines) | `["clean.log"]` | `[]` (0 findings) | `warnings`: `[]`; `source_used` reports no exact package versions queried |
| `failed-logins.log` | Auth log (4 failed logins) | `["failed-logins.log"]` | 1 finding (`repeated failed logins`, line 1, severity `High`, status `suspected`, count 4) | `warnings`: `[]`; `not_checked` notes dependency versions not checked |
| `broken.log` | Non-UTF-8 binary log | `[]` | `[]` (0 findings) | `warnings` includes non-UTF-8 skip message; `not_checked` includes decode failure |

## Detailed expectations per file

### 1. `data/examples/qa/vulnerable/requirements.txt`
- Contents: pinned `urllib3==1.25.8` on line 2.
- With mocked OSV returning vulnerability `GHSA-q2q7-5pp4-w6pg` (severity `HIGH`, fixed `1.26.5`):
  - `checked_files`: `["requirements.txt"]`
  - `source_used`: `"OSV querybatch/details + demo advisories (data/advisories.json)"`
  - `findings`: 1 item with `file == "requirements.txt"`, `line == 2`, `status == "confirmed"`, `source == "OSV: GHSA-q2q7-5pp4-w6pg"`, `severity == "HIGH"`, `fixed_version == "1.26.5"`, `evidence == "urllib3==1.25.8"`.
  - `warnings`: `[]`

### 2. `data/examples/qa/clean/requirements.txt`
- Contents: pinned `fastapi==0.115.0` (line 2) and `pydantic==2.9.2` (line 3).
- With mocked OSV returning empty `vulns` lists:
  - `checked_files`: `["requirements.txt"]`
  - `source_used`: `"OSV querybatch/details + demo advisories (data/advisories.json)"`
  - `findings`: `[]`
  - `warnings`: `[]`
  - `not_checked`: includes `"Log rules were not run because no supported log file was uploaded."`

### 3. `data/examples/qa/package-lock.json`
- Contents: lockfile v3 with `"node_modules/lodash"` at line 11 (`version: "4.17.15"`).
- With mocked OSV returning vulnerability `GHSA-35jh-r3h4-6jhm` (severity `HIGH`, fixed `4.17.21`):
  - `checked_files`: `["package-lock.json"]`
  - `source_used`: `"OSV querybatch/details + demo advisories (data/advisories.json)"`
  - `findings`: 1 item with `file == "package-lock.json"`, `line == 11`, `status == "confirmed"`, `source == "OSV: GHSA-35jh-r3h4-6jhm"`, `severity == "HIGH"`, `fixed_version == "4.17.21"`, `evidence == "lodash@4.17.15"`.
  - `warnings`: `[]`

### 4. `data/examples/qa/clean.log`
- Contents: routine 200/201 HTTP logs and negated/healthy lines (`health check passed`, `0 failed login attempts; database integrity check passed`).
- Expected:
  - `checked_files`: `["clean.log"]`
  - `source_used`: `"Not queried (no exact package versions found)."`
  - `findings`: `[]`
  - `warnings`: `[]`
  - `not_checked`: includes `"Dependency versions were not checked because no supported manifest was uploaded."`

### 5. `data/examples/qa/failed-logins.log`
- Contents: 4 synthetic failed-login / authentication-failed lines from `198.51.100.11`.
- Expected:
  - `checked_files`: `["failed-logins.log"]`
  - `source_used`: `"Not queried (no exact package versions found)."`
  - `findings`: 1 item with `file == "failed-logins.log"`, `line == 1`, `severity == "High"`, `status == "suspected"`, `source == "Fixed log rule: repeated failed logins"`, `problem == "4 failed login or authentication events were logged."`.
  - `warnings`: `[]`

### 6. `data/examples/qa/broken.log`
- Contents: non-UTF-8 byte sequence (`\xff\xfe\x00\x00truncated-non-utf8-log\n`).
- Expected:
  - `checked_files`: `[]`
  - `findings`: `[]`
  - `warnings`: `["broken.log was skipped because it is not valid UTF-8 text."]`
  - `not_checked`: includes `"broken.log was not checked because it could not be decoded."`, `"Log rules were not run because no supported log file was uploaded."`, and `"Dependency versions were not checked because no supported manifest was uploaded."`
