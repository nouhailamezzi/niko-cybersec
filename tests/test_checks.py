"""Unit tests for every verification check in niko.checks."""

from __future__ import annotations

import json
from pathlib import Path

from niko.checks import (
    check_manifest_available,
    check_patch_present,
    check_policies_conformant,
    check_rpo_met,
    check_rto_met,
    check_service_health,
    check_transactions_intact,
)
from niko.incident import simulate_ransomware_incident
from niko.shop.db import connect_db, replace_policies
from niko.shop.seed import seed_sandbox

TEST_HMAC_KEY = "unit-test-hmac-key"


def test_service_health_pass_and_fail(tmp_path: Path) -> None:
    layout = seed_sandbox(sandbox_dir=tmp_path / "sandbox", hmac_key=TEST_HMAC_KEY)
    ok = check_service_health(layout.live_db, layout.live_lockfile, layout.live_dir)
    assert ok["id"] == "service_health"
    assert ok["critical"] is True
    assert ok["status"] == "pass"

    # Incompatible patch marker causes 503
    (layout.live_dir / "runtime_fault.json").write_text(
        json.dumps({"incompatible_patch": True, "reason": "broken patch"}),
        encoding="utf-8",
    )
    bad_patch = check_service_health(layout.live_db, layout.live_lockfile, layout.live_dir)
    assert bad_patch["status"] == "fail"
    (layout.live_dir / "runtime_fault.json").unlink()

    # Simulated ransomware corruption causes /health failure
    simulate_ransomware_incident(layout)
    corrupted = check_service_health(layout.live_db, layout.live_lockfile, layout.live_dir)
    assert corrupted["status"] == "fail"


def test_patch_present_pass_fail_error(tmp_path: Path) -> None:
    advisories = tmp_path / "advisories.json"
    advisories.write_text(
        json.dumps(
            [
                {
                    "id": "ADV-1",
                    "package": "vulnerable-lib",
                    "vulnerable_versions": ["1.0.0"],
                    "fixed_version": "1.2.1",
                }
            ]
        ),
        encoding="utf-8",
    )
    lockfile = tmp_path / "requirements.lock"

    # Missing lockfile => error
    missing = check_patch_present(lockfile, advisories)
    assert missing["status"] == "error"

    # Vulnerable version => fail
    lockfile.write_text("vulnerable-lib==1.0.0\n", encoding="utf-8")
    vuln = check_patch_present(lockfile, advisories)
    assert vuln["status"] == "fail"
    assert vuln["evidence"]["package"] == "vulnerable-lib"
    assert vuln["evidence"]["version"] == "1.0.0"

    # Fixed version => pass
    lockfile.write_text("vulnerable-lib==1.2.1\n", encoding="utf-8")
    patched = check_patch_present(lockfile, advisories)
    assert patched["status"] == "pass"

    # Missing package in lockfile => error
    lockfile.write_text("other-lib==2.0.0\n", encoding="utf-8")
    absent_pkg = check_patch_present(lockfile, advisories)
    assert absent_pkg["status"] == "error"

    # Missing advisories => error
    no_adv = check_patch_present(lockfile, tmp_path / "nope.json")
    assert no_adv["status"] == "error"


def test_patch_present_ignores_advisories_for_other_lockfile_ecosystems(
    tmp_path: Path,
) -> None:
    advisories = tmp_path / "advisories.json"
    advisories.write_text(
        json.dumps(
            [
                {
                    "id": "PYPI-1",
                    "ecosystem": "pypi",
                    "package": "vulnerable-lib",
                    "vulnerable_versions": ["1.0.0"],
                    "fixed_version": "1.2.1",
                },
                {
                    "id": "NPM-1",
                    "ecosystem": "npm",
                    "package": "checkout-ui",
                    "vulnerable_versions": ["1.0.0"],
                    "fixed_version": "1.0.2",
                },
            ]
        ),
        encoding="utf-8",
    )
    lockfile = tmp_path / "requirements.lock"
    lockfile.write_text("vulnerable-lib==1.2.1\n", encoding="utf-8")

    assert check_patch_present(lockfile, advisories)["status"] == "pass"


def test_manifest_available_pass_and_errors(tmp_path: Path) -> None:
    layout = seed_sandbox(sandbox_dir=tmp_path / "sandbox", hmac_key=TEST_HMAC_KEY)
    chk, data = check_manifest_available(layout.manifest_path, TEST_HMAC_KEY)
    assert chk["status"] == "pass"
    assert data is not None
    assert len(data["orders"]) == 120

    # Wrong key => error
    wrong_key, wrong_data = check_manifest_available(layout.manifest_path, "wrong-key")
    assert wrong_key["status"] == "error"
    assert wrong_data is None

    # Tampered order => error
    tampered = json.loads(layout.manifest_path.read_text(encoding="utf-8"))
    tampered["orders"][0]["order"]["amount"] = 999999.99
    tampered_path = tmp_path / "tampered.json"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
    tampered_chk, tampered_data = check_manifest_available(tampered_path, TEST_HMAC_KEY)
    assert tampered_chk["status"] == "error"
    assert tampered_data is None

    # Missing manifest => error
    missing_chk, missing_data = check_manifest_available(tmp_path / "missing.json", TEST_HMAC_KEY)
    assert missing_chk["status"] == "error"
    assert missing_data is None


def test_transactions_intact_pass_missing_tampered_and_error(tmp_path: Path) -> None:
    layout = seed_sandbox(sandbox_dir=tmp_path / "sandbox", hmac_key=TEST_HMAC_KEY)
    _, manifest = check_manifest_available(layout.manifest_path, TEST_HMAC_KEY)
    assert manifest is not None

    # Intact latest snapshot passes with 0 lost
    chk_ok, metrics_ok = check_transactions_intact(layout.snapshot_latest_db, manifest, TEST_HMAC_KEY)
    assert chk_ok["status"] == "pass"
    assert metrics_ok == {"orders_expected": 120, "orders_lost": 0, "data_loss_seconds": 0.0}

    # Old snapshot fails with 15 missing orders (15 * 30s = 450s)
    chk_old, metrics_old = check_transactions_intact(layout.snapshot_old_db, manifest, TEST_HMAC_KEY)
    assert chk_old["status"] == "fail"
    assert metrics_old["orders_expected"] == 120
    assert metrics_old["orders_lost"] == 15
    assert metrics_old["data_loss_seconds"] == 450.0

    # Tampered order amount in DB triggers HMAC mismatch
    with connect_db(layout.snapshot_latest_db) as conn:
        conn.execute("UPDATE orders SET amount = amount + 1.0 WHERE id = 'ORD-0001'")
        conn.commit()
    chk_tamper, metrics_tamper = check_transactions_intact(
        layout.snapshot_latest_db, manifest, TEST_HMAC_KEY
    )
    assert chk_tamper["status"] == "fail"
    assert metrics_tamper["orders_lost"] == 1
    assert "ORD-0001" in chk_tamper["evidence"]["mismatched_order_ids"]

    # Missing manifest => error
    chk_err, metrics_err = check_transactions_intact(layout.snapshot_latest_db, None, TEST_HMAC_KEY)
    assert chk_err["status"] == "error"
    assert metrics_err["orders_expected"] == 0


def test_policies_conformant_pass_fail_error(tmp_path: Path) -> None:
    layout = seed_sandbox(sandbox_dir=tmp_path / "sandbox", hmac_key=TEST_HMAC_KEY)
    assert check_policies_conformant(layout.live_db)["status"] == "pass"

    replace_policies(
        layout.live_db,
        [
            {"endpoint": "/orders", "required_role": "operator", "enabled": True},
            {"endpoint": "/admin/export", "required_role": "admin", "enabled": False},
            {"endpoint": "/admin/policies", "required_role": "admin", "enabled": True},
        ],
    )
    fail_chk = check_policies_conformant(layout.live_db)
    assert fail_chk["status"] == "fail"
    assert "/admin/export" in fail_chk["detail"]

    err_chk = check_policies_conformant(layout.live_db, tmp_path / "missing_baseline.json")
    assert err_chk["status"] == "error"


def test_rto_and_rpo_checks() -> None:
    assert check_rto_met(1.5, 60.0)["status"] == "pass"
    assert check_rto_met(60.0, 60.0)["status"] == "pass"
    assert check_rto_met(61.0, 60.0)["status"] == "fail"
    assert check_rto_met(1.5, 60.0)["critical"] is False

    assert check_rpo_met(0.0, 300.0)["status"] == "pass"
    assert check_rpo_met(300.0, 300.0)["status"] == "pass"
    assert check_rpo_met(450.0, 300.0)["status"] == "fail"
    assert check_rpo_met(0.0, 300.0, manifest_ok=False)["status"] == "error"
    assert check_rpo_met(0.0, 300.0)["critical"] is False
