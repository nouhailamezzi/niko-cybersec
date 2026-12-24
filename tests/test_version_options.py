"""Version option analysis tests."""

from __future__ import annotations

from pathlib import Path

from niko.runner import run_scenario

TEST_HMAC_KEY = "version-options-test-key"


def test_default_prefers_compatible_roll_forward(tmp_path: Path) -> None:
    report = run_scenario(
        "default",
        sandbox_dir=tmp_path / "sandbox",
        hmac_key=TEST_HMAC_KEY,
    )

    versions = report["version_options"]
    assert versions["package"] == "vulnerable-lib"
    assert versions["current"] == "1.2.1"
    assert versions["recommended"] == "roll_forward"
    assert [(option["kind"], option["service_health"], option["patch_present"])
            for option in versions["options"]] == [
        ("roll_forward", "pass", "pass"),
        ("downgrade", "pass", "pass"),
    ]
    assert (tmp_path / "sandbox" / "runs" / "version_options" / "roll_forward" / "shop.db").exists()
    assert (tmp_path / "sandbox" / "runs" / "version_options" / "downgrade" / "shop.db").exists()


def test_incompatible_patch_recommends_downgrade(tmp_path: Path) -> None:
    report = run_scenario(
        "c_incompatible_patch",
        sandbox_dir=tmp_path / "sandbox",
        hmac_key=TEST_HMAC_KEY,
    )

    versions = report["version_options"]
    assert versions["recommended"] == "downgrade"
    assert versions["options"][0]["kind"] == "roll_forward"
    assert versions["options"][0]["service_health"] == "fail"
    assert versions["options"][0]["patch_present"] == "pass"
    assert versions["options"][1]["kind"] == "downgrade"
    assert versions["options"][1]["service_health"] == "pass"
    assert versions["options"][1]["patch_present"] == "pass"
