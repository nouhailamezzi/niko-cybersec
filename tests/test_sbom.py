"""SBOM generation and advisory-matching tests."""

from __future__ import annotations

from pathlib import Path

from niko.runner import run_scenario
from niko.shop.seed import LOCKFILE_VULNERABLE

TEST_HMAC_KEY = "sbom-test-key"


def test_report_sbom_includes_both_ecosystems_and_synthetic_advisories(
    tmp_path: Path,
) -> None:
    report = run_scenario(
        "default",
        sandbox_dir=tmp_path / "sandbox",
        hmac_key=TEST_HMAC_KEY,
    )

    sbom = report["sbom"]
    assert sbom["format"] == "CycloneDX-1.5"
    assert sbom["ecosystems"] == ["npm", "pypi"]
    assert sbom["summary"] == {"total": 15, "vulnerable": 4}
    assert sbom["cyclonedx"]["bomFormat"] == "CycloneDX"
    assert sbom["cyclonedx"]["specVersion"] == "1.5"
    assert len(sbom["cyclonedx"]["components"]) == 15
    pypi_vulnerable = [
        component for component in sbom["components"]
        if component["ecosystem"] == "pypi" and component["vulnerable"]
    ]
    npm_vulnerable = [
        component for component in sbom["components"]
        if component["ecosystem"] == "npm" and component["vulnerable"]
    ]
    assert {component["name"] for component in pypi_vulnerable} == {
        "vulnerable-lib",
        "unsafe-utils",
    }
    assert {component["name"] for component in npm_vulnerable} == {
        "checkout-ui",
        "sandbox-parser",
    }
    assert all(component["purl"].startswith("pkg:") for component in sbom["components"])
    assert len(LOCKFILE_VULNERABLE.splitlines()) - 1 == 10


def test_sbom_addition_does_not_change_default_decisions_or_patch_checks(
    tmp_path: Path,
) -> None:
    report = run_scenario(
        "default",
        sandbox_dir=tmp_path / "sandbox",
        hmac_key=TEST_HMAC_KEY,
    )
    decisions = {strategy["id"]: strategy["decision"] for strategy in report["strategies"]}
    patch_statuses = {
        strategy["id"]: next(check["status"] for check in strategy["checks"]
                             if check["id"] == "patch_present")
        for strategy in report["strategies"]
    }
    assert decisions == {"A": "NO-GO", "B": "NO-GO", "C": "GO"}
    assert patch_statuses == {"A": "fail", "B": "pass", "C": "pass"}
