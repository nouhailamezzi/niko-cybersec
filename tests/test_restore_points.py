"""Restore-point selection and existing-check verification tests."""

from __future__ import annotations

from pathlib import Path

from niko.restore_points import build_restore_points
from niko.shop.seed import seed_sandbox

TEST_HMAC_KEY = "restore-point-test-key"


def test_restore_points_verify_four_candidates_and_select_most_recent_clean(
    tmp_path: Path,
) -> None:
    layout = seed_sandbox(tmp_path / "sandbox", hmac_key=TEST_HMAC_KEY)

    result = build_restore_points(layout, hmac_key=TEST_HMAC_KEY)

    assert [point["id"] for point in result["items"]] == [
        "latest-vulnerable",
        "missing-recent-orders",
        "policy-disabled",
        "clean",
    ]
    assert [point["age_minutes"] for point in result["items"]] == [5, 15, 30, 45]
    assert [point["clean"] for point in result["items"]] == [False, False, False, True]
    assert result["selected_id"] == "clean"
    assert result["warning"] is None
    assert result["items"][-1]["selected"] is True
    assert all(len(point["checks"]) == 7 for point in result["items"])


def test_restore_points_warn_when_none_are_inside_retention_window(tmp_path: Path) -> None:
    layout = seed_sandbox(tmp_path / "sandbox", hmac_key=TEST_HMAC_KEY)

    result = build_restore_points(
        layout,
        hmac_key=TEST_HMAC_KEY,
        retention_minutes=0,
    )

    assert result["selected_id"] is None
    assert result["warning"] == "No clean restore point is inside the retention window."
    assert not any(point["selected"] for point in result["items"])
    assert all("outside the retention window" in point["reason"] or not point["clean"] for point in result["items"])
