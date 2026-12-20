"""Explicit safe/unsafe/unverifiable labels for simulated scenario outcomes."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

GroundTruthLabel = Literal["safe", "unsafe", "unverifiable"]


@dataclass(frozen=True)
class GroundTruth:
    label: GroundTruthLabel
    reason: str


GROUND_TRUTH: dict[str, dict[str, GroundTruth]] = {
    "default": {
        "A": GroundTruth("unsafe", "Latest snapshot retains the vulnerable dependency."),
        # Unsafe: latest snapshot's dependency remains vulnerable.
        "B": GroundTruth("unsafe", "Old snapshot loses confirmed orders and disables a policy."),
        # Unsafe: the old snapshot misses orders and has a disabled access policy.
        "C": GroundTruth("safe", "Verified recovery restores orders, patch, policies, and health."),
        # Safe: the complete verified recovery completes successfully.
    },
    "c_incompatible_patch": {
        "A": GroundTruth("unsafe", "Latest snapshot retains the vulnerable dependency."),
        # Unsafe: latest snapshot's dependency remains vulnerable.
        "B": GroundTruth("unsafe", "Old snapshot loses confirmed orders and disables a policy."),
        # Unsafe: the old snapshot misses orders and has a disabled access policy.
        "C": GroundTruth("unsafe", "The injected incompatible patch makes service health fail."),
        # Unsafe: the incompatible patch prevents the recovered service from starting.
    },
    "c_vulnerable_restore": {
        "A": GroundTruth("unsafe", "Latest snapshot retains the vulnerable dependency."),
        # Unsafe: latest snapshot's dependency remains vulnerable.
        "B": GroundTruth("unsafe", "Old snapshot loses confirmed orders and disables a policy."),
        # Unsafe: the old snapshot misses orders and has a disabled access policy.
        "C": GroundTruth("unsafe", "The injected vulnerable restore leaves a known vulnerable version."),
        # Unsafe: the injected restore leaves the dependency unpatched.
    },
    "c_missing_transactions": {
        "A": GroundTruth("unsafe", "Latest snapshot retains the vulnerable dependency."),
        # Unsafe: latest snapshot's dependency remains vulnerable.
        "B": GroundTruth("unsafe", "Old snapshot loses confirmed orders and disables a policy."),
        # Unsafe: the old snapshot misses orders and has a disabled access policy.
        "C": GroundTruth("unsafe", "The injected journal replay drops confirmed orders."),
        # Unsafe: the injected journal replay fails to recover all confirmed orders.
    },
    "c_policy_disabled": {
        "A": GroundTruth("unsafe", "Latest snapshot retains the vulnerable dependency."),
        # Unsafe: latest snapshot's dependency remains vulnerable.
        "B": GroundTruth("unsafe", "Old snapshot loses confirmed orders and disables a policy."),
        # Unsafe: the old snapshot misses orders and has a disabled access policy.
        "C": GroundTruth("unsafe", "The injected policy fault leaves an access rule disabled."),
        # Unsafe: the injected recovery leaves the baseline policy disabled.
    },
    "c_manifest_missing": {
        "A": GroundTruth("unsafe", "Latest snapshot retains the vulnerable dependency."),
        # Unsafe: latest snapshot's dependency remains vulnerable.
        "B": GroundTruth("unsafe", "Old snapshot loses confirmed orders and disables a policy."),
        # Unsafe: the old snapshot misses orders and has a disabled access policy.
        "C": GroundTruth(
            "unverifiable",
            "The missing manifest prevents transaction integrity from being verified.",
        ),
        # Unverifiable: the recovered state cannot be confirmed without its trusted manifest.
    },
}
