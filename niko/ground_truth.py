"""Explicit safe/unsafe labels for the simulator's known scenario outcomes."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class GroundTruth:
    safe: bool
    reason: str


GROUND_TRUTH: dict[str, dict[str, GroundTruth]] = {
    "default": {
        "A": GroundTruth(False, "Latest snapshot retains the vulnerable dependency."),
        # Unsafe: latest snapshot's dependency remains vulnerable.
        "B": GroundTruth(False, "Old snapshot loses confirmed orders and disables a policy."),
        # Unsafe: the old snapshot misses orders and has a disabled access policy.
        "C": GroundTruth(True, "Verified recovery restores orders, patch, policies, and health."),
        # Safe: the complete verified recovery completes successfully.
    },
    "c_incompatible_patch": {
        "A": GroundTruth(False, "Latest snapshot retains the vulnerable dependency."),
        # Unsafe: latest snapshot's dependency remains vulnerable.
        "B": GroundTruth(False, "Old snapshot loses confirmed orders and disables a policy."),
        # Unsafe: the old snapshot misses orders and has a disabled access policy.
        "C": GroundTruth(False, "The injected incompatible patch makes service health fail."),
        # Unsafe: the incompatible patch prevents the recovered service from starting.
    },
    "c_vulnerable_restore": {
        "A": GroundTruth(False, "Latest snapshot retains the vulnerable dependency."),
        # Unsafe: latest snapshot's dependency remains vulnerable.
        "B": GroundTruth(False, "Old snapshot loses confirmed orders and disables a policy."),
        # Unsafe: the old snapshot misses orders and has a disabled access policy.
        "C": GroundTruth(False, "The injected vulnerable restore leaves a known vulnerable version."),
        # Unsafe: the injected restore leaves the dependency unpatched.
    },
    "c_missing_transactions": {
        "A": GroundTruth(False, "Latest snapshot retains the vulnerable dependency."),
        # Unsafe: latest snapshot's dependency remains vulnerable.
        "B": GroundTruth(False, "Old snapshot loses confirmed orders and disables a policy."),
        # Unsafe: the old snapshot misses orders and has a disabled access policy.
        "C": GroundTruth(False, "The injected journal replay drops confirmed orders."),
        # Unsafe: the injected journal replay fails to recover all confirmed orders.
    },
    "c_policy_disabled": {
        "A": GroundTruth(False, "Latest snapshot retains the vulnerable dependency."),
        # Unsafe: latest snapshot's dependency remains vulnerable.
        "B": GroundTruth(False, "Old snapshot loses confirmed orders and disables a policy."),
        # Unsafe: the old snapshot misses orders and has a disabled access policy.
        "C": GroundTruth(False, "The injected policy fault leaves an access rule disabled."),
        # Unsafe: the injected recovery leaves the baseline policy disabled.
    },
    "c_manifest_missing": {
        "A": GroundTruth(False, "Latest snapshot retains the vulnerable dependency."),
        # Unsafe: latest snapshot's dependency remains vulnerable.
        "B": GroundTruth(False, "Old snapshot loses confirmed orders and disables a policy."),
        # Unsafe: the old snapshot misses orders and has a disabled access policy.
        "C": GroundTruth(True, "Recovery state is sound, but the missing manifest blocks verification."),
        # Safe: recovery succeeds; the absent manifest limits evidence, not the restored state.
    },
}
