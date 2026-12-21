"""Render NIKO recovery reports as human-reviewed recovery runbooks."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from niko.report_export import markdown_label


def _cell(value: Any) -> str:
    if value is None:
        return "-"
    return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _table(headers: list[str], rows: list[list[Any]]) -> list[str]:
    lines = [
        "| " + " | ".join(_cell(header) for header in headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    lines.extend(
        "| " + " | ".join(_cell(value) for value in row) + " |"
        for row in rows
    )
    return lines


def _strategies(report: dict[str, Any]) -> list[dict[str, Any]]:
    strategies = report.get("strategies", [])
    if not isinstance(strategies, list):
        return []
    return [strategy for strategy in strategies if isinstance(strategy, dict)]


def _checks(strategy: dict[str, Any]) -> list[dict[str, Any]]:
    checks = strategy.get("checks", [])
    if not isinstance(checks, list):
        return []
    return [check for check in checks if isinstance(check, dict)]


def _list_items(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value]


def _missing_evidence(strategies: list[dict[str, Any]]) -> list[str]:
    evidence: list[str] = []
    for strategy in strategies:
        strategy_id = _cell(strategy.get("id"))
        for reason in _list_items(strategy.get("reasons")):
            if any(word in reason.lower() for word in ("missing", "error", "unavailable", "cannot")):
                evidence.append(f"{strategy_id}: {reason}")
        for check in _checks(strategy):
            if check.get("status") == "error":
                detail = check.get("detail")
                suffix = f" — {detail}" if detail else ""
                evidence.append(f"{strategy_id}: {check.get('id', 'check')} could not be verified{suffix}")
    return list(dict.fromkeys(evidence))


def _recovery_actions(
    strategy: dict[str, Any],
    report: dict[str, Any],
) -> list[str]:
    strategy_id = str(strategy.get("id", "")).upper()
    strategy_name = str(strategy.get("name", "the recommended strategy"))
    checks = _checks(strategy)
    check_ids = {str(check.get("id")) for check in checks}

    if strategy_id == "C" or "verified recovery" in strategy_name.lower():
        actions = [
            "Restore the snapshot designated by this strategy into the isolated recovery workspace.",
            "Replay the transaction journal onto the restored database.",
        ]
    elif strategy_id == "B" or "old snapshot" in strategy_name.lower():
        actions = [
            "Restore the old snapshot designated by this strategy into the isolated recovery workspace.",
        ]
    else:
        snapshot = "latest snapshot" if "latest" in strategy_name.lower() else "snapshot designated by this strategy"
        actions = [
            f"Restore the {snapshot} into the isolated recovery workspace.",
        ]

    if "patch_present" in check_ids:
        options = report.get("version_options")
        recommended_option = None
        if isinstance(options, dict):
            for option in options.get("options", []):
                if (
                    isinstance(option, dict)
                    and option.get("kind") == options.get("recommended")
                ):
                    recommended_option = option
                    break
        if recommended_option:
            package = options.get("package", "dependency")
            version = recommended_option.get("version", "the report's recommended version")
            actions.append(f"Apply the reported {package} version {version} and confirm the patch check.")
        else:
            actions.append("Apply the dependency patch required by the strategy and confirm the patch check.")

    if "policies_conformant" in check_ids:
        actions.append("Restore the baseline access policies and confirm policy conformance.")

    if "transactions_intact" in check_ids and strategy_id != "C":
        actions.append("Verify transaction integrity against the evidence recorded for this strategy.")

    check_lines = []
    for check in checks:
        check_id = check.get("id", "unnamed check")
        status = check.get("status", "not recorded")
        detail = check.get("detail")
        item = f"{check_id}: {status}"
        if detail:
            item += f" ({detail})"
        check_lines.append(item)
    verification = "; ".join(check_lines) if check_lines else "the checks recorded in the report"
    actions.append(f"Run and review the strategy's verification checks: {verification}.")
    actions.append("Obtain explicit human approval before reopening or cutting over; GO is not approval.")
    return actions


def _append_optional_sections(lines: list[str], report: dict[str, Any]) -> None:
    rollback = report.get("rollback_plan")
    if isinstance(rollback, dict):
        lines.extend(["## Rollback plan", ""])
        plan_for = rollback.get("for")
        if plan_for is not None:
            lines.extend([f"- Plan for strategy: {_cell(plan_for)}", ""])
        steps = _list_items(rollback.get("steps"))
        if steps:
            lines.extend(f"{index}. {_cell(step)}" for index, step in enumerate(steps, start=1))
            lines.append("")

    continuity = report.get("continuity")
    if isinstance(continuity, dict):
        lines.extend(["## Business continuity", ""])
        rows: list[list[Any]] = []
        for strategy in continuity.get("strategies", []):
            if not isinstance(strategy, dict):
                continue
            for service in strategy.get("services", []):
                if not isinstance(service, dict):
                    continue
                status = service.get("status")
                availability = {
                    "fully": "Fully available",
                    "degraded": "Partially available",
                    "not_at_all": "Not available",
                }.get(status, status)
                rows.append(
                    [
                        strategy.get("strategy"),
                        service.get("service"),
                        availability,
                        ", ".join(_list_items(service.get("failed_checks"))) or "None",
                        service.get("reason"),
                    ]
                )
        lines.extend(
            _table(
                ["Strategy", "Service", "Availability", "Failed checks", "Reason"],
                rows,
            )
        )
        lines.append("")

    restore_points = report.get("restore_points")
    if isinstance(restore_points, dict):
        lines.extend(["## Restore points", ""])
        items = restore_points.get("items", [])
        rows = [
            [
                item.get("id"),
                item.get("age_minutes"),
                item.get("clean"),
                item.get("selected"),
                item.get("reason"),
            ]
            for item in items
            if isinstance(item, dict)
        ]
        lines.extend(_table(["ID", "Age (minutes)", "Clean", "Selected", "Reason"], rows))
        lines.extend(["", f"- Selected ID: {_cell(restore_points.get('selected_id'))}"])
        if restore_points.get("warning"):
            lines.append(f"- Warning: {_cell(restore_points.get('warning'))}")
        lines.append("")

    version_options = report.get("version_options")
    if isinstance(version_options, dict):
        lines.extend(
            [
                "## Version options",
                "",
                f"- Package: {_cell(version_options.get('package'))}",
                f"- Current version: {_cell(version_options.get('current'))}",
                f"- Recommended option: {_cell(version_options.get('recommended'))}",
                f"- Reason: {_cell(version_options.get('reason'))}",
                "",
            ]
        )
        rows = [
            [
                option.get("kind"),
                option.get("version"),
                option.get("service_health"),
                option.get("patch_present"),
                option.get("detail"),
            ]
            for option in version_options.get("options", [])
            if isinstance(option, dict)
        ]
        lines.extend(
            _table(
                ["Option", "Version", "Service health", "Patch present", "Detail"],
                rows,
            )
        )
        lines.append("")

    sbom = report.get("sbom")
    if isinstance(sbom, dict):
        summary = sbom.get("summary", {})
        if not isinstance(summary, dict):
            summary = {}
        lines.extend(
            [
                "## SBOM findings",
                "",
                f"- Format: {_cell(sbom.get('format'))}",
                f"- Ecosystems: {_cell(', '.join(_list_items(sbom.get('ecosystems'))))}",
                f"- Components: {_cell(summary.get('total'))}",
                f"- Vulnerable components: {_cell(summary.get('vulnerable'))}",
                "",
            ]
        )
        rows = [
            [
                component.get("name"),
                component.get("version"),
                component.get("ecosystem"),
                component.get("vulnerable"),
                component.get("advisory_id"),
                component.get("fixed_version"),
            ]
            for component in sbom.get("components", [])
            if isinstance(component, dict)
        ]
        lines.extend(
            _table(
                ["Package", "Version", "Ecosystem", "Vulnerable", "Advisory", "Fixed version"],
                rows,
            )
        )
        lines.append("")


def _append_plans(lines: list[str], strategies: list[dict[str, Any]]) -> None:
    plans = [strategy for strategy in strategies if isinstance(strategy.get("steps"), list)]
    if not plans:
        return
    lines.extend(["## Proposed recovery plans", ""])
    for plan in plans:
        step_log = plan.get("step_log", [])
        if not isinstance(step_log, list):
            step_log = []
        lines.extend(
            [
                f"### {_cell(plan.get('id'))} — {_cell(plan.get('name'))}",
                "",
                f"- Source: {_cell(plan.get('source'))}",
                f"- Rationale: {markdown_label(plan.get('rationale'))}",
                "",
                "Ordered actions:",
                "",
            ]
        )
        for index, step in enumerate(plan["steps"], start=1):
            if not isinstance(step, dict):
                continue
            log_entry = step_log[index - 1] if index <= len(step_log) else {}
            if not isinstance(log_entry, dict):
                log_entry = {}
            params = json.dumps(step.get("params", {}), sort_keys=True)
            lines.append(
                f"{index}. `{_cell(step.get('action'))}` ({_cell(params)}) — "
                f"{_cell(log_entry.get('result'))}; "
                f"{_cell(log_entry.get('seconds'))} seconds."
            )
        lines.append("")


def generate_runbook(report: dict[str, Any]) -> str:
    """Turn a NIKO report dictionary into a Markdown recovery runbook."""
    if not isinstance(report, dict):
        raise TypeError("report must be a dictionary")

    strategies = _strategies(report)
    lines = [
        "# NIKO Recovery Runbook",
        "",
        "## Incident summary",
        "",
        f"- Scenario: {_cell(report.get('scenario'))}",
        f"- Report generated: {_cell(report.get('generated_at'))}",
        f"- RTO objective: {_cell(report.get('rto_seconds'))} seconds",
        f"- RPO objective: {_cell(report.get('rpo_seconds'))} seconds",
        f"- Timing mode: {_cell(report.get('timing_mode'))}",
        f"- Human approval required: {_cell(report.get('human_approval_required'))}",
        "",
        "## Strategy decisions",
        "",
    ]
    if "repair_rounds" in report:
        lines.insert(9, f"- Planner repair rounds: {_cell(report['repair_rounds'])}")
    incident = report.get("incident")
    if isinstance(incident, dict):
        lines.extend(
            [
                "### Incident input",
                "",
                f"- Title: {markdown_label(incident.get('title'))}",
                f"- Description: {markdown_label(incident.get('description'))}",
                f"- Faults: {_cell(', '.join(_list_items(incident.get('faults'))) or 'None')}",
                "",
            ]
        )

    rows = []
    for strategy in strategies:
        reasons = _list_items(strategy.get("reasons"))
        rows.append(
            [
                f"{strategy.get('id', '-')}: {strategy.get('name', '-')}",
                strategy.get("decision"),
                "; ".join(reasons) or "No reason recorded.",
            ]
        )
    lines.extend(_table(["Strategy", "Decision", "Reasons"], rows))
    lines.append("")
    _append_plans(lines, strategies)
    lines.extend(["## Recovery recommendation", ""])

    recommended = report.get("recommended")
    chosen = next(
        (strategy for strategy in strategies if strategy.get("id") == recommended),
        None,
    )
    if recommended is None or chosen is None:
        lines.extend(
            [
                "**No recovery is approved by this report.** No strategy is recommended; do not proceed with recovery cutover.",
                "",
                "### Missing or unverified evidence",
                "",
            ]
        )
        evidence = _missing_evidence(strategies)
        if evidence:
            lines.extend(f"- {_cell(item)}" for item in evidence)
        else:
            lines.append("- The report does not record a specific missing or unverified check.")
        lines.append("")
    else:
        lines.extend(
            [
                f"**Recommended strategy:** {_cell(chosen.get('id'))} — {_cell(chosen.get('name'))}",
                "",
                f"Decision: {_cell(chosen.get('decision'))}. Human approval remains required.",
                "",
                "### Ordered recovery steps",
                "",
            ]
        )
        lines.extend(
            f"{index}. {_cell(step)}"
            for index, step in enumerate(_recovery_actions(chosen, report), start=1)
        )
        lines.append("")

    _append_optional_sections(lines, report)
    lines.extend(
        [
            "## Not verified / limits",
            "",
            "- The incident in this demo is simulated; the report describes a local recovery simulation, not a production incident.",
            "- Recovery operations and configured checks are exercised against local sandbox copies. This output does not verify external or production infrastructure.",
            "- A GO decision means only that the configured checks passed for the report. It is not a guarantee of safe production recovery or permission to cut over.",
            "- Review the evidence and obtain human approval before acting.",
            "",
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m niko.runbook",
        description="Render a NIKO JSON report as a Markdown recovery runbook.",
    )
    parser.add_argument("--report", required=True, help="Path to a NIKO JSON report.")
    parser.add_argument("--out", required=True, help="Path for the Markdown runbook.")
    args = parser.parse_args(argv)

    report_path = Path(args.report)
    output_path = Path(args.out)
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Error reading report '{report_path}': {exc}", file=sys.stderr)
        return 1
    if not isinstance(report, dict):
        print(f"Error: report '{report_path}' must contain a JSON object.", file=sys.stderr)
        return 1

    runbook = generate_runbook(report)
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(runbook, encoding="utf-8")
    except OSError as exc:
        print(f"Error writing runbook '{output_path}': {exc}", file=sys.stderr)
        return 1

    print(f"Runbook written to {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
