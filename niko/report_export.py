"""Export decision reports as readable Markdown."""

from __future__ import annotations

import html
import json
import re
from typing import Any


def markdown_label(value: Any) -> str:
    """Render user-provided labels literally rather than as Markdown or HTML."""
    text = "-" if value is None else str(value)
    text = html.escape(text.replace("\r", " ").replace("\n", " "), quote=False)
    return re.sub(r"([\\`*_{}\[\]()#+\-.!|>])", r"\\\1", text)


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


def export_report_markdown(report: dict[str, Any]) -> str:
    """Render the report's decisions and available analysis sections as Markdown."""
    lines = [
        "# NIKO Recovery Decision Report",
        "",
        f"- Scenario: {_cell(report.get('scenario'))}",
        f"- Generated: {_cell(report.get('generated_at'))}",
        f"- Timing mode: {_cell(report.get('timing_mode'))}",
        f"- RTO: {_cell(report.get('rto_seconds'))} seconds",
        f"- RPO: {_cell(report.get('rpo_seconds'))} seconds",
        f"- Recommended strategy: {_cell(report.get('recommended'))}",
        f"- Human approval required: {_cell(report.get('human_approval_required'))}",
        "",
        "## Strategy decisions",
        "",
    ]
    incident = report.get("incident")
    if isinstance(incident, dict):
        lines.extend(
            [
                "## Incident input",
                "",
                f"- Title: {markdown_label(incident.get('title'))}",
                f"- Description: {markdown_label(incident.get('description'))}",
                f"- Faults: {_cell(', '.join(incident.get('faults', [])) or 'None')}",
                "",
            ]
        )
    for strategy in report.get("strategies", []):
        lines.extend(
            [
                f"### {_cell(strategy.get('id'))} · {_cell(strategy.get('name'))}",
                "",
                f"- Decision: {_cell(strategy.get('decision'))}",
                f"- Duration: {_cell(strategy.get('duration_seconds'))} seconds",
                f"- Reasons: {_cell('; '.join(strategy.get('reasons', [])) or 'None')}",
                "",
                *_table(
                    ["Check", "Critical", "Status", "Detail"],
                    [
                        [
                            check.get("id"),
                            check.get("critical"),
                            check.get("status"),
                            check.get("detail"),
                        ]
                        for check in strategy.get("checks", [])
                    ],
                ),
                "",
            ]
        )
        if isinstance(strategy.get("steps"), list):
            step_log = strategy.get("step_log", [])
            if not isinstance(step_log, list):
                step_log = []
            lines.extend(
                [
                    f"- Planner source: {_cell(strategy.get('source'))}",
                    f"- Rationale: {markdown_label(strategy.get('rationale'))}",
                    "",
                    *_table(
                        ["Step", "Action", "Parameters", "Result", "Seconds"],
                        [
                            [
                                index,
                                step.get("action"),
                                json.dumps(step.get("params", {}), sort_keys=True),
                                step_log[index - 1].get("result") if index <= len(step_log) else "-",
                                step_log[index - 1].get("seconds") if index <= len(step_log) else "-",
                            ]
                            for index, step in enumerate(strategy["steps"], start=1)
                        ],
                    ),
                    "",
                ]
            )
        metrics = strategy.get("metrics", {})
        if metrics:
            lines.extend(
                [
                    "Metrics: "
                    + ", ".join(
                        f"{_cell(name)}={_cell(value)}"
                        for name, value in metrics.items()
                    ),
                    "",
                ]
            )

    restore_points = report.get("restore_points")
    if isinstance(restore_points, dict):
        lines.extend(["## Restore points", ""])
        lines.extend(
            _table(
                ["ID", "Age (minutes)", "Clean", "Selected", "Reason"],
                [
                    [
                        item.get("id"),
                        item.get("age_minutes"),
                        item.get("clean"),
                        item.get("selected"),
                        item.get("reason"),
                    ]
                    for item in restore_points.get("items", [])
                ],
            )
        )
        lines.extend(["", f"Selected ID: {_cell(restore_points.get('selected_id'))}", ""])
        if restore_points.get("warning"):
            lines.extend([f"Warning: {_cell(restore_points['warning'])}", ""])

    version_options = report.get("version_options")
    if isinstance(version_options, dict):
        lines.extend(
            [
                "## Version options",
                "",
                f"Package: {_cell(version_options.get('package'))}",
                f"Current version: {_cell(version_options.get('current'))}",
                f"Recommended option: {_cell(version_options.get('recommended'))}",
                f"Reason: {_cell(version_options.get('reason'))}",
                "",
                *_table(
                    ["Option", "Version", "Service health", "Patch present", "Detail"],
                    [
                        [
                            option.get("kind"),
                            option.get("version"),
                            option.get("service_health"),
                            option.get("patch_present"),
                            option.get("detail"),
                        ]
                        for option in version_options.get("options", [])
                    ],
                ),
                "",
            ]
        )

    sbom = report.get("sbom")
    if isinstance(sbom, dict):
        summary = sbom.get("summary", {})
        lines.extend(
            [
                "## SBOM",
                "",
                f"- Format: {_cell(sbom.get('format'))}",
                f"- Ecosystems: {_cell(', '.join(sbom.get('ecosystems', [])))}",
                f"- Components: {_cell(summary.get('total'))}",
                f"- Vulnerable components: {_cell(summary.get('vulnerable'))}",
                "",
                *_table(
                    ["Package", "Version", "Ecosystem", "Vulnerable", "Advisory", "Fixed version"],
                    [
                        [
                            component.get("name"),
                            component.get("version"),
                            component.get("ecosystem"),
                            component.get("vulnerable"),
                            component.get("advisory_id"),
                            component.get("fixed_version"),
                        ]
                        for component in sbom.get("components", [])
                    ],
                ),
                "",
            ]
        )

    impact = report.get("impact")
    if isinstance(impact, dict):
        lines.extend(
            [
                "## Impact analysis",
                "",
                "Single points of failure: "
                + _cell(", ".join(impact.get("spof", [])) or "None"),
                "",
                *_table(
                    ["Failed component", "Affected components", "Business impact"],
                    [
                        [
                            failure.get("failed"),
                            ", ".join(failure.get("affected", [])),
                            failure.get("business_impact"),
                        ]
                        for failure in impact.get("failures", [])
                    ],
                ),
                "",
            ]
        )

    return "\n".join(lines)
