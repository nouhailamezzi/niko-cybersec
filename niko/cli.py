"""Command-line interface for NIKO CyberSec."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from niko.config import (
    DEFAULT_RPO_SECONDS,
    DEFAULT_RTO_SECONDS,
    DEFAULT_SANDBOX_DIR,
)
from niko.incident_spec import load_incident_spec
from niko.runner import (
    default_report_path,
    list_scenarios,
    run_incident,
    run_incident_with_planner,
    run_scenario,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m niko.cli",
        description="NIKO CyberSec recovery decision engine CLI.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser(
        "run",
        help="Run a named scenario or incident and write a validated JSON report.",
    )
    run_parser.add_argument(
        "--scenario",
        default=None,
        help="Scenario name to execute (see list-scenarios).",
    )
    run_parser.add_argument(
        "--incident",
        type=Path,
        help="Path to a validated incident JSON spec.",
    )
    run_parser.add_argument(
        "--planner",
        choices=("ai", "rules", "legacy"),
        default="legacy",
        help="Incident treatment planner (default: legacy fixed strategies).",
    )
    run_parser.add_argument(
        "--out",
        default=str(default_report_path()),
        help="Output path for the JSON report (default: reports/latest.json).",
    )
    run_parser.add_argument(
        "--sandbox-dir",
        default=str(DEFAULT_SANDBOX_DIR),
        help="Isolated sandbox directory (default: ./sandbox).",
    )
    run_parser.add_argument(
        "--rto",
        type=float,
        default=None,
        help=f"RTO threshold in seconds (default: {DEFAULT_RTO_SECONDS}).",
    )
    run_parser.add_argument(
        "--rpo",
        type=float,
        default=None,
        help=f"RPO threshold in seconds (default: {DEFAULT_RPO_SECONDS}).",
    )
    run_parser.add_argument(
        "--slow",
        action="store_true",
        help="Add existing strategy delays (legacy planner only).",
    )

    subparsers.add_parser(
        "list-scenarios",
        help="Print available scenario names as a JSON list.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "list-scenarios":
        print(json.dumps(list_scenarios()))
        return 0

    if args.command == "run":
        if args.incident and args.scenario:
            print("Error: use either --incident or --scenario, not both.", file=sys.stderr)
            return 1
        if args.incident and (args.rto is not None or args.rpo is not None):
            print(
                "Error: set rto_seconds and rpo_seconds in the incident JSON when using --incident.",
                file=sys.stderr,
            )
            return 1
        if not args.incident and args.planner != "legacy":
            print("Error: --planner ai|rules requires --incident.", file=sys.stderr)
            return 1

        out_path = Path(args.out)
        sandbox_dir = Path(args.sandbox_dir)
        try:
            if args.incident:
                incident = load_incident_spec(args.incident)
                if args.planner == "legacy":
                    report = run_incident(
                        incident,
                        sandbox_dir=sandbox_dir,
                        out_path=out_path,
                        slow=args.slow,
                    )
                else:
                    report = run_incident_with_planner(
                        incident,
                        planner=args.planner,
                        sandbox_dir=sandbox_dir,
                        out_path=out_path,
                    )
            else:
                report = run_scenario(
                    args.scenario or "default",
                    sandbox_dir=sandbox_dir,
                    out_path=out_path,
                    rto_seconds=(
                        args.rto if args.rto is not None else DEFAULT_RTO_SECONDS
                    ),
                    rpo_seconds=(
                        args.rpo if args.rpo is not None else DEFAULT_RPO_SECONDS
                    ),
                    slow=args.slow,
                )
        except Exception as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        summary = ", ".join(f"{s['id']}={s['decision']}" for s in report["strategies"])
        subject = "Incident input" if "incident" in report else f"Scenario '{report['scenario']}'"
        print(
            f"{subject} complete ({summary}; "
            f"recommended={report['recommended']}). Report written to {out_path}"
        )
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
