"""Command-line interface for NIKO CyberSec."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from niko.compare import compare_scenarios
from niko.config import (
    DEFAULT_REPORTS_DIR,
    DEFAULT_RPO_SECONDS,
    DEFAULT_RTO_SECONDS,
    DEFAULT_SANDBOX_DIR,
)
from niko.runner import default_report_path, list_scenarios, run_scenario


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m niko.cli",
        description="NIKO CyberSec recovery decision engine CLI.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser(
        "run",
        help="Run a recovery simulation scenario and write a validated JSON report.",
    )
    run_parser.add_argument(
        "--scenario",
        default="default",
        help="Scenario name to execute (see list-scenarios).",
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
        default=DEFAULT_RTO_SECONDS,
        help=f"RTO threshold in seconds (default: {DEFAULT_RTO_SECONDS}).",
    )
    run_parser.add_argument(
        "--rpo",
        type=float,
        default=DEFAULT_RPO_SECONDS,
        help=f"RPO threshold in seconds (default: {DEFAULT_RPO_SECONDS}).",
    )
    run_parser.add_argument(
        "--slow",
        action="store_true",
        help="Add strategy-specific demo delays (about 3s for A, 12s for B, 25s for C).",
    )

    compare_parser = subparsers.add_parser(
        "compare",
        help="Compare health-only approvals with NIKO across all scenarios.",
    )
    compare_parser.add_argument(
        "--out",
        default=str(DEFAULT_REPORTS_DIR / "comparison.json"),
        help="Output path for the comparison JSON report.",
    )
    compare_parser.add_argument(
        "--sandbox-dir",
        default=str(DEFAULT_SANDBOX_DIR / "comparison"),
        help="Isolated root for each comparison scenario's sandbox.",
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

    if args.command == "compare":
        try:
            comparison = compare_scenarios(
                sandbox_dir=Path(args.sandbox_dir),
                out_path=Path(args.out),
            )
        except Exception as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        print(
            f"Compared {sum(len(s['strategies']) for s in comparison['scenarios'])} strategies. "
            f"Results written to {args.out}"
        )
        return 0

    if args.command == "run":
        out_path = Path(args.out)
        sandbox_dir = Path(args.sandbox_dir)
        try:
            report = run_scenario(
                args.scenario,
                sandbox_dir=sandbox_dir,
                out_path=out_path,
                rto_seconds=args.rto,
                rpo_seconds=args.rpo,
                slow=args.slow,
            )
        except Exception as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        summary = ", ".join(f"{s['id']}={s['decision']}" for s in report["strategies"])
        print(
            f"Scenario '{report['scenario']}' complete ({summary}; "
            f"recommended={report['recommended']}). Report written to {out_path}"
        )
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
