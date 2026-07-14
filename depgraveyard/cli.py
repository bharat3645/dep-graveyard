"""Command-line entrypoint for dep-graveyard.

Usage:
    python -m depgraveyard scan requirements.txt
    python -m depgraveyard scan package.json --format json --output report.json
    python -m depgraveyard scan requirements.txt --summary
"""

import argparse
import sys
from typing import List, Optional

from .ecosystems import detect_ecosystem
from .llm import summarize_report
from .pipeline import scan_manifest
from .registry import LiveRegistryClient
from .report import to_json, to_markdown
from .vulnerabilities import OSVClient


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="depgraveyard",
        description="Supply-chain dependency risk & remediation advisor.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Scan a manifest file and produce a risk report.")
    scan_parser.add_argument("manifest", help="Path to requirements.txt or package.json")
    scan_parser.add_argument(
        "--format",
        choices=["markdown", "json"],
        default="markdown",
        help="Report output format (default: markdown)",
    )
    scan_parser.add_argument(
        "--output",
        "-o",
        default=None,
        help="Write the report to this file instead of stdout.",
    )
    scan_parser.add_argument(
        "--summary",
        action="store_true",
        help="Also print a one-paragraph narrative summary (uses ANTHROPIC_API_KEY if set, "
        "otherwise a deterministic template).",
    )

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        return _run_scan(args)

    parser.print_help()
    return 1


def _run_scan(args) -> int:
    try:
        ecosystem = detect_ecosystem(args.manifest)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    registry_client = LiveRegistryClient()
    vuln_client = OSVClient()

    try:
        entries = scan_manifest(args.manifest, registry_client, vuln_client, ecosystem=ecosystem)
    except FileNotFoundError:
        print(f"error: manifest not found: {args.manifest}", file=sys.stderr)
        return 2

    if args.format == "json":
        rendered = to_json(entries)
    else:
        rendered = to_markdown(entries, title=f"dep-graveyard report — {args.manifest}")

    if args.summary:
        narrative = summarize_report(entries)
        rendered += "\n\n## Narrative Summary\n\n" + narrative + "\n"

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(rendered)
        print(f"Report written to {args.output}")
    else:
        print(rendered)

    return 0


if __name__ == "__main__":
    sys.exit(main())
