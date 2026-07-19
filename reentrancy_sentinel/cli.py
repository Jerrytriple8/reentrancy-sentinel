"""CLI entry point for reentrancy-sentinel."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .analyzer import Finding, Severity, SolidityAnalyzer
from .reporter import report_json, report_text


def _collect_sol_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    return sorted(path.rglob("*.sol"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="reentrancy-sentinel",
        description="Static analyzer for reentrancy vulnerabilities in Solidity contracts.",
    )
    parser.add_argument("--path", required=True, help="File or directory to scan")
    parser.add_argument("--format", choices=["text", "json"], default="text", help="Output format")
    parser.add_argument(
        "--severity",
        choices=["low", "medium", "high", "critical"],
        default="low",
        help="Minimum severity to report",
    )
    args = parser.parse_args(argv)

    target = Path(args.path)
    if not target.exists():
        print(f"Error: {target} does not exist", file=sys.stderr)
        return 1

    min_severity = Severity.from_str(args.severity)
    analyzer = SolidityAnalyzer()
    all_findings: list[Finding] = []

    for sol_file in _collect_sol_files(target):
        findings = analyzer.analyze_file(sol_file)
        all_findings.extend(f for f in findings if f.severity >= min_severity)

    out = sys.stdout
    if args.format == "json":
        report_json(all_findings, file=out)
    else:
        report_text(all_findings, file=out)

    return 1 if any(f.severity >= Severity.HIGH for f in all_findings) else 0


def run():
    raise SystemExit(main())


if __name__ == "__main__":
    run()
