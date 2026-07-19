"""Output formatting for analysis findings."""

from __future__ import annotations

import json
from typing import TextIO
import sys

from .analyzer import Finding, Severity


_SEVERITY_COLORS = {
    Severity.CRITICAL: "\033[91m",  # red
    Severity.HIGH: "\033[93m",      # yellow
    Severity.MEDIUM: "\033[96m",    # cyan
    Severity.LOW: "\033[92m",       # green
}
_RESET = "\033[0m"


def _severity_bar(s: Severity) -> str:
    return f"{_SEVERITY_COLORS.get(s, '')}{s.label():>8}{_RESET}"


def report_text(findings: list[Finding], file: TextIO = sys.stdout) -> None:
    if not findings:
        print("✓ No reentrancy vulnerabilities found.", file=file)
        return

    print(f"\n{'=' * 72}", file=file)
    print(f" Reentrancy Sentinel — {len(findings)} finding(s)", file=file)
    print(f"{'=' * 72}\n", file=file)

    for i, f in enumerate(findings, 1):
        print(f" [{i}] {_severity_bar(f.severity)}  {f.filename}:{f.line_number}:{f.column}", file=file)
        print(f"     CWE: {f.cwe_id}", file=file)
        print(f"     Code:   {f.code_snippet}", file=file)
        print(f"     Issue:  {f.description}", file=file)
        print(f"     Fix:    {f.recommendation}", file=file)
        print(file=file)

    counts = {}
    for f in findings:
        counts[f.severity.label()] = counts.get(f.severity.label(), 0) + 1
    summary = ", ".join(f"{c} {s}" for s, c in sorted(counts.items(), key=lambda x: -Severity[x[0]]))
    print(f"Summary: {summary}", file=file)


def report_json(findings: list[Finding], file: TextIO = sys.stdout) -> None:
    data = [
        {
            "severity": f.severity.label(),
            "line": f.line_number,
            "column": f.column,
            "file": f.filename,
            "code": f.code_snippet,
            "description": f.description,
            "recommendation": f.recommendation,
            "cwe": f.cwe_id,
        }
        for f in findings
    ]
    json.dump({"findings": data, "total": len(data)}, file, indent=2)
    print(file=file)
