"""Core analysis engine for detecting reentrancy vulnerabilities in Solidity."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import ClassVar


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def from_str(cls, s: str) -> Severity:
        return cls[s.upper()]

    def label(self) -> str:
        return self.name


@dataclass
class Finding:
    severity: Severity
    line_number: int
    column: int
    code_snippet: str
    description: str
    recommendation: str
    cwe_id: str
    filename: str = ""


# ── regex patterns ──────────────────────────────────────────────────────────

# External call patterns
RE_EXTERNAL_CALL = re.compile(
    r"(?P<target>\w[\w.]*)\s*\.\s*(?P<method>call|send|transfer|delegatecall)\b",
    re.MULTILINE,
)
RE_LOW_LEVEL_CALL = re.compile(
    r"\.call\s*\{.*?value\s*:",
    re.MULTILINE | re.DOTALL,
)
RE_DELEGATECALL = re.compile(r"\.delegatecall\b", re.MULTILINE)

# State-change patterns (after a line)
RE_STATE_UPDATE = re.compile(
    r"(?P<var>\w[\w.\[\]]*)\s*(?:\+|-|\|\||&&)?=\s*(?!.*\b(address|msg\.sender)\b)(?P<rhs>.+)",
    re.MULTILINE,
)
RE_MAPPING_ASSIGN = re.compile(
    r"\w+\s*\[.*?\]\s*=\s*", re.MULTILINE,
)
RE_INCREMENT = re.compile(
    r"(?P<var>\w+)\s*(\+\+|--|\+=\s*\S+)", re.MULTILINE,
)
RE_BALANCE_ASSIGN = re.compile(
    r"(?P<var>balances|balance)\s*\[.*?\]\s*=", re.MULTILINE,
)

# Require / assert patterns
RE_REQUIRE = re.compile(r"\b(require|assert)\s*\(", re.MULTILINE)
RE_REVERT = re.compile(r"\brevert\b", re.MULTILINE)

# Reentrancy guard patterns
RE_NONCE_OR_GUARD = re.compile(
    r"\b(nonReentrant|locked|_locked|reentrancyLock|_guard)\b", re.MULTILINE | re.IGNORECASE,
)
RE_MODIFIER_USE = re.compile(r"\bnonReentrant\b", re.MULTILINE)

# Function definition
RE_FUNCTION = re.compile(
    r"function\s+(?P<name>\w+)\s*\([^)]*\)(?P<attrs>[^{]*)\{",
    re.MULTILINE,
)

# Address parameter in function
RE_ADDRESS_PARAM = re.compile(r"\baddress\b", re.MULTILINE)


def _line_of(source: str, pos: int) -> tuple[int, int, str]:
    """Return (line_number, column, snippet) for a position in source."""
    lines = source[:pos].split("\n")
    line_no = len(lines)
    col = len(lines[-1]) + 1
    all_lines = source.split("\n")
    snippet = all_lines[line_no - 1].strip() if line_no <= len(all_lines) else ""
    return line_no, col, snippet


def _extract_functions(source: str) -> list[dict]:
    """Extract function bodies with their line ranges."""
    funcs: list[dict] = []
    for m in RE_FUNCTION.finditer(source):
        name = m.group("name")
        start = m.start()
        # find matching brace
        brace_depth = 0
        body_start = source.index("{", m.start())
        for i in range(body_start, len(source)):
            if source[i] == "{":
                brace_depth += 1
            elif source[i] == "}":
                brace_depth -= 1
                if brace_depth == 0:
                    funcs.append({
                        "name": name,
                        "start": start,
                        "body_start": body_start,
                        "end": i,
                        "body": source[body_start + 1 : i],
                        "full": source[start : i + 1],
                        "attrs": m.group("attrs"),
                    })
                    break
    return funcs


def _find_external_calls(body: str, offset: int, source: str) -> list[dict]:
    """Find external calls in a function body, return call info dicts."""
    calls = []
    for m in RE_EXTERNAL_CALL.finditer(body):
        method = m.group("method")
        pos = offset + m.start()
        ln, col, snippet = _line_of(source, pos)
        calls.append({
            "method": method,
            "line": ln,
            "col": col,
            "snippet": snippet,
            "pos": pos,
            "end": offset + m.end(),
        })
    return calls


def _find_state_updates(body: str, offset: int, source: str) -> list[dict]:
    """Find state variable updates in a function body."""
    updates = []
    for m in RE_MAPPING_ASSIGN.finditer(body):
        pos = offset + m.start()
        ln, col, snippet = _line_of(source, pos)
        updates.append({"line": ln, "col": col, "snippet": snippet, "pos": pos})
    for m in RE_INCREMENT.finditer(body):
        pos = offset + m.start()
        ln, col, snippet = _line_of(source, pos)
        # deduplicate if mapping assign already caught it
        if not any(u["pos"] == pos for u in updates):
            updates.append({"line": ln, "col": col, "snippet": snippet, "pos": pos})
    return updates


class SolidityAnalyzer:
    """Analyze Solidity source files for reentrancy patterns."""

    def analyze_file(self, path: str | Path) -> list[Finding]:
        p = Path(path)
        source = p.read_text(encoding="utf-8")
        return self.analyze_code(source, filename=str(p))

    def analyze_code(self, source: str, filename: str = "<input>") -> list[Finding]:
        findings: list[Finding] = []
        findings += self._check_state_after_call(source, filename)
        findings += self._check_missing_cei(source, filename)
        findings += self._check_unsafe_transfer(source, filename)
        findings += self._check_delegatecall(source, filename)
        findings += self._check_cross_function_reentrancy(source, filename)
        findings.sort(key=lambda f: (f.line_number, -f.severity))
        return findings

    # ── detection methods ───────────────────────────────────────────────

    def _check_state_after_call(self, source: str, filename: str) -> list[Finding]:
        """CRITICAL: state update after external call in same function."""
        findings: list[Finding] = []
        for func in _extract_functions(source):
            body = func["body"]
            body_off = func["body_start"] + 1
            calls = _find_external_calls(body, body_off, source)
            updates = _find_state_updates(body, body_off, source)
            for call in calls:
                for upd in updates:
                    if upd["pos"] > call["end"]:
                        findings.append(Finding(
                            severity=Severity.CRITICAL,
                            line_number=call["line"],
                            column=call["col"],
                            code_snippet=call["snippet"],
                            description=(
                                f"State variable updated at line {upd['line']} after "
                                f"external call `{call['method']}()` at line {call['line']} "
                                f"in function `{func['name']}`. Classic reentrancy vector."
                            ),
                            recommendation=(
                                "Apply checks-effects-interactions pattern: update all "
                                "state variables BEFORE making external calls."
                            ),
                            cwe_id="CWE-841",
                            filename=filename,
                        ))
                        break  # one finding per call
        return findings

    def _check_missing_cei(self, source: str, filename: str) -> list[Finding]:
        """MEDIUM: function has external call but no require/assert/revert before it."""
        findings: list[Finding] = []
        for func in _extract_functions(source):
            body = func["body"]
            body_off = func["body_start"] + 1
            calls = _find_external_calls(body, body_off, source)
            if not calls:
                continue
            has_check = bool(RE_REQUIRE.search(body) or RE_REVERT.search(body))
            if not has_check:
                for call in calls:
                    findings.append(Finding(
                        severity=Severity.MEDIUM,
                        line_number=call["line"],
                        column=call["col"],
                        code_snippet=call["snippet"],
                        description=(
                            f"Function `{func['name']}` makes external call "
                            f"`{call['method']}()` with no require/assert/revert guard."
                        ),
                        recommendation=(
                            "Add input validation (require/assert) before external calls "
                            "to enforce expected state preconditions."
                        ),
                        cwe_id="CWE-841",
                        filename=filename,
                    ))
        return findings

    def _check_unsafe_transfer(self, source: str, filename: str) -> list[Finding]:
        """HIGH: .transfer() or .send() without reentrancy guard."""
        findings: list[Finding] = []
        has_guard = bool(RE_MODIFIER_USE.search(source) or RE_NONCE_OR_GUARD.search(source))
        for func in _extract_functions(source):
            body = func["full"]
            body_off = func["start"]
            for m in re.finditer(r"\.(transfer|send)\s*\(", body):
                if has_guard and RE_MODIFIER_USE.search(func["attrs"] or ""):
                    continue
                pos = body_off + m.start()
                ln, col, snippet = _line_of(source, pos)
                findings.append(Finding(
                    severity=Severity.HIGH,
                    line_number=ln,
                    column=col,
                    code_snippet=snippet,
                    description=(
                        f"`.{m.group(1)}()` used in function `{func['name']}` "
                        f"without reentrancy guard. Can fail on contracts with "
                        f"fallback functions and 2300 gas limit."
                    ),
                    recommendation=(
                        "Use call{value: amount}("") with reentrancy guard, or "
                        "pull-based payment pattern instead of push transfers."
                    ),
                    cwe_id="CWE-841",
                    filename=filename,
                ))
        return findings

    def _check_delegatecall(self, source: str, filename: str) -> list[Finding]:
        """CRITICAL: delegatecall to potentially attacker-controlled address."""
        findings: list[Finding] = []
        for m in RE_DELEGATECALL.finditer(source):
            ln, col, snippet = _line_of(source, m.start())
            # Check if target is msg.sender, function param, or storage var
            context = source[max(0, m.start() - 80) : m.start()]
            if re.search(r"\b(msg\.sender|_\w+|s_\w+|\baddr\w*)\b", context):
                findings.append(Finding(
                    severity=Severity.CRITICAL,
                    line_number=ln,
                    column=col,
                    code_snippet=snippet,
                    description=(
                        "delegatecall to address that may be controlled by caller. "
                        "Attacker can execute arbitrary code in contract context."
                    ),
                    recommendation=(
                        "Never delegatecall to untrusted addresses. Use a hardcoded "
                        "implementation address or strict whitelist."
                    ),
                    cwe_id="CWE-829",
                    filename=filename,
                ))
        return findings

    def _check_cross_function_reentrancy(self, source: str, filename: str) -> list[Finding]:
        """HIGH: two functions share state; one has external call, other modifies state."""
        findings: list[Finding] = []
        functions = _extract_functions(source)

        # Collect state vars per function
        func_info: list[dict] = []
        for func in functions:
            body = func["body"]
            body_off = func["body_start"] + 1
            calls = _find_external_calls(body, body_off, source)
            updates = _find_state_updates(body, body_off, source)
            func_info.append({**func, "calls": calls, "updates": updates})

        for i, f1 in enumerate(func_info):
            if not f1["calls"]:
                continue
            for j, f2 in enumerate(func_info):
                if i == j or not f2["updates"]:
                    continue
                # check shared state via snippet overlap
                for call in f1["calls"]:
                    for upd in f2["updates"]:
                        # simple heuristic: both touch same identifier
                        call_vars = set(re.findall(r"\b(\w+)\b", call["snippet"]))
                        upd_vars = set(re.findall(r"\b(\w+)\b", upd["snippet"]))
                        shared = call_vars & upd_vars - {
                            "msg", "sender", "value", "require", "address",
                            "uint", "int", "bool", "mapping", "balance", "balances",
                        }
                        if not shared:
                            # also check if function name matches
                            if f1["name"] == f2["name"]:
                                continue
                            # use simpler: both are in same contract, both touch "balance"
                            if not re.search(r"\b(balances|balance)\b", call["snippet"]) or \
                               not re.search(r"\b(balances|balance)\b", upd["snippet"]):
                                continue
                        findings.append(Finding(
                            severity=Severity.HIGH,
                            line_number=call["line"],
                            column=call["col"],
                            code_snippet=call["snippet"],
                            description=(
                                f"Cross-function reentrancy: function `{f1['name']}` "
                                f"makes external call `{call['method']}()` at line {call['line']}, "
                                f"while function `{f2['name']}` modifies shared state at line {upd['line']}."
                            ),
                            recommendation=(
                                "Use a reentrancyGuard modifier across all functions "
                                "that share mutable state, or consolidate state changes."
                            ),
                            cwe_id="CWE-841",
                            filename=filename,
                        ))
                        break
                else:
                    continue
                break
        return findings
