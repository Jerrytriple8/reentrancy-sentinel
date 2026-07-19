# Reentrancy Sentinel

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-pytest-yellow.svg)](tests/)

Static analyzer for **reentrancy vulnerabilities** in Solidity smart contracts.

## What is Reentrancy?

Reentrancy is the most devastating class of smart contract vulnerability — responsible for the [DAO hack](https://blog.openzeppelin.com/15-lines-of-code-that-could-have-prevented-thedao-hack/) ($60M loss). It occurs when a contract makes an external call before resolving its internal state, allowing the called contract to re-enter the original function and drain funds.

## Installation

```bash
pip install .
```

Or for development:

```bash
pip install -e ".[dev]"
```

## Usage

Scan a single file:

```bash
reentrancy-sentinel --path contracts/MyToken.sol
```

Scan an entire directory:

```bash
reentrancy-sentinel --path contracts/
```

JSON output:

```bash
reentrancy-sentinel --path contracts/ --format json
```

Filter by severity:

```bash
reentrancy-sentinel --path contracts/ --severity high
```

Python API:

```python
from reentrancy_sentinel.analyzer import SolidityAnalyzer

analyzer = SolidityAnalyzer()
findings = analyzer.analyze_file("contracts/Vulnerable.sol")
for f in findings:
    print(f"[{f.severity.label()}] line {f.line_number}: {f.description}")
```

## Detection Patterns

| Pattern | Severity | Description |
|---------|----------|-------------|
| **State-after-call** | CRITICAL | External call (`call`, `send`, `transfer`) before state variable update. Classic reentrancy vector. |
| **Missing CEI** | MEDIUM | Function makes external call without `require`/`assert`/`revert` guard. |
| **Unsafe ETH transfer** | HIGH | Uses `.transfer()` or `.send()` which forward only 2300 gas — can fail on contracts with complex fallbacks. |
| **Delegatecall** | CRITICAL | `delegatecall` to address that could be attacker-controlled. Executes arbitrary code in contract context. |
| **Cross-function reentrancy** | HIGH | Two functions share mutable state; one makes external call, other modifies that state. |

## Example Output

```
========================================================================
 Reentrancy Sentinel — 5 finding(s)
========================================================================

 [1] CRITICAL  examples/vulnerable.sol:17:26
     CWE: CWE-841
     Code:   (bool success, ) = msg.sender.call{value: amount}("");
     Issue:  State variable updated at line 20 after external call `call()` at line 17 ...
     Fix:    Apply checks-effects-interactions pattern: update all state variables BEFORE ...

 [2]     HIGH  examples/vulnerable.sol:28:33
     CWE: CWE-841
     Code:   payable(msg.sender).transfer(amount);
     Issue:  `.transfer()` used in function `withdrawTransfer` without reentrancy guard.
     Fix:    Use call{value: amount}("") with reentrancy guard, or pull-based payment pattern.

 [3]   MEDIUM  examples/vulnerable.sol:33:26
     CWE: CWE-841
     Code:   (bool success, ) = msg.sender.call{value: amount}("");
     Issue:  Function `withdrawUnchecked` makes external call `call()` with no require guard.
     Fix:    Add input validation (require/assert) before external calls.

 [4] CRITICAL  examples/vulnerable.sol:40:36
     CWE: CWE-829
     Code:   (bool ok, bytes memory res) = _target.delegatecall(_data);
     Issue:  delegatecall to address that may be controlled by caller.
     Fix:    Never delegatecall to untrusted addresses.
```

## Limitations

- **Regex-based**: Not a full Solidity parser. May produce false positives/negatives on complex or unusual syntax.
- **No cross-file analysis**: Doesn't resolve imports or track state across multiple contracts/files.
- **No data flow**: Doesn't track how values flow through intermediate variables.
- **Solidity 0.8+ focus**: Tested against modern Solidity; older pragma patterns may differ.
- **No assembly detection**: Inline assembly (`assembly { }`) blocks are not analyzed.

For production audits, combine with [Slither](https://github.com/crytic/slither), [Mythril](https://github.com/ConsenSys/mythril), and manual review.

## Contributing

1. Fork the repo
2. Create a feature branch: `git checkout -b feature/my-pattern`
3. Add tests in `tests/`
4. Run tests: `pytest tests/ -v`
5. Submit a PR

## License

[MIT](LICENSE)
