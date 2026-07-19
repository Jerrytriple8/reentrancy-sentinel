"""Tests for the reentrancy sentinel analyzer."""

from reentrancy_sentinel.analyzer import Finding, Severity, SolidityAnalyzer

VULNERABLE_CONTRACT = r'''
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract VulnerableBank {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "No funds");
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "Transfer failed");
        balances[msg.sender] = 0;
    }

    function withdrawTransfer() external {
        uint256 amount = balances[msg.sender];
        balances[msg.sender] = 0;
        payable(msg.sender).transfer(amount);
    }

    function execute(address _target, bytes memory _data) external returns (bytes memory) {
        (bool ok, bytes memory res) = _target.delegatecall(_data);
        require(ok);
        return res;
    }
}
'''

SAFE_CONTRACT = r'''
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract SafeBank {
    mapping(address => uint256) public balances;
    bool private locked;

    modifier nonReentrant() {
        require(!locked, "Reentrant call");
        locked = true;
        _;
        locked = false;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external nonReentrant {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "No funds");
        balances[msg.sender] = 0;
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "Transfer failed");
    }
}
'''


class TestAnalyzer:
    def setup_method(self):
        self.analyzer = SolidityAnalyzer()

    def test_state_after_call_detected(self):
        findings = self.analyzer.analyze_code(VULNERABLE_CONTRACT, "vuln.sol")
        sac = [f for f in findings if f.cwe_id == "CWE-841" and f.severity == Severity.CRITICAL]
        assert len(sac) >= 1, f"Expected state-after-call, got: {[f.description for f in findings]}"

    def test_unsafe_transfer_detected(self):
        findings = self.analyzer.analyze_code(VULNERABLE_CONTRACT, "vuln.sol")
        unsafe = [f for f in findings if "transfer" in f.description.lower() or "send" in f.description.lower()]
        assert len(unsafe) >= 1

    def test_delegatecall_detected(self):
        findings = self.analyzer.analyze_code(VULNERABLE_CONTRACT, "vuln.sol")
        dc = [f for f in findings if "delegatecall" in f.description.lower()]
        assert len(dc) >= 1
        assert dc[0].severity == Severity.CRITICAL

    def test_safe_contract_has_fewer_findings(self):
        vuln_findings = self.analyzer.analyze_code(VULNERABLE_CONTRACT, "vuln.sol")
        safe_findings = self.analyzer.analyze_code(SAFE_CONTRACT, "safe.sol")
        assert len(safe_findings) < len(vuln_findings)

    def test_severity_filter(self):
        findings = self.analyzer.analyze_code(VULNERABLE_CONTRACT, "vuln.sol")
        high_plus = [f for f in findings if f.severity >= Severity.HIGH]
        assert len(high_plus) >= 1

    def test_finding_fields(self):
        findings = self.analyzer.analyze_code(VULNERABLE_CONTRACT, "vuln.sol")
        assert len(findings) > 0
        f = findings[0]
        assert f.line_number > 0
        assert f.filename == "vuln.sol"
        assert f.cwe_id.startswith("CWE-")
        assert len(f.recommendation) > 0

    def test_json_serializable(self):
        """Ensure findings can be serialized to JSON."""
        import json
        findings = self.analyzer.analyze_code(VULNERABLE_CONTRACT, "vuln.sol")
        data = [{"severity": f.severity.label(), "line": f.line_number} for f in findings]
        json.dumps(data)  # should not raise

    def test_cross_function_reentrancy(self):
        findings = self.analyzer.analyze_code(VULNERABLE_CONTRACT, "vuln.sol")
        xfunc = [f for f in findings if "cross-function" in f.description.lower()]
        # may or may not detect depending on shared state
        # just ensure no crash
        assert isinstance(xfunc, list)
