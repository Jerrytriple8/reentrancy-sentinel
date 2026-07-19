// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract VulnerableBank {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    // BUG 1: State update AFTER external call — classic reentrancy
    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "No funds");
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "Transfer failed");
        balances[msg.sender] = 0;  // state change AFTER call
    }

    // BUG 2: .transfer() without reentrancy guard
    function withdrawTransfer() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0);
        balances[msg.sender] = 0;
        payable(msg.sender).transfer(amount);
    }

    // BUG 3: No input validation (missing CEI)
    function withdrawUnchecked() external {
        uint256 amount = balances[msg.sender];
        (bool success, ) = msg.sender.call{value: amount}("");
        balances[msg.sender] = 0;
    }

    // BUG 4: delegatecall to potentially untrusted target
    function execute(address _target, bytes memory _data) external returns (bytes memory) {
        (bool ok, bytes memory res) = _target.delegatecall(_data);
        require(ok);
        return res;
    }

    // BUG 5: cross-function reentrancy with withdraw()
    function transfer(address to, uint256 amount) external {
        require(balances[msg.sender] >= amount);
        balances[msg.sender] -= amount;
        balances[to] += amount;
    }
}
