// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract CrossChainRelay {
    address public admin;
    mapping(bytes32 => bool) public executed;

    constructor(address _admin) {
        admin = _admin;
    }

    function executeMessage(
        address recipient,
        uint256 amount,
        uint256 nonce,
        bytes32 r,
        bytes32 s,
        uint8 v
    ) external {
        bytes32 digest = keccak256(abi.encodePacked(recipient, amount, nonce));
        require(!executed[digest], "Already executed");
        address signer = ecrecover(digest, v, r, s);
        require(signer == admin, "Invalid signer");
        executed[digest] = true;
        payable(recipient).transfer(amount);
    }
}
