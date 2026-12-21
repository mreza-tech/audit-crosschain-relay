// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

contract FixedCrossChainRelay is EIP712, ReentrancyGuard {
    bytes32 public constant MESSAGE_TYPEHASH =
        keccak256("Message(address recipient,uint256 amount,uint256 nonce)");

    address public immutable admin;
    mapping(uint256 => bool) public usedNonces;

    event MessageExecuted(address indexed recipient, uint256 amount, uint256 indexed nonce);

    constructor(address _admin) EIP712("CrossChainRelay", "1") {
        require(_admin != address(0), "Zero admin");
        admin = _admin;
    }

    receive() external payable {}

    function hashMessage(address recipient, uint256 amount, uint256 nonce) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(MESSAGE_TYPEHASH, recipient, amount, nonce)));
    }

    function executeMessage(address recipient, uint256 amount, uint256 nonce, bytes32 r, bytes32 s, uint8 v)
        external
        nonReentrant
    {
        require(recipient != address(0), "Zero recipient");
        require(!usedNonces[nonce], "Already executed");
        // ECDSA.recover menolak s tinggi dan hasil address(0)
        require(ECDSA.recover(hashMessage(recipient, amount, nonce), v, r, s) == admin, "Invalid signer");
        usedNonces[nonce] = true;
        emit MessageExecuted(recipient, amount, nonce);
        (bool ok,) = payable(recipient).call{value: amount}("");
        require(ok, "Transfer failed");
    }
}
