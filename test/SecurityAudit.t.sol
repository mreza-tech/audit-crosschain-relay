// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import {CrossChainRelay} from "../contracts/VulnerableContract.sol";
import {FixedCrossChainRelay} from "../contracts/FixedContract.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

contract SmartWallet {
    uint256 public total;
    receive() external payable { total += msg.value; }
}

contract SecurityAuditTest is Test {
    uint256 constant PK = 0xA11CE;
    uint256 constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    address admin;
    address user = address(0xBEEF);
    CrossChainRelay v1; CrossChainRelay v2;
    FixedCrossChainRelay f1; FixedCrossChainRelay f2;

    function setUp() public {
        admin = vm.addr(PK);
        v1 = new CrossChainRelay(admin); v2 = new CrossChainRelay(admin);
        f1 = new FixedCrossChainRelay(admin); f2 = new FixedCrossChainRelay(admin);
        vm.deal(address(v1), 10 ether); vm.deal(address(v2), 10 ether);
        vm.deal(address(f1), 10 ether); vm.deal(address(f2), 10 ether);
    }

    function _legacy(address to) internal pure returns (uint8 v, bytes32 r, bytes32 s) {
        return vm.sign(PK, keccak256(abi.encodePacked(to, uint256(1 ether), uint256(1))));
    }

    function _typed(FixedCrossChainRelay f, address to) internal view returns (uint8 v, bytes32 r, bytes32 s) {
        return vm.sign(PK, f.hashMessage(to, 1 ether, 1));
    }

    function _twin(uint8 v, bytes32 s) internal pure returns (uint8, bytes32) {
        return (v == 27 ? 28 : 27, bytes32(N - uint256(s)));
    }

    // V-01: tanda tangan "kembaran" diterima
    function test_Vuln_MalleableSignatureAccepted() public {
        (uint8 v, bytes32 r, bytes32 s) = _legacy(user);
        (uint8 v_, bytes32 s_) = _twin(v, s);
        v1.executeMessage(user, 1 ether, 1, r, s_, v_);
        assertEq(user.balance, 1 ether);
        // replay di kontrak yang sama tetap tertahan oleh executed[digest]
        vm.expectRevert("Already executed");
        v1.executeMessage(user, 1 ether, 1, r, s, v);
    }

    function test_Fixed_MalleableSignatureRejected() public {
        (uint8 v, bytes32 r, bytes32 s) = _typed(f1, user);
        (uint8 v_, bytes32 s_) = _twin(v, s);
        vm.expectRevert(abi.encodeWithSelector(ECDSA.ECDSAInvalidSignatureS.selector, s_));
        f1.executeMessage(user, 1 ether, 1, r, s_, v_);
    }

    // V-02: replay lintas kontrak
    function test_Vuln_CrossContractReplay() public {
        (uint8 v, bytes32 r, bytes32 s) = _legacy(user);
        v1.executeMessage(user, 1 ether, 1, r, s, v);
        v2.executeMessage(user, 1 ether, 1, r, s, v);
        assertEq(user.balance, 2 ether);
    }

    function test_Fixed_CrossContractReplayReverts() public {
        (uint8 v, bytes32 r, bytes32 s) = _typed(f1, user);
        f1.executeMessage(user, 1 ether, 1, r, s, v);
        vm.expectRevert("Invalid signer");
        f2.executeMessage(user, 1 ether, 1, r, s, v);
        assertEq(user.balance, 1 ether);
    }

    // V-02: replay lintas chain (state tujuan masih kosong)
    function test_Vuln_CrossChainReplay() public {
        (uint8 v, bytes32 r, bytes32 s) = _legacy(user);
        vm.chainId(137);
        v1.executeMessage(user, 1 ether, 1, r, s, v);
        assertEq(user.balance, 1 ether);
    }

    function test_Fixed_CrossChainReplayReverts() public {
        (uint8 v, bytes32 r, bytes32 s) = _typed(f1, user);
        vm.chainId(137);
        vm.expectRevert("Invalid signer");
        f1.executeMessage(user, 1 ether, 1, r, s, v);
    }

    // V-03: admin address(0) membuat tanda tangan sampah lolos
    function test_Vuln_ZeroAdminBypass() public {
        CrossChainRelay bad = new CrossChainRelay(address(0));
        vm.deal(address(bad), 1 ether);
        bad.executeMessage(user, 1 ether, 1, 0, 0, 0);
        assertEq(user.balance, 1 ether);
    }

    function test_Fixed_ZeroAdminRejected() public {
        vm.expectRevert("Zero admin");
        new FixedCrossChainRelay(address(0));
    }

    // V-04: transfer() hanya memberi 2300 gas
    function test_Vuln_SmartWalletFails() public {
        address w = address(new SmartWallet());
        (uint8 v, bytes32 r, bytes32 s) = _legacy(w);
        vm.expectRevert();
        v1.executeMessage(w, 1 ether, 1, r, s, v);
    }

    function test_Fixed_SmartWalletSucceeds() public {
        address w = address(new SmartWallet());
        (uint8 v, bytes32 r, bytes32 s) = _typed(f1, w);
        f1.executeMessage(w, 1 ether, 1, r, s, v);
        assertEq(w.balance, 1 ether);
    }

    // Fungsi normal dan validasi
    function test_Fixed_NormalThenReplayReverts() public {
        (uint8 v, bytes32 r, bytes32 s) = _typed(f1, user);
        f1.executeMessage(user, 1 ether, 1, r, s, v);
        assertEq(user.balance, 1 ether);
        vm.expectRevert("Already executed");
        f1.executeMessage(user, 1 ether, 1, r, s, v);
    }

    function test_Fixed_TamperedAmountReverts() public {
        (uint8 v, bytes32 r, bytes32 s) = _typed(f1, user);
        vm.expectRevert("Invalid signer");
        f1.executeMessage(user, 5 ether, 1, r, s, v);
    }
}
