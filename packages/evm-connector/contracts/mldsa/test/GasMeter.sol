// SPDX-License-Identifier: MIT

pragma solidity ^0.8.17;

contract GasMeter {
  function measure(address target, bytes calldata data) external returns (uint256 gasUsed, bool success) {
    uint256 gasBefore = gasleft();
    (success, ) = target.call(data);
    gasUsed = gasBefore - gasleft();
  }
}
