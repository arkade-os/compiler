A hash of two or more `bytes`, `pubkey` or `signature` parameters joined with `+`.

Their lengths vary, so `a + b` and `a' + b'` can be the same bytes for different values. A signature or commitment over the hash then also covers the other values.

Fix: give the parts a fixed length, such as `bytes32`, or hash each part separately.

```solidity
require(sha256(sha256(a) + sha256(b)) == commitment);
```

Reported on the hashed data, so an attribute on the statement holding it, its function or the contract applies to it.
