A contract with offchain paths, none of which accepts a proof.

A virtual output expires with its batch, and renewing it means registering for a new batch with a proof. An Arkade Script function that is not `batchable` fails while the operator checks a proof, so without one that is, the output cannot join a batch offchain and has to be spent or exited before it expires. An offchain path is a leaf without a CSV delay; one that runs no Arkade Script accepts every proof, so a contract with such a leaf is not reported.

Fix: mark a function `batchable` that is safe in a proof: one that checks a transaction signature of whoever may move the output, or one that checks the proof itself.

```solidity
batchable function spend(signature userSig) {
    require(checkSig(userSig, user));
}

batchable function renew() {
    requireRenewal();
}
```

A `batchable` function accepts every proof type, so an unsigned one must require `register`, as `requireRenewal()` does.

Reported on the contract's name, so an attribute on the contract applies to it.
