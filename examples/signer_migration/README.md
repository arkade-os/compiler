# Moving contracts to a new operator signer with `this.tunnel`

Every Arkade Script function compiles to a leaf that names the operator's signer key, tweaked by that function:

```text
<OPERATOR_KEY:renew> OP_CHECKSIG
```

The address commits to that key. After the operator rotates its signer and the old key passes its cutoff, the operator no longer cosigns those leaves, so a virtual output must move before the cutoff or leave by `unilateral`.

`this.tunnel(o)` with the default policy compiles to `OP_TUNNEL` with mask 7: output `o` keeps this input's script, value and exact assets. So the successor keeps the old key too. Mask 6, `{script: false, value: true, assets: true}`, frees the script and still forces the exact value and assets across.

## `renewable_coin.ark`: renews in place

`renew` is `requireRenewal()`, which ends in a mask-7 tunnel. A keeper can renew it forever, but only under the signer it was created with.

Before the cutoff, the owner moves it with `spend` to the same contract built for the new signer:

```text
in 0  RenewableCoin, old signer  (spend)   out 0  RenewableCoin, new signer: same value, same assets
```

Without the owner, it can only move if the operator projects the successor, as the signer upgrade on spend proposed in arkade-os/emulator#204 does. Until the operator runs it, this path does not work, and the owner's `spend` is the way to move the coin. `renew` runs in the proof that registers the coin for a batch, where input 0 is the proof's message and the coin at input 1 pairs with output 0. The client marks out 0 with a signer upgrade, and the operator runs the Arkade Script on a copy of the proof where out 0 pays the old key, so the mask-7 tunnel passes. The contract needs no change:

```text
proof  in 0  message
       in 1  RenewableCoin, old signer  (renew)   out 0  RenewableCoin, new signer, marked as a signer upgrade
```

That pull request lists the SDK helper and the operator's own signer opting in as follow-ups.

## `migratable_identity.ark`: found by an asset

Consumers trust the one unit of `identity`, not the address, as the DIA expiry oracle in the docs does. `renew` keeps it in place. `migrate` lets `admin` move it to any script, such as the same contract under the new signer, with a mask-6 tunnel:

```solidity
require(this.tunnel(0, {script: false, value: true, assets: true}), "carried");
```

```text
in 0  MigratableIdentity, old signer  (migrate)  out 0  replacement script: same value, exactly the same assets
```

The output carries exactly this input's value and assets, so the admin cannot add or drop anything on the way. `admin` still chooses the replacement script, so consumers trust `admin` for migration. The tunnel checks no packets: a contract with state in a packet still checks it, as the oracle's `migrate` does.

## Not covered

- A move without any key into a fixed successor. `new Contract(...)` resolves its child's script, operator key included, when the parent is instantiated, and a contract cannot instantiate itself, so a script cannot name its own successor under a key that does not exist yet.
- Fees. A mask-6 or mask-7 tunnel leaves nothing for an intent fee, as with any covenant renewal today.
