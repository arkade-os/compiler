# Lock and Mint

A lock-and-mint bridge with the same shape as a LayerZero / USDT0 deployment
that requires every verifier: a 3-of-3 set. Locking the original asset on the
source mints the representation here. Burning that representation sends it
back. A receive passes only when all three verifiers sign.

The wire format is the one in `layerzero-usdt0-arkade-demo`
(`internal/scripts/builders.go`, `docs/contract-system.md`, and
`internal/protocol/types.go`). That demo configured two verifiers. These
contracts keep every other check and add the third, so threshold and count
are both 3, matching the USDT0 deployments.

The four contracts use packet introspection (`tx.packet(...)`,
`tx.inputs[i].packet(...)`), byte slicing (`substr`, `cat`, `reverseBytes`,
`bytes2uint`, `size`), input arkade-script-hash binding
(`tx.inputs[i].arkadeScriptHash`), and inline SHA256 (`sha256(substr(...))`).
See `https://github.com/ArkLabsHQ/introspector` for the opcode reference.

## Contracts

| File | Role | Go counterpart |
|---|---|---|
| `endpoint.ark` | Pathway state + receive/send transitions | `BuildEndpointReceiveScript`, `BuildEndpointSendScript` |
| `oapp.ark` | Mint/burn application (USDT0 in that deployment) | `BuildOAppReceiveScript`, `BuildOAppSendScript` |
| `receive_marker.ark` | Endpoint→OApp invocation marker | `BuildReceiveInvocationScript` |
| `send_marker.ark` | OApp→Endpoint invocation marker | `BuildSendInvocationScript` |

## Flow

```
                 inbound packet (3-of-3 attested)
                              │
                              ▼
   ┌───────────────────────────────────────────────┐
   │ Endpoint.receive()                            │
   │   - verifies all three verifier signatures    │
   │   - checks LzReceive route fields, packet     │
   │     sizes, versions, and DVN attested-hash    │
   │     binding (sha256 of LzReceive header)      │
   │   - continues Endpoint state                  │
   │   - mints 1 EndpointID asset → ReceiveMarker  │
   └───────────────────────────────────────────────┘
                              │
                              ▼
   ┌───────────────────────────────────────────────┐
   │ OApp.receive()                                │
   │   - reads LzReceive from the marker's prev-Ark│
   │     tx (tx.inputs[0].packet)                  │
   │   - pins recipient output to credit message's │
   │     x-only key                                │
   │   - consumes ReceiveMarker (burns EndpointID) │
   │   - continues OApp state                      │
   │   - mints the bridged asset for the credit    │
   └───────────────────────────────────────────────┘

   ┌───────────────────────────────────────────────┐
   │ OApp.send()                                   │
   │   - emits OAppSendInvocation packet           │
   │   - burns the bridged asset for the amount    │
   │   - continues OApp state                      │
   │   - mints 1 OAppID asset → SendMarker         │
   └───────────────────────────────────────────────┘
                              │
                              ▼
   ┌───────────────────────────────────────────────┐
   │ Endpoint.send()                               │
   │   - reads OAppSendInvocation from marker prev │
   │     tx via tx.inputs[1].packet                │
   │   - checks LzSend GUID = sha256(invocation)   │
   │   - per-field equality between invocation and │
   │     LzSend (sender, dstEID, receiver, amount, │
   │     remoteRecipient, messageHash)             │
   │   - consumes SendMarker (burns OAppID)        │
   │   - continues Endpoint state                  │
   └───────────────────────────────────────────────┘
```

## On-chain enforcement

Every check in the Go reference (`internal/scripts/builders.go`) is now
expressed in Arkade:

| Invariant class | Arkade construct | Underlying opcodes |
|---|---|---|
| 3-of-3 signatures over the canonical receive hash | `require(checkSigFromStack(dvn*Sig, dvn*Pk, attestedHash))` | `OP_CHECKSIGFROMSTACK` |
| Endpoint/OApp state continuation | `tx.outputs[0].script == tx.input.current.script` | `OP_INSPECTOUTPUTSCRIPTPUBKEY` + `OP_PUSHCURRENTINPUTINDEX` + `OP_INSPECTINPUTSCRIPTPUBKEY` |
| Marker output pinning | `tx.outputs[1].script == new ReceiveMarker(…)` | `OP_INSPECTOUTPUTSCRIPTPUBKEY` + VTXO placeholder |
| Marker mint (1 unit) | `tx.outputs[i].assets.lookup(marker) == 1` + `group.sumOutputs == 1` | `OP_INSPECTOUTASSETLOOKUP`, `OP_INSPECTASSETGROUPSUM` |
| Marker burn | `group.sumOutputs == 0` | same |
| Bridged-asset delta == credited amount | `usdt0Group.delta == bytes2uint(reverseBytes(substr(packet, off, 8)))` | `OP_INSPECTASSETGROUPSUM`, `OP_SUBSTR`, `OP_REVERSEBYTES`, `OP_CAT`, `OP_BIN2NUM` |
| Marker pinned to consumer | `tx.inputs[i].arkadeScriptHash == expectedHash` | `OP_INSPECTINPUTARKADESCRIPTHASH` |
| Marker at expected input position | `this.activeInputIndex == k` | `OP_PUSHCURRENTINPUTINDEX` |
| Packet version | `substr(tx.packet(t), 0, 1) == 1` | `OP_INSPECTPACKET`, `OP_SUBSTR` |
| Packet size | `size(tx.packet(t)) == N` | `OP_INSPECTPACKET`, `OP_SIZE`, `OP_NIP` |
| Route preservation | `substr(tx.packet(t), off, len) == endpointID` | `OP_INSPECTPACKET`, `OP_SUBSTR`, `OP_EQUAL` |
| Big-endian numeric packet fields | `bytes2uint(reverseBytes(substr(packet, off, 4)))` | `OP_REVERSEBYTES`, `OP_CAT`, `OP_BIN2NUM` |
| DVN attested-hash binding | `sha256(substr(recv, 1, 140)) == attestedHash` | `OP_INSPECTPACKET`, `OP_SUBSTR`, `OP_SHA256` |
| LzSend GUID = sha256(invocation) | `sha256(substr(tx.inputs[1].packet(20), 0, 175)) == substr(tx.packet(19), 77, 32)` | `OP_INSPECTINPUTPACKET`, `OP_SHA256`, `OP_INSPECTPACKET`, `OP_SUBSTR` |

## Witness convention

A few of the contract bodies reference identifiers that are neither
constructor parameters nor `let` bindings — `attestedHash`, `dvn0Sig`,
`dvn1Sig`, `dvn2Sig` in `Endpoint.receive()`. These are **prover-supplied witness
inputs** declared in the function signature; the Arkade compiler picks
them up from the parameter list and emits the matching `witnessSchema`
entries. The on-chain script then pins each witness to a canonical
packet-derived value before it is used:

- `attestedHash` is pinned twice — once against
  `sha256(substr(LzReceive, 1, 140))` (the on-chain reconstruction of
  the DVN-signed header) and once against `substr(DvnAttestation, 1, 32)`
  (the in-packet attested hash). All three verifier signatures check it.
- `dvn0Sig` / `dvn1Sig` / `dvn2Sig` are checked with `require(checkSigFromStack(...))` against
  the contract-baked verifier pubkeys (which are themselves pinned against the
  in-packet verifier pubkey slots in the Endpoint state).

This is the same pattern `htlc.ark`'s `claim(preimage)` uses for hash
preimages. The witness supplies an unverified value;
the contract body proves it equals the canonical on-chain value before
relying on it.

## Constructor decomposition

The Asset ID constructor parameters (`endpointCtrlAssetId`, `endpointIDAssetId`, `oappCtrlAssetId`, `oappIDAssetId`, `usdt0AssetId`) are `AssetId` values. The artifact lists each as one parameter, and the assembly reads its `txid` and `gidx` fields, the `(txid32, gidx_u16)` pair the `OP_INSPECT*ASSETLOOKUP` / `OP_FINDASSETGROUPBYASSETID` opcodes consume, as placeholders such as `<endpointCtrlAssetId.txid>` and `<endpointCtrlAssetId.gidx>`. An `AssetId` passed to a child constructor (`new ReceiveMarker(…, oappCtrlAssetId)`) is passed field by field. The other identifiers (`endpointID`, `oappID`, `remoteOApp`) are single `bytes32` values.

## Nonce monotonicity

Do not deploy this for real value until the nonce increment below is checked on chain. Until then, a verifier set that signs one header twice can mint the bridged asset again.

The only deliberately-deferred check is **strict nonce monotonicity**
(inbound nonce in next state = previous inbound nonce + 1, and the same
for outbound on `send`). Expressing that needs access to the *previous*
Endpoint state packet via `tx.inputs[currentInputIndex].packet(EndpointState)`,
which the introspector exposes but the compiler's parameterised
input-packet form needs a literal-or-witness index.

**Off-chain safety net.** Replay of an attestation is not possible at the
messaging layer: each verifier signs over the full receive header, which
includes the inbound nonce. An on-chain replay would require a fresh
3-of-3 attestation over the *new* header at the next nonce slot. Honest
verifiers will not produce one, since the source-chain event is single-use
and the signing rule binds (srcEID, sender, dstEID, receiver, nonce) to a
specific emitted event. The route-prefix hash check baked into Endpoint
pins endpointID/oappID/route/verifier keys, so an attacker who tampers with
the nonce field in the next-state packet would need a valid attestation
over the manipulated header.

Adding the strict +1 check is a small follow-up once
`tx.inputs[currentInputIndex]` is wired into the compiler grammar.

## Local checks

```bash
# build and run the lock-and-mint contract tests
cargo test --test examples lock_and_mint
cargo test --test features packet_primitives

# compile a single contract
cargo run -- examples/lock_and_mint/endpoint.ark -o /tmp/endpoint.json

# refresh the playground bundle
./playground/generate_contracts.sh
```

The four contracts show up under "Lock and mint" in the playground
sidebar once `./playground/build.sh` has been run.
