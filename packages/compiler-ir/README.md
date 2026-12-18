# Arkade Studio Graph IR

`@arkade-os/compiler-ir` lowers a versioned JSON graph to an Arkade Language project. Each contract actor produces one `.ark` entry. Custom struct declarations go in a shared `Types.ark` import.

```text
packages/compiler-ir/
  src/
    schema.ts       Zod schemas and Graph IR types
    values.ts       Constructor types and arguments
    validate.ts     Graph consistency and diagnostics
    lower.ts        Arkade Language emission
    index.ts        Public API
  examples/
    escrow-orderbook.json
    generate.mjs
  test/
    lower.test.ts
    golden/         Reviewed copies of generated source
```

## Generate the example

Run from `packages/compiler-ir`.

```sh
npm ci --include=dev
npm run build
node examples/generate.mjs
```

The `atomic-fill` edge spends Escrow at input 0 and OrderBook at input 1. It routes 4,000 sats and 9 bid-asset units into a new FilledEscrow, and 1,200 sats and 12 offered-asset units into the taker's pinned Taproot output. Each input checks the same layout and has its own authorization. Each actor has a separate Bitcoin-enforced CSV signature exit. The fixture uses synthetic asset IDs and an example output key.

Run `npm test` for schema and lowering checks. For native artifact checks, build `arkadec` with `cargo build --bin arkadec` from the repository root and set `ARKADEC_BIN` to the absolute path to the binary before running `npm test`. The checks compile all entries, then inspect the Arkade Script, the successor and peer code hashes, and the Bitcoin tapscript leaves.

Generated source is a covenant, so `test/golden/` holds a reviewed copy of it for the example graph, a contract that changes supply (`mint`), one with a renewal path (`renewable`) and one spent onchain (`onchain`). A change to the lowering must show as a diff of those files; `UPDATE_GOLDEN=1 npm test` rewrites them. `tests/e2e/generated_supply_test.go` runs the `mint` and `renewable` copies on the Arkade VM, and `tests/e2e/generated_onchain_test.go` runs the `onchain` copy.

## Graph semantics

- Array order assigns input and output indices. Each input checks its active index, the exact satoshi and asset allocations, other input credentials, and every output. The application outputs are followed by a zero-value extension output and a final zero-value P2A anchor. The operator appends the anchor when rebuilding the transaction and checks the resulting transaction ID. [Operator validation](https://github.com/arkade-os/arkd/blob/fee16a7ba28c3e508c892b07cb7db9028a715f8f/internal/core/application/service.go#L1101-L1158), [transaction builder](https://github.com/arkade-os/arkd/blob/fee16a7ba28c3e508c892b07cb7db9028a715f8f/pkg/ark-lib/offchain/tx.go#L172), and [P2A definition](https://github.com/arkade-os/arkd/blob/fee16a7ba28c3e508c892b07cb7db9028a715f8f/pkg/ark-lib/txutils/anchor.go#L11-L22)
- A transition marked `onchain` spends ordinary Bitcoin outputs and confirms on Bitcoin. Its path expects the extension output and no anchor, so it does not run offchain, and a path without the mark does not run onchain. It may pay out fewer satoshis than it spends. The difference is its miner fee, and the path fixes it, because every input amount, output amount and the output count are pinned. Its outputs have no batch expiry, so an actor's `renew` path cannot spend them.
- A transition conserves satoshis exactly unless it is marked `onchain`, and each asset unless it declares a change. Use decimal strings for quantities and display-order genesis transaction IDs for assets. An asset credential pins a holding at the named input slot. Use a contract credential to pin the complete output script, derived from a template and its constructor arguments.
- An input is an actor's slot or an external one, `{ external, sats, assets }`: a wallet input, or a contract the graph does not author. A path binds an external input's amount and assets, not its script, so it does not say who provides it. The actor still loses nothing, since every output is fixed, but an external contract with a weaker covenant of its own can be satisfied by those same outputs. A transition needs at least one actor input, and only actor inputs need a peer identity.
- `supply` lists the units of an existing asset a transition reissues or burns, and the path then fixes that group's input and output sums. `issues` lists new assets, which the transition's outputs allocate by issue ID. A new asset has no ID before its transaction exists, so the path takes the group's packet position as an `AssetGroup` witness and checks that the group is fresh, has no inputs, pays exactly the allocated outputs, and has the declared control asset or none. It does not fix the new asset's metadata. For the same reason no later path could name the asset, so it can go to a destination or an imported contract but not to an actor. The asset protocol, not the path, requires a reissue to spend the control asset.
- An `import` target constructs a contract the graph does not author. It names the file to import, the contract, and its constructor parameters, which must be scalar. `lowerGraphToArk` returns those files in `imports`, and the caller supplies them beside the generated sources.
- A successor can use `new` with a different template and scalar literals or matching constructor fields. Each verifier resolves state references from its own committed fields. Use `preserve` to route value to an input's existing script. Contract references must be acyclic. State must be read by an emitted condition. Structs and fixed-size arrays can be passed whole from committed state. Integer constructor literals use nonnegative decimal strings.
- An actor's optional `renewal` adds an unsigned `renew` path, the four checks of `requireRenewal()` written out and a fee bound: anyone can move the output into a new batch within `window` seconds of its expiry, keeping its script and assets. The output may come back up to `maxFee` sats smaller. The path cannot tell the operator's fee from another output, so whoever renews can keep what the operator does not charge: set `maxFee` to what one renewal may cost. A renewal spends the output, so a signature held over it no longer applies.
- Every actor declares a constructor-owned CSV signature exit. Supply a valid x-only key controlled by the intended signer when instantiating that actor. The exit establishes a Bitcoin spend path. Asset settlement and availability still depend on the asset protocol and the transaction used to exit.
- A destination specifies the final x-only Taproot **output** key, including any tweak already applied by the address builder. An edge's optional `notBefore` uses the operator clock. With a state reference, each actor checks its own field and the latest timestamp governs the transition. The exit delay uses the operator's configured CSV delay or a fixed time-based CSV delay.
- Validation errors carry a `code`, `path`, and `message`. The generated source comments preserve the actor, transition, and exit IDs for inspection. For JSON Schema tooling, use `z.toJSONSchema(GraphIRSchema)` and run lowering for cross-reference and conservation validation.
