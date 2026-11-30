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

## Graph semantics

- Array order assigns input and output indices. Each input checks its active index, the exact satoshi and asset allocations, other input credentials, and every output. The transaction also has a zero-value P2A anchor and a zero-value extension output following the application outputs.
- The supported transactions transfer existing assets and conserve satoshis exactly. Use decimal strings for quantities and display-order genesis transaction IDs for assets. Asset credentials identify the expected holding at the named slot. Choose an exclusive asset when using the holding as an actor identity. A contract credential instead pins the complete output script by deriving it from a template and its constructor arguments.
- A successor can use `new` with a different template and scalar literals or matching constructor fields. Each verifier resolves state references from its own committed fields. Use `preserve` to route value to an input's existing script. Contract references must be acyclic. State must be read by an emitted condition. Structs and fixed-size arrays can be passed whole from committed state. Integer constructor literals use nonnegative decimal strings.
- Every actor declares a constructor-owned CSV signature exit. Supply a valid x-only key controlled by the intended signer when instantiating that actor. The exit establishes a Bitcoin spend path. Asset settlement and availability still depend on the asset protocol and the transaction used to exit.
- A destination specifies the final x-only Taproot **output** key, including any tweak already applied by the address builder. An edge's optional `notBefore` uses the operator clock. The exit delay uses the operator's configured CSV delay or a fixed time-based CSV delay.
- Validation errors carry a `code`, `path`, and `message`. The generated source comments preserve the actor, transition, and exit IDs for inspection. For JSON Schema tooling, use `z.toJSONSchema(GraphIRSchema)` and run lowering for cross-reference and conservation validation.
