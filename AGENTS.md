# Working on Arkade Compiler

## Approach

Understand the requested behavior and trace the code path end to end before editing. For bugs, inspect every caller of the shared code and fix the root cause once.

Use the first solution that holds:

1. Do not build it if it is not needed.
2. Reuse an existing project helper or pattern.
3. Use the Rust standard library or a native platform feature.
4. Use an already-installed dependency.
5. Prefer a one-line solution.
6. Otherwise, write the minimum code that works.

Prefer deletion to addition, boring code to clever code, and the fewest changed files. Do not add abstractions, dependencies, boilerplate, or compatibility behavior unless the task requires them.

Validate inputs at trust boundaries and preserve error handling that prevents data loss. Treat security and compiler correctness as requirements, not cleanup opportunities.

Non-trivial logic needs the smallest runnable regression check that would fail if it broke. Trivial one-line changes do not need a new test.

Comments describe only what is currently true. Add a short comment when an intentional simplification has a known ceiling, and name the condition that would justify replacing it.

Preserve unrelated worktree changes. Do not edit secrets or Git internals. Do not commit or push unless asked; when asked, keep commit messages short and do not add agent attribution.

## Project map

This is a Cargo workspace whose only member is the compiler crate at the repository root.

- `src/pipeline/` drives a compilation: `analysis.rs` loads and checks a program, `link.rs` compiles the contracts it instantiates, `codegen.rs` runs `front` → `middle` → `back` → `products` on one contract.
- `src/front/` reads sources: `syntax/` (grammar in `syntax/parser/grammar.pest`, AST in `syntax/ast.rs`), `sources/` (files and imports), `program/` (HIR), `types/` (types every expression once), `rules/` (semantic invariants), `tapscript/` (the leaf shapes the operator recognizes) and `lints/`.
- `src/middle/` lowers the program to SSA IR and optimizes it; `optimizations/mod.rs` composes the passes.
- `src/back/` emits code: `stack_machine/` (stack layout, peephole, translation validation), `arkade_script/` and `tapscript/` (leaf assembly).
- `src/products/` builds what users get: `artifact/` (public artifact models, ABI, hashes, costs) and `editor/` (symbols).
- `src/vm/` models opcodes, assembly and VM limits; `src/language/` the language's operators, builtins and types; `src/diagnostics/` error codes and their explanations; `src/error.rs` the compile error.
- `src/main.rs`, `src/lib.rs`, and `src/wasm.rs` expose the CLI, Rust API, and optional WASM API.
- `tests/` contains integration and regression coverage.
- `examples/` contains source contracts used by tests and the playground.
- `playground/` contains the static browser playground and its build scripts.
- `tools/superopt/` is an offline tool that learns peephole rewrites, in a Cargo workspace of its own that CI does not build; see `docs/superopt.md`. Run `tools/superopt/check.sh` after changing the rewrite table or an opcode it models.
- `.github/workflows/` defines workspace CI. The playground deploys from Workers Builds; see `docs/playground.md`.

Source and tests are authoritative when README examples or generated output disagree.

## Working rules

Language changes commonly cross the grammar, parser, models, types or validator, compiler emission, and tests. Trace the actual flow and change only the layers the behavior needs.

Keep each phase to its own job; `tests/layers.rs` checks the imports between them. The front end checks the program and never rewrites it for size: optimizations belong in `src/middle/` and `src/back/`. Only `src/front/types/` computes types, and code that builds a body after typing types it with `typeck`. Each opcode, operator, property and builtin is described once, in `src/vm/` or `src/language/`, and code reads that description instead of matching names.

Each phase has one error enum with data in named fields. Text comes only from `Display`, a later phase wraps an earlier phase's error through `From`, and a broken compiler invariant is an `InternalError`, never a user-facing error.

PEG alternative order changes parsing behavior. Review nearby alternatives and add focused parser coverage when editing `src/front/syntax/parser/grammar.pest`.

Treat public artifact shapes in `src/products/artifact/`, assembly generation in `src/back/`, dependencies in `Cargo.toml`, and deployment workflows as high-risk interfaces. Check downstream consumers and compatibility before changing them.

Keep the compiler's public APIs aligned: a change to the Rust API in `src/lib.rs`, the WASM bindings in `src/wasm.rs`, or the npm wrapper in `npm/src/` must update the other layers, the playground, and their tests in the same change.

Keep Arkade Script assembly and L1 tapleaf assembly distinct in implementation and tests. Assert the affected spend group, Arkade Script, leaves, witness shape, and critical opcodes when semantics change.

Normalize or ignore the dynamic `updatedAt` field in artifact comparisons.

Use “Arkade” in project terminology. The language is Arkade Language. A `function` without a modifier is an Arkade Script function, and its compiled script is Arkade Script; a `tapscript` function is a tapscript function. Call an Arkade Script function a covenant only when it constrains the spending transaction. A spending path is operator-enforced or Bitcoin-enforced. Name the operator, not arkd or the emulator, as the party that enforces, cosigns or keeps the clock; keep `arkd` and the emulator only where a reader types or sees that name. "Intent" means Arkade Intents only: the message a user signs for the operator is a proof, and an asset record of type 2 is a proof input. Say "virtual output" in prose, not VTXO.

## Generated files

Do not hand-edit generated artifacts:

- `playground/contracts.js` is generated from `examples/**/*.ark` by `./playground/generate_contracts.sh`.
- `npm/dist/` is generated by `npm run build` in `npm/`, which runs `wasm-pack` once for both runtimes.
- `playground/pkg/` is extracted from the packed npm tarball's `dist/browser/` and `dist/wasm/` by `./playground/build.sh`.
- `examples/**/*.json` and `examples/**/*.hack` are compiler output and are ignored.

Edit the source and regenerate only when needed for local verification. Generated playground files are ignored and produced during deployment.

## Verification

Run the smallest check that covers the change, then broaden it in proportion to risk:

```bash
cargo test --test features <test-name>
cargo test --test examples <test-name>
cargo test -p arkade-compiler <test-name>
cargo fmt --check
```

Before handing off Rust changes, run:

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --check
```

If the playground, WASM bridge, or examples used by it changed, also run:

```bash
./playground/build.sh
```

For fast compiler inspection against a contract:

```bash
cargo run -- path/to/contract.ark -o /tmp/contract.json
```
