# Architecture

This is a map of the compiler for someone about to change it. Each module's `//!` header says what it takes and guarantees; this file says how the modules fit together and why. The rules for how the code is written are in [docs/rules.md](docs/rules.md).

## Why output stability comes first

`arkadec` turns `.ark` source into a JSON artifact: one Arkade Script per public function, run by the Arkade VM, and the L1 tapscript leaves. A contract's address is derived from those scripts, and `tweak(...)` keys commit to an Arkade Script, so a changed byte is a different address. Every version that one `pragma arkade ^x.y.z` admits must therefore compile the same source to the same scripts.

## Phases

```
source ─ imports ─ parser ─ types ─ validator ─┬─ lint ────────────────┐
                                               └─ compiler (emission) ─┴─ artifact ─ validator (self-check)
```

| Phase | Module | Errors |
|---|---|---|
| Loading | `imports.rs` | `LoadError` |
| Parsing | `parser/` | `ParseError` |
| Typing | `types/` | none; an untypable expression stays `Unknown` |
| Validation | `validator/` | `ValidationError` |
| Leaf checks | `compiler/tapscript.rs` | `TapscriptError` |
| Lints | `lint/` | `FindingKind` |
| Emission | `compiler/` | `CompileError` |
| Self-check | `validator/output.rs` | `ValidationError`, wrapped as `CompileErrorKind::OutputValidation` |

`lib.rs`, `main.rs` and `wasm.rs` are three front ends over the same `imports::Analysis`.

## Design decisions

- **Types are computed by `types/` alone.** The validator and emission read `Expression::ty` instead of inferring types themselves, so they cannot disagree about a type. Code that builds new expressions after `types/` (loop unrolling in `compiler/lowering.rs`, `new X(...)` arguments in `imports.rs`) annotates them with `types/` too.
- **Tables over names.** Each opcode, operator, `tx`/`this` property and builtin is described once (`opcodes/`, `operators.rs`, `properties.rs`, `builtins.rs`), and code reads that description rather than matching names. Syntax with its own parsing, such as `this.tunnel` and `requireRenewal`, is the exception and is matched in `parser/`.
- **Arkade Script and tapscript leaves share no emission code.** They run on different VMs with different opcodes, and a leaf must keep a closure shape the operator recognizes.
- **`codeHash` hashes a positionally renamed copy** (`canonical` in `compiler/mod.rs`), because clients recompute it from the [public recipe](docs/artifact.md#verifying-artifacts) and a rename must not change it.
- **An error two phases report is a type in `models/ast.rs`**, such as `LoopRangeError` or `OperandDomainError`, so the validator does not depend on emission.

## Where the guarantees are checked

- Output equal within a pragma range: `scripts/check-output-version.sh` in CI, against the last release.
- Same source, same artifact: `all_examples_compile_and_satisfy_invariants` in `tests/examples/compilation_roundtrip.rs`.
- `codeHash` independent of names: the `code_hash_*` tests in `tests/features/contract_import_instantiation.rs`.
- Scripts end clean, optimized and unoptimized alike: `tests/e2e/` and its differential fuzzer on the Arkade VM.
- Diagnostics text, codes and spans: `tests/diagnostics/`, rewritten with `BLESS=1`.
