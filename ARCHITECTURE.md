# Architecture

This is a map of the compiler for someone about to change it. Each module's `//!` header says what it takes and guarantees; this file says how the modules fit together and why. The rules for how the code is written are in [docs/rules.md](docs/rules.md).

## Why output stability comes first

`arkadec` turns `.ark` source into a JSON artifact: one Arkade Script per public function, run by the Arkade VM, and the L1 tapscript leaves. A contract's address is derived from those scripts, and `tweak(...)` keys commit to an Arkade Script, so a changed byte is a different address. Every version that one `pragma arkade ^x.y.z` admits must therefore compile the same source to the same scripts.

## Phases

`pipeline/` drives them: `analysis.rs` loads and checks a program, `link.rs` compiles each contract the entry instantiates first so its `codeHash` can be pinned, and `codegen.rs` runs one contract through `middle/`, `back/` and `products/`.

```
front:    sources ─ syntax ─ program (HIR) ─ types ─ rules ─ tapscript ─ lints
middle:   lowering (IR) ─ inlining ─ optimizations
back:     arkade_script (stack layout ─ peephole ─ translation validation)    tapscript (leaf assembly)
products: artifact ─ invariants (self-check) ─ codeHash
```

| Phase | Module | Errors |
|---|---|---|
| Loading and name resolution | `front/sources/`, `front/program/` | `LoadError` |
| Parsing | `front/syntax/` | `ParseError` |
| Constants | `front/constants/` | `ConstantError` |
| Typing | `front/types/` | none; an untypable expression stays `Unknown` |
| Validation | `front/rules/` | `ValidationError` |
| Leaf checks | `front/tapscript/` | `TapscriptError` |
| Lints | `front/lints/` | `FindingKind` |
| Lowering and optimization | `middle/` | `CompileErrorKind`, for checks only the IR can decide, such as an index out of range |
| Emission | `back/` | `CompileErrorKind`, for VM limits; `InternalError` when translation validation fails |
| Self-check | `products/artifact/invariants.rs` | `ValidationError`, wrapped as `CompileErrorKind::InvalidArtifact` |

`front::ErrorKind` wraps the errors of reading sources, and `CompileErrorKind::Front` wraps it. `lib.rs`, `main.rs` and `wasm.rs` are three front ends over the same `pipeline::Analysis`.

## Design decisions

- **Types are computed by `front/types/` alone.** `typeck` types each HIR body into a table that the rules, lowering and the editor read; `legacy_ast` stores a type on `Expression::ty` for the steps that still read the syntax tree. No other phase infers a type, so no two can disagree about one. Code that builds a body after typing, such as an inherited function in `front/sources/inheritance.rs`, types it with `typeck` too.
- **Tables over names.** Each opcode, operator, `tx`/`this` property and builtin is described once (`vm/`, `language/operators.rs`, `language/properties.rs`, `language/builtins.rs`), and code reads that description rather than matching names. Syntax with its own parsing, such as `this.tunnel` and `requireRenewal`, is the exception and is matched in `front/syntax/parser/`.
- **Arkade Script and tapscript leaves share no emission code.** They run on different VMs with different opcodes, and a leaf must keep a closure shape the operator recognizes.
- **`codeHash` hashes a positionally renamed copy** (`canonical` in `products/artifact/hash.rs`), because clients recompute it from the [public recipe](docs/artifact.md#verifying-artifacts) and a rename must not change it.
- **An error two phases report is a type in `front/syntax/ast.rs`**, such as `LoopRangeError` or `OperandDomainError`, so `front/rules/` does not depend on code generation.

## Where the guarantees are checked

- Output equal to the base branch: `.github/workflows/output.yml` (`scripts/compare-output.sh`) compiles `examples/`, `tests/e2e/contracts/` and the fuzzer's cases, optimized and with `--no-optimize`, and fails on a changed `codeHash` or compile result unless the pull request is labeled `changes-output`.
- Output equal within a pragma range: `scripts/check-output-version.sh` in CI, against the last release.
- Same source, same artifact: `all_examples_compile_and_satisfy_invariants` in `tests/examples/compilation_roundtrip.rs`.
- `codeHash` independent of names: the `code_hash_*` tests in `tests/features/contract_import_instantiation.rs`.
- Each Arkade Script does what its IR does: `back/stack_machine/validation.rs`, on every compilation.
- Scripts end clean, optimized and unoptimized alike: `tests/e2e/` and its differential fuzzer on the Arkade VM.
- Diagnostics text, codes and spans: `tests/diagnostics/`, rewritten with `BLESS=1`.
