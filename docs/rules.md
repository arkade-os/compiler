# Code rules

Clippy (`[lints]` in `Cargo.toml`), rustfmt and the tests enforce what they can; this file holds only the judgment calls they cannot make. The map of the code is in [ARCHITECTURE.md](../ARCHITECTURE.md).

## Output

- **A change not meant to change compiled contracts leaves every `codeHash` and compile result unchanged.** Compile `examples/` and `tests/e2e/contracts/` before and after, optimized and with `--no-optimize`, and compare each artifact's `codeHash` and whether it compiled. `codeHash` covers the scripts; `updatedAt`, `compiler.version` and `fingerprint` may change without changing them. `scripts/check-output-version.sh` cannot stand in for this: it compares with the last release only, so it stops seeing changes once the version has left that release's range.

## Types

- **Name what a value means.** Use a struct with named fields instead of a tuple, an enum instead of a `bool` parameter or a bitmask, and `Range` instead of `(usize, usize)`. If a value needs a comment to explain it, it probably needs a type.
- Make invalid states unrepresentable where it costs little.
- A concept's behavior is a method on its type, in its file. A phase's logic is a function in that phase's module.

## Errors

- **Each phase has one error enum**, one variant per kind of error, with data in named fields. Text is produced only in `Display`, and a phase wraps an earlier phase's error through `From` instead of re-rendering it.
- Strings appear only at the public boundary (`lib.rs`, `wasm.rs`, `Diagnostic`) and for text that comes from outside (the filesystem, serde).
- A broken compiler invariant is an `InternalError`, never a user-facing error.
- Unit tests match the variant; integration tests assert the text, since that is the public contract.

## Code

- `expect("…")` states the invariant that makes the failure impossible.
- Enum variants are written qualified (`Opcode::Drop`), except where qualified paths would bury the patterns: `Suffix` in `parser/introspection.rs` and, scoped to their block, the opcode tables in `compiler/ir.rs` and `compiler/optimization.rs`.
- Types are imported by name; functions are called through their module: `constants::evaluate(...)`.
- `super::` within a top-level module, `crate::` across modules. Import groups, separated by a blank line: `std`, external crates, then `crate`.

## Comments

- **Keep a comment only if a reader new to the code learns something not in the signature and the next few lines**: a non-obvious why, an invariant other code relies on, a trap that looks like a bug but is not, or an external rule (a VM, consensus or operator limit). History and design justification go in the commit message or the PR.
- A module's `//!` header says what it takes and what it guarantees, in a few lines.
- A known simplification is tagged `LIMITATION:` and names the condition that would justify replacing it.
- At most about 10% of the lines a change adds are comments.
