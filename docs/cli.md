# Command line

## Install

Prebuilt `arkadec` binaries for Linux, macOS, and Windows are attached to each [GitHub release](https://github.com/arkade-os/compiler/releases) with a `SHA256SUMS` file.

With a Rust toolchain ([rustup.rs](https://rustup.rs/)), install from crates.io or a checkout instead:

```bash
cargo install arkade-compiler --locked   # installs arkadec
cargo install --path . --locked          # installs arkadec from a checkout
```

## Compile with `arkadec`

```bash
arkadec contract.ark                     # writes contract.json in the current directory
arkadec contract.ark -o out.json
arkadec contract.ark --out-dir build     # writes build/<ContractName>.json for it and each contract it instantiates
arkadec contract.ark --check             # diagnostics only, no artifact
arkadec vault.t.ark --tests              # writes <ContractName>.tests.json with the file's unit tests
arkadec vault.t.ark --tests --run        # runs them on the operator's VM (built with --features engine)
```

| Option | Effect |
|---|---|
| `-o`, `--output <path>` | Writes the artifact to `<path>` instead of `<name>.json` in the current directory |
| `--out-dir <dir>` | Writes `<ContractName>.json` into `<dir>` for the contract and for every contract it instantiates with `new`, directly or through another one; see [Instantiated contracts](#instantiated-contracts) |
| `--no-optimize` | Skips constant folding, static branch removal, and assembly optimization |
| `--include-path <dir>` | Looks up an import that does not start with `./` or `../`, and names no file next to its importing file, under `<dir>`; repeat it to search several folders in order. See [Packages](#packages) |
| `--check` | Prints every error and warning as `file:line:column`, the column in characters, and writes no artifact |
| `--check --json` | Prints the same diagnostics as a JSON array |
| `--debug` | Also writes `<name>.debug.json` with Arkade Script source maps; see [Debug file](artifact.md#debug-file) |
| `--report` | Prints each Arkade Script's bytes, stack peak and opcode execution counts; see [Script report](#script-report) |
| `--tests` | Writes the [test artifact](artifact.md#test-artifact) with the file's [unit tests](language/testing.md), `<ContractName>.tests.json`, instead of the artifact; see [Tests](#tests) |
| `--run` | With `--tests`, runs each test on the operator's VM instead of writing the artifact; see [Tests](#tests) |
| `--fuzz <n>` | With `--run`, also runs each test that takes inputs with `n` generated sets of them; see [Tests](#tests) |
| `--seed <seed>` | With `--fuzz`, the seed the inputs are generated from; random when omitted |
| `--allow`, `--warn`, `--deny <lint>` | Set lint levels; see [Lints](lints.md#from-the-command-line) |
| `--explain [<id>]` | Prints what a lint or an error code (`unknown-name`, `unknown-function`) reports, why it matters and how to fix it; with no id, lists every lint, with its category and default level, and every error code |
| `--builtins` | Prints every builtin and `tx`/`this` member, with its signature and docs, as JSON |

The source file must have the `.ark` extension.

- When compiling, warnings go to stderr, and type and validation errors abort with a non-zero exit.
- `--check` prints its diagnostics to stdout and exits with status 1 when any of them is an error.
- A diagnostic with a fix-it prints it as a `help:` line, and `--check --json` gives it as `suggestions`, in the form [the WASM API](api.md#wasm) uses.

From a checkout, `cargo run -- examples/htlc/htlc.ark -o /tmp/htlc.json` is the fastest way to inspect output.

## Instantiated contracts

A contract that uses `new Child(...)` pins the child's `codeHash` in its `contracts`, and a client needs the child's artifact to resolve the `<CONTRACT:Child(...)>` placeholder. `--out-dir <dir>` writes those artifacts with the entry's, all from one compile:

- `<ContractName>.json` for the entry and for each contract it instantiates, directly or through another one, and with `--debug` each `<ContractName>.debug.json`. `<ContractName>` is the name the contract declares, not the alias an import gives it.
- A contract appears once per `codeHash`: one used twice, or two that compile to the same `codeHash` under different names, are written once, under the name that sorts first.
- Each child's artifact is the one compiling its own file with the same `--include-path` folders writes: it has the `codeHash` its parent pins, and its `source` holds only the files it reaches, a file found under an include path under its path from that folder and the others below their common folder. When that would give two files one path, so that compiling the child's file on its own fails, the child keeps the paths those files have in the entry's `source` instead.
- `<dir>` must exist. Files of those names are overwritten, and other files in `<dir>` are left alone. When two different contracts would be written to one file, because they declare the same name, as two packages' `Vault` imported as `AVault` and `BVault` do, or names that differ only in case, which a case-insensitive filesystem treats as one, `arkadec` fails before writing anything. It also fails when a contract has a name Windows reserves for a device, such as `CON`, `NUL` or `COM1`, on every platform, since Windows would open the device instead of writing the file.
- `--out-dir` cannot be combined with `-o` or `--check`. Without `--out-dir`, `arkadec` writes only the entry.

## Tests

`arkadec <file> --tests` compiles the [unit tests](language/testing.md) the file declares, in a contract, a library or a test contract, and writes the [test artifact](artifact.md#test-artifact) to `<ContractName>.tests.json`, or to the path `-o` gives. A contract, library or test contract file with no tests, or an abstract contract, writes one with an empty `tests`; a file of structs alone is an error.

- For a concrete contract the same file also contains the regular spend groups in `functions`, including a source map for each Arkade Script. Test scripts always compile unoptimized. `--no-optimize` applies to the spend groups and to contracts instantiated by either the spend groups or the tests. `--out-dir` writes those child artifacts beside `<ContractName>.tests.json`. Write test outputs to a directory of their own when a production build there used other options, since a child of the same name is overwritten.
- It takes `--include-path` and the lint flags, and cannot be combined with `--check`, `--debug` or `--report`. `--check` checks a file's tests as source but does not compile their scripts, so only `--tests` reports what code generation finds in them.
- A test contract compiles only with `--tests`; without it, compiling one is an error that names the flag.
- `--run`, in an `arkadec` built with `--features engine` (which needs Go), runs each test on the emulator's VM linked into the binary and exits with status 1 when one fails. A test with [cases](language/testing.md#cases) runs once for each, reported as `name[0] (values)`. A test left with inputs or constructor placeholders to fill is skipped, unless `--fuzz` gives it inputs.
- `--fuzz <n>` runs each test that takes inputs with `n` generated sets of them that meet its [`assume`s](language/testing.md#assumptions), after its cases, reported as `name (fuzz: 100 inputs, 12 discarded)`. Integers favor zero, the edges of 32 and 64 bits and small magnitudes, and reach 127 bits; a `pubkey` is one of eight valid keys, and the other byte types are random or all zeros. The first failing set is shrunk toward zeros and printed as the `@case(...)` line that repeats it, with the seed. A test fails when every set breaks an `assume`, and is skipped when an input has a type with no generator, such as `AssetGroup`. The same `--seed` generates the same inputs for a test of the same name.

## Packages

A package installed into `node_modules`, such as `@arkade-os/spellbook`, is imported by its path from any file, at any depth:

```solidity
import "@arkade-os/spellbook/lib/outputs.ark";
```

```bash
arkadec --include-path node_modules contracts/vault.ark
```

An import resolves in this order, as [Lookup](language/modules.md#lookup) details:

1. An import that starts with `./` or `../` resolves next to the importing file only.
2. Any other import resolves next to the importing file when that file exists, so a file there hides a package file at the same path.
3. Otherwise it resolves under each `--include-path` folder in the order given, which must exist. No lookup climbs out of the folder with `..`, and a file found there imports relatively within it.

The artifact's `source` bundle keeps each file found under an include path, and the files it imports relatively, under its path from that folder, such as `@arkade-os/spellbook/lib/outputs.ark`, so recompiling the bundle with `compile_sources` gives the same `codeHash`. Import a package's files by the package path, not as `../node_modules/...`: a file reached both ways is rejected, since the bundle cannot hold it under both paths.

## Script report

`--report` shows, for each Arkade Script:

- its size, as a lower bound;
- its peak stack items;
- an upper bound on executions of each named opcode, sorted by name.

How the counts are computed:

- Branches take the maximum per opcode; sequential work adds up.
- Correlated conditions are counted independently, so the counts can overestimate actual execution.
- The report excludes data pushes without named opcodes.

Opcode counts are informational: a row does not imply that the opcode has a configured budget. Compute budgets are operator-configurable and are not enforced by the compiler. Compare the counts against the target deployment's per-input limits, and check its request-wide budget for the complete transaction.
