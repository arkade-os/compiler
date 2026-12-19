# Rust, WASM and npm APIs

## JavaScript and TypeScript

The [`@arkade-os/compiler` package](../npm/README.md) runs the compiler in Node.js and browsers. It provides:

- `compile({ entry, files }, { optimize, debug })`
- `compileTests({ entry, files }, { optimize })`
- `check({ entry, files }, { optimize })`
- `symbolAt(input, { line, column })`
- `completionsAt(input, { line, column })`
- `builtinDocs()`
- `version()`

It includes prebuilt WASM and declarations, selects the runtime loader automatically, and returns compiler artifacts, debug source maps, and positioned errors and warnings. It wraps the [WASM bindings](#wasm), and the playground uses it.

A successful `compile` returns `{ artifact, debug, contracts, contractsDebug, diagnostics }`. `contracts` holds the artifact of every contract the entry instantiates with `new`, directly or through another one, once per `codeHash`, in any order, and is empty when there are none. Each is the artifact its own file compiles to as the entry, so it has the `codeHash` its parent pins in `contracts` and its `source` holds only the files it reaches. That is what the SDK's `programFromArtifact(result.artifact, { contracts: result.contracts })` takes. A child's `contractName` is the name its file declares, not the alias its parent pins it under, so two packages' `Vault`s imported as `AVault` and `BVault` are two artifacts named `Vault`, told apart by `codeHash`. `contractsDebug` holds their debug files in the same order, each linked to its artifact by `fingerprint`, and is `null` with `{ debug: false }`, as `debug` is. A failed compile has no `contracts` or `contractsDebug`.

`compileTests` returns `{ artifact, contracts, diagnostics }`. The [test artifact](artifact.md#test-artifact) contains the entry file's [unit tests](language/testing.md) and, for a concrete contract, its regular spend groups in `functions`. Each group with an Arkade Script includes the `sourceMap` from the regular debug file. The presence of `tests`, even when empty, identifies a test artifact. Use only `compile` output for deployment. The `contracts` array holds the artifacts of contracts instantiated by either. The `optimize` option applies to spend groups and instantiated contracts. Test scripts always compile unoptimized. On source errors, `artifact` and `contracts` are both `null`, and `diagnostics` lists every error.

Release tags publish it to npm, as [Releasing](development.md#releasing) describes. See the package README for usage and tarball installation.

## Rust

### Compile

| Function | Compiles |
|---|---|
| `arkade_compiler::compile(source)` | Standalone source, under the filename `main.ark` |
| `compile_file(path)` | An entry file and its imports, loaded from disk |
| `compile_sources(entry, &files)` | An in-memory project: a `BTreeMap<String, String>` mapping paths to source text |

All return `Result<ContractJson, Error>` and optimize. `Error` is `Send + Sync` and displays the error located in its file. `compile_file_with_options(path, options)` and `compile_sources_with_options(entry, &files, options)` take a `CompileOptions`. Outside the crate, start from `CompileOptions::default()`, which enables optimization, and set its `optimize` field.

### Analyze

For editors and tools, `analyze(entry, &files)` runs parsing, import resolution, typing and validation once. `analyze_file(path)` does the same for an entry file and its imports from the filesystem, and `analyze_file_with_include_paths(path, &include_paths)` also looks imports up under each of those folders, in order, as `arkadec --include-path` does (see [Packages](cli.md#packages)). Compile its artifact with `compile(options)`; the artifact does not record the folders.

The returned `Analysis` gives:

| Method | Returns |
|---|---|
| `diagnostics()` | Every error and warning |
| `contract()` | The entry file's AST as parsed, without types; constants keep their names, and neither imported nor inherited members are in it |
| `compile(options)` | The artifact; its errors are `Diagnostic`s with spans |
| `compile_with_contracts(options, &levels)` | The artifact, and the artifact of every contract it instantiates, directly or through another one, once per `codeHash`; each is what its own file compiles to as the entry, with the same include paths, so its `source` holds only the files it reaches |
| `compile_tests(options)` | The [test artifact](artifact.md#test-artifact), `artifact::TestArtifact`, with unoptimized unit tests and the concrete contract's spend groups compiled with `options`. Errors are `Diagnostic`s with spans |
| `compile_tests_with(options, &levels)` | The test artifact and the artifacts of contracts the spend groups or tests instantiate, compiled with `options` as in `compile_with_contracts` |
| `check(options)` | The diagnostics plus, for a contract that is neither abstract nor a test contract, code generation's first error |
| `symbols()` | Every definition, with its type and, for locals, where it is visible, and every reference to one, by file and byte span |
| `source(file)` | The text of each file the analysis read, to place those spans |

Files that fail validation still get symbols. On the returned `Symbols`, `definition_at(file, offset)` resolves the name under a cursor, and `visible_at(file, offset)` lists every name usable there.

`diagnostics_with(&levels)`, `compile_with(options, &levels)`, `compile_with_contracts(options, &levels)` and `check_with(options, &levels)` take [lint levels](lints.md) as a `lints::Levels`. Build one with `Levels::default()` and `set_named(id, level)`, which accepts the same names as the CLI's lint flags.

### Other functions

- `check(entry, &files)` returns what `Analysis::check` does.
- `diagnostics::to_json` gives a diagnostic the JSON form the CLI and WASM use.
- `builtin_docs()` returns the JSON that `arkadec --builtins` prints.

### Running tests

`testing` runs the tests of a `TestArtifact` on a VM, which is anything that implements its `Vm` trait: `load(asm, values)` instantiates a script and gives a `Script`, whose `run(witness)` succeeds or returns a `Failure` with the failing instruction's index in `asm` and whether it was an `OP_VERIFY`. With the `engine` feature, `testing::Engine` is the emulator's VM linked into the binary.

| Item | Does |
|---|---|
| `run_tests(&vm, &artifact, &values, fuzz)` | Runs every test: each `@case`, or the test once with the inputs `values` names, and with `Some(Fuzz { rounds, seed })` each test that takes inputs with generated ones. Returns a `Report` for each test |
| `Runner::new(&vm, &artifact, test, &values)` | One test instantiated with `values` filling its constructor placeholders; `run(inputs)`, `case(index)`, `named(&values)` and `fuzz(fuzz)` run it, and `leaves()` lists its inputs expanded to scalars |
| `Outcome` | A run's `verdict` (`Passed`, `Failed`, or `Discarded` when the inputs broke an `assume`), the VM's `failure`, and the `location` of the statement it failed in |
| `Fuzzed` | How many generated inputs ran and how many were discarded, and the first failing one, shrunk, as the `@case(...)` source that repeats it |

## WASM

The `wasm` feature exposes `compile`, `compile_sources`, `compile_sources_with_diagnostics`, `compile_tests_with_diagnostics`, `check_sources`, `symbol_at`, `completions_at`, `builtin_docs`, `validate`, and `version`.

| Function | Returns |
|---|---|
| `compile_sources(entry, files, optimize?)` | The artifact JSON |
| `compile_sources_with_diagnostics(entry, files, optimize?, debug?)` | `{ artifact: string \| null, debug: string \| null, contracts: string \| null, contractsDebug: string \| null, diagnostics }`; `contracts` is a JSON array of the artifacts `compile_with_contracts` returns with `artifact`, and `contractsDebug` one of their debug files in the same order; `debug` and `contractsDebug` are `null` when the `debug` argument is `false` |
| `compile_tests_with_diagnostics(entry, files, optimize?)` | `{ artifact: string \| null, contracts: string \| null, diagnostics }` with the test artifact and array of instantiated contracts from `compile_tests_with` serialized as JSON. Both are `null` on an error |
| `check_sources(entry, files, optimize?)` | The diagnostics alone, as `Analysis::check` does, so a library, abstract contract or test contract entry is not an error |
| `symbol_at(entry, files, line, column)` | The name at a position with its kind, type, definition and references |
| `completions_at(entry, files, line, column)` | The names usable at a position, with library members and struct fields; in a test contract, also the private helpers and library functions it calls qualified |

`files` is a JSON object mapping paths to source text. Omitted `optimize` and `debug` arguments default to `true`.

`compile_sources_with_diagnostics` and `compile_tests_with_diagnostics` report compilation errors as diagnostics with a `null` artifact, not a thrown error. Each diagnostic has:

- `severity`, `message` and `file`;
- `code`: a lint's id, an error code's id such as `unknown-name`, or else the pass that raised it (`validation`, `type`, `emission` or `internal`), and `null` for file, pragma, syntax and import errors and for a library, abstract contract or test contract compiled as the entry;
- 1-based `start` and `end` `{ line, column }` positions with UTF-16 columns, or `null` when the diagnostic has no location;
- `suggestions`: fix-its, each `{ message, start, end, replacement }`.

The playground compiles with `compile_sources_with_diagnostics` and diagnoses sources as you type with `check_sources`.
