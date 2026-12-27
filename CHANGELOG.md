# Changelog

All notable changes to the Arkade Compiler are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html). `arkade-compiler` and `@arkade-os/compiler` share one version.

## [0.4.0] - Unreleased

An Arkade Script now rejects a proof, such as one that registers for a batch, unless its function is marked `batchable` (#404).

**Upgrading from 0.3.x**

Keep the original artifacts for deployed contracts. Recompiling adds 9 bytes to the Arkade Script of every function not marked `batchable`, which changes the operator-key tweak, Taproot address, `codeHash` and any parent contract's pin. For new deployments, update version pragmas to `pragma arkade ^0.4.0;` and mark `batchable`:

- each function that reads `tx.proof` or calls `requireRenewal()`, which is an error without the marker;
- each function a user spends through to join a batch and that is safe in a proof, such as one that checks the owner's signature. The compiler reports only a contract that has no such function, so check each one.

Delete a hand-written `require(!tx.proof.has("type"))` from a function you do not mark: it reads `tx.proof`, and the compiler makes that check now.

**What's new**

- `batchable function name(...)` marks a function whose Arkade Script accepts a proof as well as a transaction. An `override` has the marker exactly when what it overrides does. `batchable` is an error where it has no effect, such as on a tapscript or library function, and remains a valid name. See [docs/language/functions.md](docs/language/functions.md#proofs-and-batchable).
- The `no-batchable-path` lint warns about a contract with offchain paths, none of which accepts a proof, since its virtual output cannot be renewed before it expires.

**Breaking**

- The Arkade Script of each function not marked `batchable`, and of each such private function a tapscript tweaks a key to, makes the check of `require(!tx.proof.has("type"));`. A renewal or other spend that relied on an unmarked function accepting a proof fails.
- Reading `tx.proof` or calling `requireRenewal()` in a function with its own Arkade Script, itself or in what it calls, is an error unless the function is `batchable`.
- The Rust AST's `ast::Function` has an `is_batchable` field.

## [0.3.1] - 2026-12-23

- An `override` function, `virtual override` included, can call the body it overrides with `super.name(args...)`, where `name` is its own name, as a statement or, when that body returns a value, in an expression. The call runs that body even where a contract extending this one overrides the function again, bypassing virtual dispatch. `super` is an error outside an `override` function, with another function's name, when the overridden base provides no body, such as a bodyless `virtual` declaration, and when `override(A, B)` overrides bodies from more than one base. `symbolAt` resolves `super` to that base and `name` to the body it calls. A contract that calls `super` needs `pragma arkade ^0.3.1;`, since 0.3.0 rejects the call. See [docs/language/modules.md](docs/language/modules.md#declaring-and-overriding).
- `signer-from-witness` and `oracle-message-unbound` follow a witness parameter passed as is to a helper, library function or `super` call, and report the check it reaches at that call. Passing one to a call counted as binding it.
- The check of each Arkade Script against its IR fails an `OP_IF` on a condition other than 0 or 1, as the VM does, so it no longer accepts a script that drops such an `IF` where both branches leave the same value. No optimization produces one, so no compiled script changes.

## [0.3.0] - 2026-12-18

**Upgrading from 0.2.0**

Keep the original artifacts for deployed contracts. Recompiling changes the Arkade Script for most functions and can change the operator-key tweak, Taproot address, `codeHash` and any parent contract's pin. For new deployments, update version pragmas to `pragma arkade ^0.3.0;` and regenerate parent and child artifacts together. The ABI, tapscript leaf templates and witness layouts are unchanged.

**What's new**

- Abstract contracts: an `abstract contract` can declare functions without a body, each marked `virtual` and none repeating a member it inherits, and a contract extends abstract contracts with `is Base(args)`, implementing their declarations and replacing their bodies, either one marked `override`. A contract, abstract or not, that reaches a function along its `is` paths in more than one contract, each the first on its path to define it, overrides it itself as `override(A, B)` naming those contracts, and an Arkade Script function and a tapscript of one name from contracts where neither extends the other are an error. Only a body marked `virtual` can be replaced, so a spend path its base does not mark stays as written, and an override is final unless it is marked `virtual` too. A spend group counts as one member, so a tapscript named after or tweaking a key to an inherited function, or a function named after an inherited tapscript, needs that member virtual or declared, and `override` unless it only tweaks. A helper body that is not `virtual`, replaces nothing and is no key a tapscript of its contract tweaks stays in its file: a call there always runs it, no contract extending its contract inherits it, and an extender or an unrelated base may declare a helper of the same name. The contract inherits their spend paths in a depth-first walk over its `is` clauses, binds each base's parameters to its arguments, and keeps its own parameters as the artifact's `constructorInputs`. An abstract contract is checked on its own, a diagnostic in an inherited body names the file that wrote it, and a lint there is reported once, at the compiled contract's level. A constant or literal base argument meets the operand checks of the builtins it reaches, such as `requireRenewal`'s window and a tapscript key's width. See [docs/language/modules.md](docs/language/modules.md#abstract-contracts).
- A base argument can be an array or struct literal, nested ones included, as in `is Base([1, 2], Policy { cap: 5, fee: 1 })`, so a `test contract` can bind a base's array and struct state in source. Each element and field is a constant or a literal. An inherited body, tapscripts included, reads an element or field of one as if the literal were written in place, an index known only when spending keeps its bounds check, and each element and field meets the operand checks of the builtins it reaches. A wrong length, element or field type, or a missing, unknown or repeated field is reported at the part that is wrong, by its path, as `limits[1]` or `policy.cap`.
- A tapscript key of the wrong width is reported by its value, at the `require` that uses it.
- A tapscript can tweak a key to a `private function` that returns no value, as in `tweak(operator, pay)`. The function then gets its own spend group with the same Arkade Script and inputs as without `private`, but never a synthesized default leaf, so the leaves that tweak to it are the only ones that spend it, and it can still be called. It must `require` on every path and cannot `return`, and the function lints cover it. A leaf named after it must tweak a key to it and may have a CSV delay.
- Arkade Script is compiled through an intermediate representation. Names resolve once in a high-level IR. Functions then lower to a structured SSA IR, where constant folding, dead code removal, value numbering and check splitting run. A stack scheduler tries several instruction orders and keeps the shortest. On the examples Arkade Script is 8.6% shorter, and no function is longer.
- Every Arkade Script is checked against the IR it came from before it is written. The compiler runs both symbolically, and when they differ it fails with an internal error instead of emitting a script that computes something else.
- A child contract argument that reads a constant's `.length`, as in `new Child(TAG.length)`, is passed as that length. It was spelled as the constant's bytes followed by opcodes.
- Unit tests in Arkade Language: a `test function` in a contract or library, or in a `test contract` that extends the contract it tests, even one that is not abstract, and calls the helpers of its bases unqualified, as `bump(1)`, and the functions of its libraries qualified, as `Fees.checkRate(-1)`, `private` ones included. `@fails("message")` expects a test to fail at the one `require` it runs with that message. `arkadec --tests` writes a test artifact, `<ContractName>.tests.json`, for a test runner to execute on the Arkade VM: each test's unoptimized Arkade Script, the index and message of each `require` with a message, and a source map into every file, and for a concrete contract its spend groups in `functions`, as a regular compile emits them, each Arkade Script with its source map; Rust has `Analysis::compile_tests`, WASM `compile_tests_with_diagnostics` and npm `compileTests`. A test artifact always has `tests` and no `codeHash` or `fingerprint`, and Rust does not read one as a `ContractJson`; deploy only a regular compile's artifact. A contract's spend groups, leaves and `codeHash` are the same with or without its tests, and a test cannot take the name of a member its contract inherits, and `test` is a keyword only before `function` or `contract`, so a name such as `function test()` stays valid. See [docs/language/testing.md](docs/language/testing.md).
- Every error in a file's `const` declarations is reported, together with the file's other validation errors. Only the first one was. A file that also has an error found while loading it, such as an unknown type or a contract instantiating itself, reports only that error, and one whose array size reads a constant without a value reports only the constant errors.
- An error in an inherited function or tapscript names the parameters and helpers as their own file writes them, and an inherited function that pushes a value above the VM element limit is reported in its own file.
- A `tx` method given the wrong number of arguments, as in `tx.outputs[0].assets.lookup(txid, gidx)`, is reported with the arguments it takes, such as `lookup(AssetId assetId)`. It was reported as not a value on its own.

**Breaking**

- In Rust, import syntax types from `arkade_compiler::ast` and artifact types from `arkade_compiler::artifact`. Together they replace `models`. The `errors`, `lint` and `opcodes` modules move to `diagnostics::codes`, `lints` and `vm`, respectively.
- The Rust AST no longer exposes `Expression::ty()` or the `return_type` of `ExprKind::Call`. The compiler builds tapscript leaves from the HIR, so `KeyExpr`, `TapItem`, `TapOperand` and `NamedTapscript::items` are gone. `Analysis::contract()` returns the file as parsed, so constants and array sizes keep their names, and the structs and helpers of imported files are not in it.
- A raw `older(0)` or `older(4194304)` is rejected, as `older(blocks(0))` is. Its leaf had no delay but skipped the operator-key check of a leaf without one.
- A tapscript input of type `T[N]` is rejected when `N` is a constant too, such as `bytes[K]`. Only a literal size was.
- A tapscript no longer accepts an inherited constant qualified by its own contract's name, such as `M.DELAY` in `contract M is Base` when `Base` declares `DELAY`. Write `DELAY` or `Base.DELAY`, as in a function.
- The `unsigned-spend-path` lint is removed, since many sound spending paths check no transaction signature. An attribute naming it reports `unknown-lint`, and `--allow`, `--warn` or `--deny unsigned-spend-path` is an error.
- `abstract`, `is`, `override`, `super` and `virtual` are reserved, so a contract, struct, field, constant, function, tapscript, parameter, local, loop variable, tapscript input or import alias can no longer take one of these names.
- `--no-optimize` now only lowers and inlines, so its output can be longer than 0.2.0's, which optimized even when asked not to.
- Under `--no-optimize` a constructor placeholder can appear in an Arkade Script once per read, and placeholders no longer open the `asm` in a fixed order, so instantiation must replace every occurrence with the same push.

## [0.2.0] - 2026-12-04

- `import { A, B } from "path";` imports only the structs, contract or library it lists, and a listed library brings its constants and helpers. The file still loads whole and the scripts and `codeHash` are the ones `import "path";` gives, but the importing file cannot name what it leaves out: using such a name says it is not in the list of names imported from that file. A name the file does not declare is an error at the import, with a suggestion when one is close, and `check`, `symbolAt` and `completionsAt` follow the selection. `import "path";` still imports every name.
- `import { A as B } from "path";` imports a struct, contract or library under another name, so a file can declare its own `Policy` beside a library's or use two packages' `Vault` contracts. Names now need to be unique only among the names one file sees, not across every loaded file; a clash within a file is an error that says to import one of them under another name. The artifact names each struct and instantiated contract as the entry file does, by its alias or else its declared name, and fails at the import when two would share a name; an alias never changes a `codeHash`. `check`, `symbolAt` and `completionsAt` offer and resolve aliases.
- The playground starts on the compiler built with the page, on production and on each preview, so the examples match that commit. Published releases stay in the picker.
- The playground is served at [arkade.run](https://arkade.run). A preview is `<preview>.arkade.run`.
- Playground builds on Workers keep the Rust toolchain and compiled dependencies in the npm build cache, so a later build does not download Rust again.
- The playground deploys as the `compiler` Worker. A push that changes the playground, an example, or the compiler builds and deploys it, and a pull request gets a Workers Preview instead of a GitHub Pages preview.
- The `requireRenewal(window?, policy?, exceptions?);` statement checks a delegated renewal path: the virtual output is within `window` seconds of its expiry (one day by default), the proof registers for a batch with no onchain output, and the paired output continues the input under a `this.tunnel` policy and exceptions. It compiles to the same Arkade Script as the four `require`s it replaces.
- `codeHash` now hashes a name-free canonical copy of the artifact, so renaming the contract, a function, a parameter, a witness, a struct, a struct field or an instantiated contract keeps it, and a rename in an instantiated contract no longer breaks the `contracts` pin of the contracts that instantiate it. `structs` lists only the structs that constructor inputs, Arkade Script inputs and witness elements use, each after the structs its fields use, in order of first use, so renaming a struct, reordering struct declarations or imports, or declaring an unused struct leaves it alone. Every `codeHash` and `contracts` value changes, and clients that recompute `codeHash` must canonicalize the artifact first and reject one whose names do not rename one-to-one, as [docs/artifact.md](docs/artifact.md#verifying-artifacts) describes.
- An import that does not start with `./` or `../` and names no file next to its importing file is looked up from the source root: in memory as a key of `files`, and on disk under each folder given with `arkadec --include-path <dir>`, in order, or in Rust the new `analyze_file_with_include_paths(path, &include_paths)`, whose `Analysis` compiles the artifact. A package's files are then imported as `import "@arkade-os/spellbook/lib/outputs.ark";` from any file, and every import that resolved before resolves to the same file. A file found under an include path is in the artifact's `source` bundle under its path from that folder, so the bundle recompiles to the same `codeHash`, and compilation fails where the bundle would resolve an import differently, as for a file imported both through an include path and by a relative path. See [Lookup](docs/language/modules.md#lookup).
- A compile returns the artifact of every contract the entry instantiates with `new`, directly or through another one, once per `codeHash`: npm's `compile` result gains `contracts` and `contractsDebug`, `arkadec --out-dir <dir>` writes `<ContractName>.json` for the entry and each of them, failing before it writes anything when two different contracts would share a file name, and Rust has `Analysis::compile_with_contracts`. Each is the artifact its own file compiles to as the entry, with the `codeHash` its parent pins and only the files it reaches in `source`, so `programFromArtifact(result.artifact, { contracts: result.contracts })` reads the entry without compiling the children separately. Artifacts, `codeHash` and `fingerprint` values, and `-o` are unchanged.
- A constructor key whose name ends in `sig`, such as `pubkey adminSig`, can be used in a tapscript leaf. It used to fail with an internal error saying the leaf had a signature in its assembly.
- A statement other than `require` in a tapscript function is reported at that statement, and an attribute on one of its statements at the attribute. It was reported as `unknown type 'tapscript'`, or as an `older`, `after` or `tweak` outside a tapscript function.
- `ambiguous-hash-concat` also warns on `pubkey` and `signature` parameters, whose length the witness or the instantiation chooses as it does for `bytes`, and its warning says to hash each part separately, which also fits a `signature` part, rather than to give the parts a fixed length. `signature-may-fail` also warns where a variable holding a signature check decides a branch, as in `let ok = checkSig(s, k); if (ok) { ... }`.

**Breaking**

- `tx.intent.field(path)` and `tx.intent.has(path)`, deprecated in 0.1.1, are removed. Use `tx.proof.field(path)` and `tx.proof.has(path)`, which compile to the same script.
- In Rust, `Lint::from_str` and `Levels::set_named` fail with `UnknownLint`, and `ErrorCode::from_str` with `UnknownErrorCode`, instead of `String`. Both implement `Display` with the same message and `std::error::Error`.

## [0.1.1] - 2026-11-25

- `tx.intent.field(path)` and `tx.intent.has(path)` are now `tx.proof.field(path)` and `tx.proof.has(path)`, since "intent" names Arkade Intents. `tx.intent` remains a deprecated alias that compiles to the same script, and 0.2 removes it.
- Diagnostics and docs name the operator instead of arkd or the emulator, an asset group record of type 2 is a proof input, and the npm description says Arkade Language.

## [0.1.0] - 2026-11-20

The first stable release of Arkade Language and its toolchain.

- **Arkade Language**, a contract language for Bitcoin. A contract is a set of spend functions over constructor state: an Arkade Script function compiles to Arkade Script and defines an operator-enforced path, and a tapscript function compiles to an L1 tapscript leaf and, unless it is bound to an Arkade Script function, defines a Bitcoin-enforced path. It covers signature and multisig checks, absolute and relative timelocks, transaction introspection, Arkade Assets and asset groups, byte-string parsing, fixed-size arrays, structs, imports, libraries, and instantiation of other contracts with `new`.
- **`arkadec`**, the CLI, writes a JSON artifact with both kinds of script. `--check` lists diagnostics, `--debug` writes Arkade Script source maps, `--report` shows script sizes, stack peaks and opcode counts, `--explain` lists and documents lints and error codes, and `--builtins` prints the builtin docs. Each GitHub release attaches binaries for Linux, macOS and Windows.
- **`arkade-compiler`**, the Rust crate: `compile`, `compile_file` and `compile_sources`, and `analyze` and `check` for editors and tools, with the typed AST, symbols and positioned diagnostics.
- **`@arkade-os/compiler`**, the npm package: the compiler as WebAssembly for Node.js and browsers, with `compile`, `check`, `symbolAt`, `completionsAt`, `builtinDocs` and `version`.
- **Playground** at [arkade-os.github.io/compiler](https://arkade-os.github.io/compiler) runs the compiler in the browser, with live diagnostics, hover, go to definition, completion, and artifact and assembly views.

### Changed since 0.1.0-rc.1

**Breaking**

- `server` is now `operator` and `serverExitDelay` is now `operatorExitDelay`. The placeholders `<SERVER_KEY>` and `<SERVER_EXIT_DELAY>` are now `<OPERATOR_KEY>` and `<OPERATOR_EXIT_DELAY>`, and the injected witness `serverSig` is now `operatorSig` (#283).
- `emulator` is no longer a role and `<EMULATOR_KEY:f>` is no longer emitted. An Arkade Script function without a replacing leaf gets one default leaf, `<OPERATOR_KEY:f> OP_CHECKSIG`, and `tweak(operator, f)` pushes `<OPERATOR_KEY:f>`. A tapscript named after an Arkade Script function must tweak a key to that function and must have no CSV delay (#283).
- `ArkadeCovenant` is now `ArkadeScript` in Rust and npm; only npm keeps `ArkadeCovenant` as a deprecated alias. The artifact JSON is unchanged (#282).
- `require` holds one boolean expression: the Rust `Requirement` enum is gone and `Statement::Require` holds an `Expression` (#272). `ArkType` gains `Void` (#276), and `ContractJson::format_version` is a required `u32` (#263).
- `bin2num` and `num2bin` are now `bytes2int` and `int2bytes` (#252).
- `merkleRoot` emits `OP_MERKLEBRANCHROOT`, the Arkade VM's name for `0xb3`, instead of `OP_MERKLEBRANCHVERIFY`, and the Rust `Opcode::MerkleBranchVerify` and `opcodes::OP_MERKLEBRANCHVERIFY` are now `Opcode::MerkleBranchRoot` and `opcodes::OP_MERKLEBRANCHROOT` (#309).
- `sha256Initialize` and `sha256Update` return a `bytes` context instead of `bytes32`, so `bytes32 ctx = sha256Initialize(data);` no longer compiles (#215).
- Asset APIs take one `AssetId` operand instead of a `(txid, gidx)` pair, and `tx.assetGroups.find` is now `tx.assetGroups.lookup` (#266).
- A contract that instantiates itself is rejected, and a contract instantiated with `new` must compile as an entry file would, its own lint attributes included. The artifact pins each instantiated contract's code hash in `contracts` (#253).
- Arkade Script `checkMultisig(keys, sigs, k)` passes when at least `k` signatures are valid, and tapscript `checkMultisig` no longer takes a threshold (#261).
- Removed: the `asset` type (#260), `this.activeBytecode`, which is `tx.input.current.script` (#256), and `public function` and `static` on library functions (#255).
- Every expression must have a type, and asset group records `g.inputs[j]` and `g.outputs[j]` are `AssetGroupInput` and `AssetGroupOutput` struct values (#276).
- Version pragmas are checked against the compiler version (#257), the `offchain-locktime` lint denies by default (#254), and Arkade Script functions reject non-canonical `bool` witnesses at entry (#214).
- Hex literals are emitted in lowercase (#251).
- Optimized Arkade Scripts are smaller, so a contract can compile to a different script than under 0.1.0-rc.1: runtime index and multisig threshold checks use `OP_WITHIN` (#295), never-reassigned narrow literal locals and helper parameters fold (#297), a repeated literal of 4 or more bytes is pushed once (#305), and read-only struct arguments of inlined helpers are not copied (#279).

**Stricter validation and API**

- A tapscript input may feed at most one hash preimage or signature in a leaf, since the witness carries each input once (#287).
- A raw `older(n)` may set only the 16 value bits and the type flag that BIP68 reads, and the error points to `blocks(n)` and `seconds(n)` (#287).
- Keywords end at a word boundary, so glued forms such as `functionspend(` no longer parse (#291).
- Reserved keywords and type names are rejected for every declared name, and a function of any kind named after a builtin call is rejected (#291).
- A loop that runs zero times is rejected, since its body's checks would be dropped, and so is a loop that unrolls more than 10,000 iterations, counting the loops nested in it and in the helpers it calls (#303).
- Most public Rust enums, `CompileOptions` and several AST and symbol structs are `#[non_exhaustive]`, so `CompileOptions` is built from `CompileOptions::default()`. The `operators` and `properties` modules are crate-private, and the `compile*` functions return `arkade_compiler::Error`, a `Send + Sync` newtype, instead of `Box<dyn Error>` (#288).
- The TypeScript `Diagnostic` declares `suggestions: Suggestion[]`, with a new exported `Suggestion` type (#288).
- A leaf's `witness` is documented as its inputs in declaration order, not the stack order; clients build the stack from the leaf script (#289).

**Added**

- A configurable linter with security, correctness, performance and style lints, `@allow`, `@warn`, `@deny` and `@expect` attributes, and CLI level flags (#192).
- Stable error codes with explanations and suggested edits, and errors that point at the mistake in source terms (#225, #228).
- Builtin and transaction member docs for hover, completion and go to definition, printed by `arkadec --builtins` (#197).
- `else if` chains (#240), block comments, trailing commas and digit separators (#264), named struct literals (#266), `.length` everywhere a length exists (#262), `pubkey`, `bytes20` and `bytes32` constants (#259), and `bytes2uint` (#252).
- Field and index access on computed results (`make().value`, `getArray()[i]`), `for ... in` over array expressions, and computed arrays in `ecPairing` (#239).
- Counted loops `for (i) in START..END`, whose index is a literal in each unrolled copy (#298), and nested fixed-size arrays such as `int[2][3]` wherever arrays work (#308).
- The verify builtins return `true`, so they work anywhere a `bool` does (#265).
- `compile(input, { debug: false })` in npm skips the debug file (#231).
- The README is split into focused pages under `docs/`: the tour, playground, CLI, API, artifact format, lints, development and the language reference (#284).

**Removed**

- `arkade-bindgen` and the playground Bindings tab; clients generate typed code from the artifact and its stack ABI in `docs/artifact.md` (#285).
- The unused `arkd-integration` Cargo feature (#299).

**Fixed**

- `controlIs` compares `gidx` as a number (#273), runtime-indexed arrays are bound once (#277), and unrolled indexes past an array's end fail at runtime in unoptimized builds (#281).
- Struct and array literals, bindings and comparisons work as builtin operands, copy initializers and boolean operands, typed from what they are compared with (#201, #216, #217, #220, #224, #232, #245), and tapscript operands resolve by binding time and parse as access paths (#199, #237).
- Diagnostics report tapscript-only and Arkade Script-only calls by context (#258) and unknown `tx` and `this` members in validation (#268), and validator errors on parameters, tapscript inputs, structs and empty contracts carry source locations (#280).
- The script size check and `--report` count wide integer literals and one-byte data pushes at their assembled size (#296), and `--report` aligns its counts to the longest cost name (#300).

[0.4.0]: https://github.com/arkade-os/compiler/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/arkade-os/compiler/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/arkade-os/compiler/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/arkade-os/compiler/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/arkade-os/compiler/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/arkade-os/compiler/compare/v0.1.0-rc.1...v0.1.0
