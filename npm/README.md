# @arkade-os/compiler

Compile Arkade Language contracts in Node.js and browser applications. The package includes prebuilt WebAssembly, generated bindings, and TypeScript declarations. Consumers do not need Rust or wasm-pack, and compilation requires no wallet, provider, or operator connection.

Install and pin the compiler with `npm install --save-exact @arkade-os/compiler`. Release candidates are published under the `next` dist-tag: `npm install --save-exact @arkade-os/compiler@next`. Each GitHub release also carries the package tarball, which installs without the registry (`npm install ./arkade-os-compiler-<version>.tgz`), as does a local build made with `npm pack` in this directory. Keep your application lockfile. Use a development dependency for build-time compilation, or a runtime dependency when your application compiles source at runtime.

```ts
import { compile, version } from "@arkade-os/compiler";

const { artifact, diagnostics } = await compile({
    entry: "contracts/main.ark",
    files: {
        "contracts/main.ark": `import "../shared/fees.ark";
contract Vault(int minimum) {
    function spend(int amount) {
        require(Fees.double(amount) >= minimum);
    }
}`,
        "shared/fees.ark": `library Fees {
    function double(int amount) int { return amount * 2; }
}`,
    },
});

if (artifact === null) throw new Error(diagnostics.map(d => d.message).join("\n"));
console.log(await version(), artifact.contractName);
for (const d of diagnostics) console.warn(`${d.severity}: ${d.message} (${d.file}:${d.start?.line})`);
```

The package is ESM-only. CommonJS code can still load it with `require("@arkade-os/compiler")`, which Node.js 22.12 and newer support for ES modules.

## API

`compile(input: CompileInput, options?: CompileOptions): Promise<CompileResult>` accepts an entry path and an object mapping relative `.ark` paths to source strings. Imports resolve relative to the importing file, and one that does not start with `./` or `../` and names no file there resolves from the root of `files`, so a package's files keyed as `@scope/pkg/lib/x.ark` are imported as `import "@scope/pkg/lib/x.ark";` from any file. The compiler normalizes paths and rejects source-root escapes, absolute paths, and duplicate normalized paths. Input and settings are captured when `compile` is called. Optimizations default to `true`; pass `{ optimize: false }` as the second argument to disable them. The artifact's `compiler.options` records the settings used. The debug file is built by default; pass `{ debug: false }` to skip it, which leaves the artifact and its fingerprint unchanged.

The result is `{ artifact, debug, contracts, contractsDebug, diagnostics }`. `artifact` is the compiler's JSON artifact, including constructor inputs, struct layouts, all spend groups and leaves, witness inputs and injected fields, source provenance, compiler version and settings, format version, timestamp, fingerprint, code hash, and the code hash of each contract it instantiates. `debug` is the debug file: each Arkade Script's source map, linked to the artifact by its fingerprint, or `null` with `{ debug: false }`. `contracts` holds the artifact of every contract the entry instantiates with `new`, directly or through another one, once per code hash, in any order, and is empty when there are none; each is the artifact its own file compiles to as the entry, with the code hash its parent pins and only the files it reaches in its `source`. Pass it as the SDK's `programFromArtifact(artifact, { contracts })` option. `contractsDebug` holds their debug files in the same order, or `null` with `{ debug: false }`. `diagnostics` lists every error and warning; warnings are not part of the artifact or its fingerprint. Source errors do not reject: `artifact` and `debug` are both `null`, `contracts` and `contractsDebug` are absent, and `diagnostics` lists every error. `CompileResult` is a union on `artifact`. The artifact is the compiler model, not an SDK `Program`. SDK conversion belongs to the separate SDK integration.

`compileTests(input: CompileInput, options?: CompileOptions): Promise<CompileTestsResult>` returns `{ artifact, contracts, diagnostics }`. The [test artifact](https://github.com/arkade-os/compiler/blob/master/docs/artifact.md#test-artifact) contains the entry file's [unit tests](https://github.com/arkade-os/compiler/blob/master/docs/language/testing.md) in `tests`, each with its Arkade Script, `checks` and `sourceMap`. For a concrete contract it also includes the same spend groups in `functions` as `compile`, with the regular debug file's `sourceMap` on each group that has an Arkade Script. The presence of `tests`, even when empty, identifies a test artifact. Use only `compile` output for deployment. The `contracts` array holds the artifacts of contracts instantiated by either. The `optimize` option applies to spend groups and instantiated contracts. Tests always compile unoptimized. On source errors, `artifact` and `contracts` are both `null`, and `diagnostics` lists every error.

`check(input: CompileInput, options?: CompileOptions): Promise<Diagnostic[]>` returns the diagnostics `compile` would, without an artifact, except that a library, abstract contract or test contract entry is not an error. It reports independent errors in a failing file, the files of imported diagnostics, and, when those pass, code generation's first error. Each diagnostic has `severity: "error" | "warning"`, `code`, `message`, `file`, 1-based `start` and `end` `{ line, column }` positions, or `null` when it has no location, and `suggestions`, the edits that may fix it, each with a `message`, the `start` and `end` positions of the text it replaces, and its `replacement`. Columns count UTF-16 code units, as editors such as Monaco and VS Code do. `code` is a lint's id, such as `unused-variable`, an error code's id, such as `unknown-name`, or else the pass that raised it: `validation`, `type`, `emission` or `internal`. It is `null` for file, pragma, syntax and import errors, and for a library, abstract contract or test contract passed to `compile` as the entry.

```ts
import { check } from "@arkade-os/compiler";

const diagnostics = await check({
    entry: "main.ark",
    files: { "main.ark": "contract C() { function spend() { require(missing); } }" },
});
for (const d of diagnostics) console.log(d.severity, `${d.file}:${d.start?.line}`, d.message);
```

`symbolAt(input: CompileInput, position: Position): Promise<SymbolInfo | null>` returns the name at a 1-based `{ line, column }` of the entry file, for hover, go to definition and highlighting: its `name`, `kind`, `type`, the location it was found `at`, its `definition`, and its `references`, each `{ file, start, end }`. It returns `null` when no name is there.

`completionsAt(input: CompileInput, position: Position): Promise<Completions>` returns the names usable at a position: `symbols`, `members` (a library's or contract's names under the name the entry uses for it, and in a test contract also the private helpers and library functions it calls qualified), and `structs` with their fields, under the names the entry uses and under their declared names. Files that fail validation still get symbols, but a file that does not parse gives none.

`builtinDocs(): Promise<BuiltinDocs>` returns every builtin function under `functions`, keyed by name, and every `tx`/`this` member under `members`, keyed by its path with indexes as `[]`, such as `tx.outputs[].value`. Each entry has its `doc`, `params` as `type name` strings with a trailing `?` on optional ones, and its `result` or `type`; an array member also has the `index` name it suggests, and a tapscript-only function `tapscript: true`. `arkadec --builtins` prints the same JSON.

`version(): Promise<string>` reports the installed WASM compiler version. All functions initialize WASM lazily and share initialization across concurrent calls. A failed initialization can be retried by calling any function again. A WASM trap, such as a stack overflow on deeply nested source, rejects with the trap; in Node the next call loads a new instance, while a browser realm keeps the broken one, so reload the page, or run the compiler in a worker and replace the worker. Non-positive, non-integer or above-32-bit positions reject with a `TypeError`; initialization failures reject with their original error.

## Runtime selection

Package exports automatically select the Node loader for Node.js and the browser loader for browsers and bundlers; both share one WASM build. WebAssembly is portable across x86-64, aarch64, and other CPUs supported by the runtime, so there are no architecture-specific executables or downloads. Node loads assets from the installed package; browsers load assets from the application bundle. Importing the package alone does not initialize WASM.

Node.js 22.12 or newer is supported. The unbundled browser entrypoint is tested in Chromium under a URL prefix. Bundlers must preserve and emit the package's `new URL(..., import.meta.url)` WASM asset references; serve `.wasm` files with the `application/wasm` content type. The compiler uses no remote release lookup. Loading a browser bundle's local WASM asset may make an HTTP request to the application's own origin.

Compilation currently runs synchronously inside WASM after initialization; the Promise API does not move compilation off the JavaScript thread. Applications needing background compilation can import this package in a worker. Other runtimes, including Expo, require separate verification.

The static playground bundles the browser entrypoint of a locally packed package: its build script generates examples, builds and packs the compiler, and extracts `dist/browser/` and `dist/wasm/` into `playground/pkg/`. It can also import a published release's browser entrypoint from jsDelivr, which is the default on the production playground, with the bundled build as the fallback. All compiler calls use the public package API. The playground marks diagnostics at their positions, lints as you type with `check`, and drives hover, go to definition and completion with `symbolAt`, `completionsAt` and `builtinDocs`. Compiling again retries a failed WASM initialization; a module that fails to import needs another compiler or a page reload.

## Development and packing

Package development requires Rust with the `wasm32-unknown-unknown` target, wasm-pack 0.15.1, and Node.js 22.12 or newer:

```sh
rustup target add wasm32-unknown-unknown
npm ci
npm run build
npx playwright install chromium
npm test
npm pack
```

`npm test` installs a tarball into an isolated application, checks that every function returns what the raw WASM bindings do under Node ESM, `require()` and Chromium, and checks the TypeScript declarations, concurrent initialization, initialization retry and recovery from a trap in Node. To use an existing Chrome installation locally, run `PLAYWRIGHT_CHANNEL=chrome npm test`.

`npm pack` runs the release build through `prepack`; installing the tarball has no build lifecycle scripts or runtime dependencies. Generated `dist/`, license copies, dependencies, and tarballs are ignored. Package builds require the npm version to match `[workspace.package].version` in the root `Cargo.toml`. Bump both for a compiler release. Package CI builds and tests the tarball without publishing it; a `v<version>` tag builds, tests and publishes it, as [Releasing](https://github.com/arkade-os/compiler/blob/master/docs/development.md#releasing) describes.
