# Playground

**[arkade.run](https://arkade.run)**

The playground runs the real compiler as WebAssembly. Nothing is installed and nothing leaves your browser. The site starts on the compiler built with the page, so production and each preview match that commit. The picker also lists the published releases, and a link can choose one with `?compiler=master` or `?compiler=0.1.0`. The header and footer show the compiler loaded. The editor and examples come from the page's build.

## Editing

Pick a contract from the Explorer and edit it. Errors and warnings appear as you type.

- **Hover** a name to see what it is, its type and where it is defined. Builtins and `tx`/`this` members show their docs.
- **F12** or **Ctrl+click** goes to its definition, in this file or another.
- The cursor highlights every use of the name under it.
- **Completion** offers the names in scope at the cursor, builtins, library members after `Lib.`, and struct fields along a path such as `policy.primary.`.
- **Ctrl+Enter** or **Ctrl+S** compiles; on macOS, use **Cmd**.
- The **Optimize** switch applies to both compiling and the as-you-type check.

## Output tabs

| Tab | What you get |
|---|---|
| JSON Output | The full artifact, the same bytes `arkadec` writes to disk, with sections of 50 or more lines folded |
| Assembly | Every spend group: its Arkade Script ASM and each tapscript leaf |
| Diagnostics | Every compiler error and warning with its location, updated as you type |

The copy button copies the current tab's output to the clipboard.

In the Assembly tab, the Arkade Script shows one source statement per line with its line number and `require` message.

- Hovering an Arkade Script line highlights its statement in the editor.
- Clicking it selects the statement.
- Moving the cursor highlights the cursor's statement.

Diagnostics are also underlined in the editor, and clicking one moves the cursor to it.

## Explorer

The Explorer ships the single-file example (SingleSig) and the projects (Lock and mint, Oracles, Savings, Options, Loans, Lending pool, Escrow, Constant product).

- You can add files and folders, rename, delete through the context menu, and drag between folders.
- Everything persists in `localStorage`.
- The compiler resolves imports from the Explorer's files.

## Sharing

The link button compiles the selected contract and, when it compiles, copies a URL containing it, its dependencies and the compiler that compiled it. Shared bundles support up to 1 MiB of encoded URL content and 4 MiB of decompressed source data.

Every pull request gets a Workers Preview. Cloudflare posts its URL on the pull request. A preview starts with the compiler built for that pull request, labelled with the preview name. Production starts with the latest release.

## Run it locally

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-pack
./playground/build.sh     # generates examples and installs packed compiler browser assets
./playground/serve.sh     # http://localhost:8080, pass a port to override
```

- Node.js 22.12 or newer is required, and `serve.sh` needs `python3`.
- The build script installs locked npm development dependencies and packs `@arkade-os/compiler` locally. It needs no npm publishing credentials. The playground starts with this local build, labelled `local`.
- `playground/contracts.js` and `playground/pkg/` are generated and git-ignored.

To add a contract to the playground, add a `.ark` file under `examples/` and register it in `playground/main.js`: a single-file example needs entries in both `examples` and `examplePaths`. `contracts.js` exports a file by its basename when that name is unique, so `single_sig.ark` is `single_sig`. A repeated basename is exported from its path: `examples/vaults/options/claim_vault.ark` is `vaults_options_claim_vault`, and `examples/vaults/loans/claim_vault.ark` is `vaults_loans_claim_vault`. Those path names share the export namespace with unique basenames. If a path name matches another export, the generator appends `_2` rather than writing the name twice. Adding a second file with an existing basename renames the first file's export, so update every catalog reference to that export.

## Deploy

Production and pull-request previews are the `compiler` Worker, built by [Workers Builds](https://developers.cloudflare.com/workers/ci-cd/builds/). Connect this repository with the root directory at the repository root, production branch `master`, and preview builds turned on.

| Setting | Value |
|---|---|
| Build command | `./playground/workers-build.sh` |
| Deploy command | `npx wrangler deploy` |
| Preview command | `npx wrangler preview` |
| Include paths | `playground/*`, `examples/*`, `src/*`, `npm/*`, `Cargo.toml`, `Cargo.lock`, `wrangler.jsonc`, `package.json` |

A push deploys when it changes the playground or something the build compiles into it: an example, the compiler, or the npm package. Other commits do not. `workers-build.sh` installs Rust and wasm-pack 0.15.1 on the first build. Workers Builds keeps the npm cache, so the toolchain and compiled dependencies stay in `~/.npm/arkade-rust` and the next build recompiles only what changed. Leave **Build cache** on. The script then builds the site and runs the playground tests. The Worker serves `playground/`, including generated `contracts.js` and `pkg/`. `playground/.assetsignore` keeps the build scripts and tests off the site.

Production is [arkade.run](https://arkade.run). Wrangler attaches that hostname as a custom domain and enables previews on it, so a preview is `<preview>.arkade.run`. The `workers.dev` hostname stays available: production is `compiler.<account>.workers.dev` and a preview is `<preview>-compiler.<account>.workers.dev`. The zone `arkade.run` has to be on the same Cloudflare account, with no existing CNAME on the apex.
