# Playground

**[arkade-os.github.io/compiler](https://arkade-os.github.io/compiler)**

The playground runs the real compiler as WebAssembly. Nothing is installed and nothing leaves your browser. The picker in the header switches between the compiler built with the page and the npm releases, and a link can choose one with `?compiler=master` or `?compiler=0.1.0`. The site starts with the latest release, or its `master` build when no release loads, and the header and footer show the compiler loaded. The editor and examples come from the page's build, so newer syntax may not compile with an older release.

## Source editor

Pick a contract from the Explorer and edit it. Errors and warnings appear as you type.

- **Hover** a name to see what it is, its type and where it is defined. Builtins and `tx`/`this` members show their docs.
- **F12** or **Ctrl+click** goes to its definition, in this file or another.
- The cursor highlights every use of the name under it.
- **Completion** offers the names in scope at the cursor, builtins, library members after `Lib.`, and struct fields along a path such as `policy.primary.`.
- **Ctrl+Enter** or **Ctrl+S** compiles; on macOS, use **Cmd**.
- The **Optimize** switch applies to both compiling and the as-you-type check.

## Studio

- **Build a contract chain.** Studio starts with the walkthrough the first time you open the graph designer. Follow the steps to route a spend through three contracts, then simulate each spend. To restart the guide, choose **Project** → **Walkthrough** or click **Walkthrough** in a source project. **Replace draft and start** opens a fresh walkthrough when you already have a draft.
- **Act on a selection.** Select a contract or spend on the canvas to see its actions. With the item focused, use the displayed shortcuts to add a spend, open output routing, or simulate.
- **Try the sample.** Choose **Project** → **Load sample**, select `fill`, then choose **Simulate spend** → **Run simulation**. The sample spends Escrow and OrderBook together using mock transaction data and signatures. Select a Bitcoin exit node to simulate its timelock.
- **Start a graph.** Choose **Project** → **New graph** for one contract with an owner key and a timed Bitcoin exit. Click **Add first spend** to create a spend that returns funds to that contract. In the inspector, set the input and output amounts, then use **Simulate spend**. To pay an external Taproot key, add a **Destination** and select it under the output’s routing. To spend two contracts together, add the second contract and input, then set a peer identity for each input.
- **Inspect an existing contract.** Choose **Open in Studio** from the source editor, or **Project** → **Open .ark project** from Studio. Use **Open folder** for projects with relative imports. Select a path to inspect its witnesses and assembly. Use **Edit source** to change the Arkade code. Studio refreshes Explorer files and their compiled diagrams as you edit.
- **Browse files across the Explorer.** Choose **Project** → **Browse Explorer files**. **Entry file** lists contracts and shared source files across folders and standalone examples. Choose a contract to inspect, then use **Edit source** to open that file in the source editor or **Back to graph draft** to resume your graph.
- **Add a source actor.** Choose **Contract actor** in Studio’s palette, select an Explorer file, then choose **Add actor** or **Add with placeholders** to place it on the current transaction graph. **Edit actor setup** saves the constructor values you enter and leaves blank fields pending. Select **Inspect source spends** to see the paths defined in the `.ark` file, or **Edit source** to change them. **New contract** creates a template whose spending paths you define on the graph.
- **Plan an output from an existing spend.** Place `SingleSig` and `HTLC` from the Explorer on the transaction graph. Select `SingleSig`, choose `spend` under **Source spend path**, then select `HTLC` under **Recipient contract**, set the amount, and click **Connect output**. Studio draws a planned edge and keeps the original `.ark` rules. Studio offers this action for paths with recognized instructions and no explicit output check. You can also plan outputs in the source project view.
- **Save or resume a graph.** In Studio’s **Project** menu, **Export project** saves `graph.json`, the generated `.ark` files, and the compiled JSON artifacts. Imported source actors and their planned links live in the current Studio session. Use **Import graph** with `graph.json` to resume visual editing. **Open in source editor** opens the selected source actor’s file or loads generated `.ark` files into the Explorer. Studio can also restore a known graph from its matching generated source. Handwritten projects open as spend-path diagrams.

Studio uses the Playground’s selected compiler and **Optimize** setting.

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

The Explorer ships the single-file examples (SingleSig, HTLC, Escrow, NonInteractiveSwap) and the projects (LayerZero / USDT0, Option, Bonds, Constant product).

- You can add files and folders, rename, delete through the context menu, and drag between folders.
- Everything persists in `localStorage`.
- The compiler resolves imports from the Explorer's files.

## Sharing

The link button compiles the selected contract and, when it compiles, copies a URL containing it, its dependencies and the compiler that compiled it. Shared bundles support up to 1 MiB of encoded URL content and 4 MiB of decompressed source data.

Every pull request to `master` from a branch of this repository gets its own build at `https://arkade-os.github.io/compiler/pr-previews/pr-<number>/`, posted as a comment on the PR. A preview starts with the pull request's compiler, labelled `PR #<number>`.

## Run it locally

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-pack
./playground/build.sh     # generates examples and builds both Playground views
./playground/serve.sh     # http://localhost:8080, pass a port to override
```

- Node.js 22.12 or newer is required, and `serve.sh` needs `python3`.
- The build script installs locked npm development dependencies, packs `@arkade-os/compiler` locally, and builds the Studio module. It needs no npm publishing credentials. The Playground starts with this local compiler, labelled `local`.
- `playground/contracts.js`, `playground/pkg/`, and `playground/studio/` are generated and git-ignored.

To add a contract to the playground, add a `.ark` file under `examples/` and register it in `playground/main.js`: a single-file example needs entries in both `examples` and `examplePaths`. `contracts.js` exports each file by its basename, so the basename must be unique and a valid JavaScript identifier.
