# Playground

**[arkade.run](https://arkade.run)**

The playground runs the real compiler as WebAssembly. Nothing is installed and nothing leaves your browser. The site starts on the compiler built with the page, so production and each preview match that commit. The picker also lists the published releases, and a link can choose one with `?compiler=master` or `?compiler=0.1.0`. The header and footer show the compiler loaded. The editor and examples come from the page's build.

## Source editor

Pick a contract from the Explorer and edit it. Errors and warnings appear as you type.

- **Hover** a name to see what it is, its type and where it is defined. Builtins and `tx`/`this` members show their docs.
- **F12** or **Ctrl+click** goes to its definition, in this file or another.
- The cursor highlights every use of the name under it.
- **Completion** offers the names in scope at the cursor, builtins, library members after `Lib.`, and struct fields along a path such as `policy.primary.`.
- **Ctrl+Enter** or **Ctrl+S** compiles; on macOS, use **Cmd**.
- The **Optimize** switch applies to both compiling and the as-you-type check.

## Studio

Studio is a visual workspace for planning and simulating Arkade transactions. Open it with the **Studio** tab. It keeps four things apart: a contract definition (an Explorer file or a graph-authored definition), a contract instance (one output locked by that definition, with its constructor values), a spend path, and a transaction step that spends instances together and creates new outputs. Studio reads the Explorer's files and uses the Playground's selected compiler and **Optimize** setting.

### Read the canvas

- A **contract card** shows its origin, `Source · <file>` or `Graph-authored`, how many constructor values are set and how many are pending, and what it holds and where that comes from: `from a transaction`, `funding input` or `assumed`. Each spend path is a row with a port, tagged `operator`, `tapscript` or `Bitcoin exit`. Give an instance its own name with **Instance label** when several cards share a definition. A card that is another output of the same contract goes by that contract's label. Cards that would show the same name are numbered (`Counter #1`, `Counter #2`), and so are steps (`increment #1`).
- A **transaction step** card shows its kind (`Arkade transaction`, `Arkade transaction, onchain`, `Batch` with what it does, such as `Batch: renewal`, `Bitcoin exit` or `Bitcoin-enforced spend`), numbered input slots (`in 0`, `in 1`) and output slots (`out 0`, `out 1`), each output tagged `enforced`, `planned` or `unresolved`. An Arkade transaction step then lists its protocol rows with their compiled output indexes: the extension when its transaction carries a packet, and the P2A anchor unless it is onchain.
- A **funding input** card is a mock Bitcoin UTXO or an existing Arkade virtual output. A **recipient** card is an external Taproot output key: the finished key of an output, which Studio writes as it is. It is not a public key. To pay a public key, send the output to a contract that takes it, such as SingleSig.
- The legend: **Operator-enforced spend** (solid), **Bitcoin exit** (dashed, Bitcoin-enforced), **Enforced output** (solid, light), **Planned output** (dotted, green), **Unresolved output** (dashed, red) and **Funding** (dotted, gray). An output with no recipient has no wire; its row is marked `unresolved`. Every distinction is also written as text, in a row tag or a wire label, not carried by line style or color alone.
- The controls at the bottom right zoom, **Fit graph**, and **Zoom to selection**, which frames the selected item with what feeds it and what it creates. When Studio fits the view itself, for example on loading an example, it shows the whole graph only if it stays at 50% zoom or more; otherwise it opens on the selection and what it touches, or on the start of the graph. **Fit graph** shows the whole graph. Selecting an item from the **Outline**, the Timeline or a link brings all of it into view: the zoom stays unless the item is larger than the canvas at it, and never drops below 50%.

### Select, then act

Select a card, a path row, a step, an output row or a funding input. The inspector says what it is, and a bar on the item offers the next actions. Each action shows its shortcut key, which works while the item or its action bar has focus. **Escape** clears the selection.

| Selection | Main action | Also |
|---|---|---|
| Nothing | **Add contract** | **Add funding input** |
| Contract | **Spend…** | **Edit source** or **Edit fields**, **Set values**, **Add funding** |
| Spend path | **Use in a transaction**, or **Open its transaction step** for a graph-authored path | **Go to source** or **Open generated source** |
| Transaction step | **Simulate** once every output is routed (**Simulate exit** on a Bitcoin exit) | **Choose recipient** (**Change recipient** once routed, **Review output** when a source rule fixes it), **Add input** |
| Output | **Choose recipient** while it is open | **Go to rule**, **Spend this output next**, **Simulate** |
| Funding input | **Assign to…** | For one that nothing else uses: **Add boarding step** for a Bitcoin UTXO, **Collaborative exit** for a virtual output |

The panel on the left adds a **Contract**, **Funding input** or **Recipient** by click or drag, and lists every item in the **Outline**. Under **Apply to selection**, **Spend**, **Timelock**, **Renewal**, **Collaborative exit** and **Bitcoin exit** act on the selected contract or step.

### Tasks

- **Start from source.** In the source editor, choose **Open in Studio**. The **Add contract** picker opens on that file with its constructor fields and their types. Leave a field blank to keep it pending, then choose **Place contract**. Set values later under **Constructor** with **Save values**. An `AssetId` field can take the ID of an asset in the plan: pick the asset in the picker named after the field, such as **offerAssetId follows a plan asset**. The field then says which asset it takes its ID from. An ID typed by hand takes its txid as Studio displays asset IDs; Studio reverses it for the script. If the issuing step, or a step whose output it spends, creates this contract, **Problems** reports the cycle, since the issuing transaction's ID depends on the contract's own script; bind the asset in a contract created later. **Edit source** returns to the file and keeps the graph.
- **Plan an open output.** Select a contract, choose **Spend…** and a path. Studio adds a step with an `unresolved` output. Drag from the output port to a contract or recipient, or use **Choose recipient**. Under the output's recipient, **Contract from the Explorer…** places a contract for the output and **New recipient key** adds a key. A contract card is one output, so a contract the step spends cannot also be that step's output: the list offers **Same contract as …** instead, which adds a new output of that contract. If no spent path constrains the output, the route is `planned`; if one fixes it, the output is `enforced` and only the source can change it. A wire dropped on empty canvas offers the legal targets, and an illegal drop names the reason. A path's wire dropped there starts a step: a path its owner signs offers an Arkade transaction first and then the batch steps it can join, and an exit, a renewal path or a path still to define starts its one kind at once. A wire dropped on a step adds the output as a further input, or says why that step cannot spend it. A funding input's wire offers a contract to fund and, while nothing uses it, its batch step.
- **Inspect an output-constrained contract.** Select a path row. The inspector shows **Who can use it and when**, then **What fixes each output**: each rule names the output slot and what it must pay, quotes the statement and links to its source line.
- **Build a chain.** In **Add contract**, choose **New graph-authored contract**. **Spend…** → **Define new path** adds a step that defines the path. Route its output with the **New contract** button under the output's recipient, then spend that contract the same way. Studio generates the `.ark` for each graph-authored contract. The first-chain guide does this on first use; reopen it with **Examples** → **Show the first-chain guide**.
  - The step can spend more than the graph-authored contract. Pick a wallet input or an Explorer contract in **Input to add** and choose **Add input**. The generated path binds that input's amount and assets, not who provides it, and says so in a comment in the generated source. An Explorer contract still runs its own spend path.
  - An output paid to a recipient whose key is blank leaves the step as a step to finish. Generated source can be exported, so it never carries a stand-in key: the path is generated once the key is set. Until then **Problems** names the output, and a simulation of the step says what it still needs.
  - An output can go to an Explorer contract. The generated path then fixes the output's script as `new <Contract>(...)`, taking each constructor value from that contract's card or, when the card leaves it pending, from a field of the same name and type in every contract whose path the step defines. Every constructor value must be set or shared that way, and only scalar types (`int`, `bool`, `bytes`, `bytes20`, `bytes32`, `pubkey`) are supported; **Problems** names what is missing. The generated project, opened with **Project** → **Open generated source in editor** or exported under `source/`, includes the Explorer file it imports and the files that file imports.
- **Simulate.** Select a step, choose **Simulate**, fill in the witnesses and choose **Run simulation**. Results are grouped as **Plan checks**, **Asset protocol**, **Contract checks** and **Bitcoin Script**, with one contract row per source statement. The result names the **First failing check**. The operator stops evaluating an input at its first failure, so that row is marked and the rows after it are grayed as **Not reached**, with what each would have done. A long run of passing rows folds under **passing rows**. A step whose input another step has yet to create in the scenario gets a warning row, since the run assumes that step ran. **Funding for this run** and **Mock transaction** change amounts, recipients, packets, the operator's availability and the **Operator clock (Unix seconds)** for this run only, without editing the graph; **Reset to plan** discards those changes.
- **Funding inputs.** Add a **Funding input** and choose its kind: an existing Arkade virtual output or a mock Bitcoin UTXO. It is a saved fixture, whose values you enter, until **Paste an observed output** reads one. Assign either kind to a contract with **Assign to…**, or add it to a step as a wallet input. Both kinds can hold assets.
  - A virtual output has a **Batch expiry (Unix seconds)**. Left blank, Studio assumes it expires one batch lifetime after the scenario's start.
  - **Paste an observed output** reads one output from **Snapshot JSON** when you choose **Read snapshot**: an item from the operator's indexer (`/v1/indexer/vtxos`), an `@arkade-os/sdk` coin after `JSON.stringify`, or an item from an Esplora `/utxo` endpoint. From a list, it reads the first item. It takes the amount, the assets (an unknown asset ID is added to the plan; an SDK coin's assets only when their amounts are decimal strings or numbers), and the outpoint and time observed. Studio reads the pasted text and fetches nothing.
  - The scenario keeps its own chain and clock, so an observed output is placed on them. A virtual output keeps the time it had left before its batch expiry when it was observed; **Observed output** keeps the real expiry. An Esplora output becomes a Bitcoin UTXO mined at the scenario's current height, or in its next block if unconfirmed. A block-height expiry is reported and not applied.
  - An output the source reports as spent, unrolled or swept keeps that state, in the order the operator checks them. Nothing can spend a spent output, no offchain Arkade transaction can spend an unrolled one, and a swept one can only be renewed. The plan checks, the Timeline and the simulation all apply it.
  - The input is then an **Observed snapshot (read-only copy)**. Setting its **Origin** to **Saved fixture (values you enter)** makes it editable and drops the reported state; that choice is one way. Reading a Bitcoin UTXO into an input that funds a contract moves that contract onchain, and the result says so. An observed output is one funding input: reading it into a second one is refused. Packets a fixture carried describe the transaction that made it, so reading a different output removes them, and the result says so.
- **Asset operations.** On an Arkade transaction step, **Asset operations** checks each asset against `input + issued = output + burned`. **Issue new asset** creates a draft reference whose ID exists only once the transaction does, with a fixed supply or a control asset. **Reissue** offers only assets that have a control asset and must spend it in the same transaction; **Burn** removes units. An asset whose units balance but which breaks an asset protocol rule is marked `rejected by the asset protocol`. A new step carries the spent output's assets into output 0, and units left in no output fail the plan check until they are allocated or burned. Rename an external asset with its **label** field beside the allocation.
  - In a step that defines a graph-authored path, the generated path checks each issue, reissue and burn. An asset issued there has no ID yet, so the path takes an `AssetGroup` witness, such as `studioIssue0`, that names the issued group by its position in the asset packet. Studio fills it in when you simulate. A later graph-authored path cannot name an asset issued on the graph, so the issue goes to a recipient or an Explorer contract, not to a graph-authored one; **Problems** reports either case. The generated path does not fix the new asset's metadata.
- **Packet-backed state.** **Extensions** lists the step's packets. **Add application packet** takes a type ID from 2 to 255: type 0 is the asset packet and type 1 carries the Arkade Scripts and witnesses, and the transaction builder writes both. A packet can be raw bytes, Counter state or LayerZero endpoint state. Under **State carried by a packet**, pick the packet, the input with the previous state and the successor output; Studio shows previous state → proposed state → successor output and the statements that validate the binding. A statement of a path that does not require the bound packet type is listed as reading a packet not known to be that one. A packet no spent path reads is flagged as data only, and a step that lacks a packet its spent path requires is flagged on the step.
- **Onchain execution.** An Arkade transaction can spend ordinary Bitcoin outputs as well as virtual ones. A contract funded by a Bitcoin UTXO is an onchain output, and so is what an exit or an onchain transaction creates; the card says `onchain`. A contract's **Funding** section picks its funding input, and **Fund from a new Bitcoin UTXO** adds one. Changing a funding input's kind moves everything it funds, and the result says so. A label left at its default follows the kind.
  - A step whose inputs are all onchain is an `Arkade transaction, onchain`. The operator still evaluates each operator-enforced path and cosigns, and Bitcoin confirms the transaction, so it sits on the Bitcoin lane and **Confirm in scenario** mines a block. It carries the extension output and no anchor, it pays a miner fee from its inputs, and its outputs have no batch expiry, so a path that reads `this.expiry` fails.
  - One Arkade transaction spends onchain outputs or virtual ones, never both. A step that mixes them is reported in **Problems**, on the Timeline and in its simulation. A batch moves value between the two: see **Batches** below.
  - A Bitcoin-enforced path spends an onchain output directly, as a `Bitcoin-enforced spend`. Nothing is published first, and its relative lock counts from the output's confirmation.
  - A graph-authored path that an onchain step defines is generated for onchain execution, and one that an offchain step defines for offchain execution. Neither runs the other way, since each fixes the output count. An onchain path also fixes its miner fee, because it pins every amount; the step's **Path** section names the fee.
  - The operator cosigns an onchain transaction, but does not check its asset packet yet: asset support for onchain contracts is planned. Until then Studio reports a broken asset protocol rule on an onchain step as a warning, and its own balance rule still fails a step whose units do not add up. A unilateral exit stops the tracking of the assets it spends, for now, and its simulation says so.
- **Batches.** Boarding, renewal and offboarding all happen in a batch: the operator's commitment transaction swaps what each participant gives up for what they expect. A `Batch` step is one participant's registration in it, and its kind names what it does.
  - A Bitcoin UTXO among its inputs **boards**, and a virtual output joins the batch. An output is created as a virtual output in the new batch, which is a **renewal**, or as an onchain output that the commitment transaction pays. That is **offboarding**, also called a **collaborative exit**. One step can do several: an exit usually keeps its change virtual.
  - To exit collaboratively, select a contract and choose **Collaborative exit** under **Apply to selection** or at the end of **Spend…**. The step spends the contract through its first operator-enforced path that is no renewal path, and output 0 starts as an onchain output: choose its recipient. **Output k is created as** on any output of a batch step switches it between the two.
  - A batch input needs two things. Its path must pass in the registration proof, which shows the output can be spent. At finalization a virtual output that could still be unrolled needs a forfeit, the transaction that gives it to the operator once the commitment transaction confirms; an expired output still does, and a swept one does not. A Bitcoin UTXO or an unrolled output needs none, since the commitment transaction spends it. The operator signs a forfeit or a commitment input only for a proof in which the path passed. Each input of a batch step says which applies. Studio states this and builds neither transaction.
  - A wallet's own output takes a batch step without a contract: **Add boarding step** for a Bitcoin UTXO, **Collaborative exit** for a virtual output.
  - Only an Arkade transaction step defines a path. A graph-authored contract joins a batch through its renewal path, so a batch step that would define one is reported in **Problems**.
  - A batch needs the operator. What the inputs hold above the outputs is the batch fee, and the operator charges a fee for an onchain output. Each spent path runs in the registration proof, which lists the onchain outputs, so a renewal path refuses a batch that takes its output onchain.
  - A batch that boards sits on the Bitcoin lane and waits for the UTXO's confirmations; any other batch sits on the Arkade lane. An output on the other lane gets an entry of its own there, such as the onchain output a collaborative exit pays.
  - A Bitcoin UTXO boards from a wallet, or from a contract through its operator-enforced path: select an onchain contract and **Renewal** under **Apply to selection** reads **Boarding**. Boarding moves sats only, and an onchain output of a batch holds no assets: Arkade does not yet move assets between onchain and virtual outputs.
- **Expiry and renewal.** Every virtual output expires with its batch. A batch starts one, expiring one batch lifetime after the step confirms in the scenario. An Arkade transaction's outputs keep the earliest expiry among the outputs it spends, as the operator does. A contract's **Funding** section shows when it expires and whether that is `set`, `assumed` or `estimated`. An expired input fails an offchain spend, but a renewal can still recover it.
  - A path that reads the proof message is a renewal path. Its inspector says it runs only in a registration proof, the request that moves the output into a new batch, and when it reads `this.expiry` in a `checkTime`, how many seconds before expiry it opens. **Spend…** lists it as a renewal.
  - **Renewal** under **Apply to selection** adds a batch step that renews the selected contract, through its renewal path, or for an Explorer contract without one, through its first operator-enforced path. Output 0 starts as the contract's successor. A registration proof pairs output k with the step's input k, and its own input 0 carries the message, so a path reads its input as k + 1; a step whose input and output counts differ gets a warning.
  - A graph-authored contract gets a generated `renew` path when **Renewal path** under **Renewal** is set to **Anyone, near expiry**. It checks no signature: it opens the number of seconds set in **Opens this many seconds before expiry** before the batch expires, requires a proof that registers for a batch with no onchain output, keeps the script and assets, and lets the output come back smaller by at most **Most sats a renewal may take**. The path cannot tell the operator's fee from another output, so whoever renews can keep what the operator does not charge. With **Renewal path** set to **None**, **Renewal** says the contract has no renewal path and moves focus to that setting.
- **Timeline.** The **Timeline** drawer tab has a Bitcoin lane and an Arkade lane on a mock clock. **+1 block**, **+6 blocks**, **+144 blocks** and **+1 hour, no block** advance it, **Operator available** switches the operator on or off, and **Reset scenario** returns the scenario to its start: the clock, the steps run in it, sweeps and its settings. **Run in scenario** runs an offchain Arkade transaction. **Confirm in scenario** confirms an onchain Arkade transaction, a batch's commitment transaction or an exit transaction, **Start exit** publishes an output for its Bitcoin exit, and **Sweep in scenario** sweeps an expired batch; each of these three mines one mock block, as its label says. A step that fails a plan check or an asset protocol check, such as outputs above inputs, does not run or confirm, and the refusal names the check. Contract and Bitcoin Script results do not gate it, since their witnesses belong to a simulation and not to the plan. Each blocked item shows what it is **Waiting for**, where the wait **Counts from**, and which **Clock** governs it, and a gate that has passed stays listed as **Passed**. Every item is tagged `observed` (a snapshot you entered), `simulated` (this scenario's mock chain) or `estimated` (projected from the block interval).
  - The settings are **Confirmations before boarding (assumption)**, **Block interval in seconds (assumption)**, **Operator exit delay in seconds** and **Batch lifetime in seconds (operator setting)**, which defaults to 604672, the default of `arkd`'s `VTXO_TREE_EXPIRY`. Arkade's sources do not state how many confirmations boarding needs; the number is a Studio assumption. An entry below a setting's floor stays in the field with the reason, and the last valid value stays in use.
  - A funding input's item says whether it is available, spent and by which step, expired or swept. A step's inspector repeats the step's state in the scenario and what it waits for.
  - Each batch that still holds an unspent output has a **Batch expiry** item named after that output, and after the step that started the batch when one did, `upcoming` until it expires. Once it has, offchain spends of its outputs wait for a renewal, and the Bitcoin lane offers its **Sweep**. After a sweep, the batch's outputs can no longer exit unilaterally.
- **Examples.** The **Examples** menu loads one of these and selects its first step:
  - **Escrow + OrderBook**: two graph-authored contracts spent together in one transaction.
  - **Funded asset spend**: an Arkade virtual output funds a graph-authored spend with sats and an asset.
  - **Bitcoin funding and exit**: a Bitcoin UTXO boards, then is spent offchain or exits on Bitcoin.
  - **Collaborative exit**: a virtual output leaves through a batch: the commitment transaction pays an onchain output, and the change stays virtual.
  - **Onchain contract spend**: a contract in a Bitcoin UTXO, with an asset, is spent onchain: no boarding, a miner fee, no batch expiry.
  - **Asset lifecycle**: issue, reissue with a control asset, transfer and burn across four transactions.
  - **Mint authority**: a graph-authored contract issues, reissues and burns under its control asset.
  - **Expiry and renewal**: a vault nears its batch expiry, is renewed into a new batch, then spent.
  - **Packet counter**: a counter whose state travels in a transaction packet: 1, 2, 3.
- **Follow the value.** A step's **Balance** shows sats in and out, what is carried forward to contracts, paid to recipients, returned as change and paid as fee, and what sits in outputs with no planned recipient. Mark an output with **Change returned to the spender**. Studio assumes an offchain Arkade transaction step pays no fee. An onchain one pays its miner fee from what its inputs hold above its outputs.
- **Read the code.** The drawer tabs **Arkade source**, **Artifact JSON**, **Assembly** and **Graph IR** follow the selection, **Checks** lists the last simulation's rows, and **Problems** lists compiler and plan diagnostics. **Assembly** keeps the Arkade Script, one line per source statement, apart from each tapscript leaf.
- **Save and export.** The draft autosaves in this browser. While a field holds a value a graph file cannot store, such as an empty amount, the header says the draft is not saved and names the field, and the last valid draft stays. **Project** → **Save graph file** downloads `studio.json` and **Open graph file** restores it, and also opens a version 1 `graph.json` of Graph IR alone. **Export project…**, available once the current revision has compiled, lists the archive before **Download archive**: `studio.json`, `graph-ir.json`, generated `source/` with any Explorer file it imports, the `imported/` Explorer files, compiled `artifacts/` and `fixtures.json` with the funding, witnesses, packets and scenario clock.

### What the simulator is and is not

- Contract and Bitcoin Script results come from Studio's mock VM running the `asm` that `arkadec` compiled. Bitcoin locks run against a mock chain.
- Studio does not run the real Arkade VM. Its tests repeat the cases and failing opcodes of the compiler's end-to-end tests that do, for asset groups and their records, `this.tunnel`, `this.expiry`, the operator clock, proof fields, the packet counter and the generated supply paths. The generator's supply and renewal paths also run on the real VM in `tests/e2e/generated_supply_test.go`, and its onchain path in `tests/e2e/generated_onchain_test.go`. Both use the reviewed output of the Graph IR lowering rather than a Studio graph.
- Signatures are mock approvals: signed, missing or invalid. A contract's script identity is a stand-in for its Taproot output key.
- Pending constructor values are replaced by assumed stand-ins, listed under **Assumed values** in the result. A recipient without a key gets an assumed key in a simulation; a graph-authored path that pays it is not generated until the key is set.
- An opcode the mock VM does not implement is reported as an unsupported check, never as a pass, and the run fails.
- Nothing is signed or broadcast.
- A batch's registration proof is a mock. Its message has `type` `register`, the indexes of the step's onchain outputs, no cosigner keys, and is valid from the operator clock. No proof is signed, and no commitment, forfeit or connector transaction is built.
- A graph-authored contract has no path a collaborative exit can use: its generated renewal path keeps every output in the batch.
- A sweep in the scenario only marks the batch swept, which makes an exit of its outputs fail. No sweep transaction is built and no value moves.
- A step that ran in the scenario stays run when the plan changes afterwards, also when an edit moves it between Arkade and Bitcoin. **Reset scenario** clears the runs.
- Expiry is Unix time only; a block-height batch expiry is not modeled.
- The scenario's clock is a mock that starts in 2027 and does not follow real time. An observed output is placed on it by the time it had left, so a contract's own absolute times have to be set in scenario time.
- The operator can refuse to take an output into a new batch while its expiry is still far off (`arkd`'s `SETTLEMENT_MIN_EXPIRY_GAP`, off by default), and takes an unrolled output into a batch as a boarding input. Studio models neither: an unrolled input of a batch step says that the commitment transaction spends it, and the step is still read as a renewal.
- The asset protocol checks run on Arkade transaction steps only, not on a batch step.
- An onchain transaction has no fee market here: Studio checks only that the inputs cover the outputs. A generated onchain path fixes its fee when it is written, and no anchor is there to raise it later.
- A Bitcoin UTXO stores the height it was mined at, so a relative lock in seconds counts from that many block intervals before the tip.
- An output a snapshot reports as unrolled is onchain too. Studio still reads it as a virtual output that an offchain step cannot spend.
- The operator needs each onchain input's previous transaction to answer what a path reads from it. Studio assumes it is supplied.
- Asset support for onchain contracts is planned, so Studio cannot say yet how the operator will treat an onchain transaction that breaks an asset rule. Later steps read the amounts the plan states, also after a unilateral exit.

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

Every pull request gets a Workers Preview. Cloudflare posts its URL on the pull request. A preview starts with the compiler built for that pull request, labelled with the preview name. Production starts with the latest release.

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

## Deploy

Production and pull-request previews are the `compiler` Worker, built by [Workers Builds](https://developers.cloudflare.com/workers/ci-cd/builds/). Connect this repository with the root directory at the repository root, production branch `master`, and preview builds turned on.

| Setting | Value |
|---|---|
| Build command | `./playground/workers-build.sh` |
| Deploy command | `npx wrangler deploy` |
| Preview command | `npx wrangler preview` |
| Include paths | `playground/*`, `examples/*`, `src/*`, `npm/*`, `apps/studio/*`, `packages/compiler-ir/*`, `Cargo.toml`, `Cargo.lock`, `wrangler.jsonc`, `package.json` |

A push deploys when it changes the playground or something the build compiles into it: an example, the compiler, the npm package, or Studio and its Graph IR package. Other commits do not. `workers-build.sh` installs Rust and wasm-pack 0.15.1 on the first build. Workers Builds keeps the npm cache, so the toolchain and compiled dependencies stay in `~/.npm/arkade-rust` and the next build recompiles only what changed. Leave **Build cache** on. The script then builds the site and runs the playground tests. The Worker serves `playground/`, including generated `contracts.js`, `pkg/` and `studio/`. `playground/.assetsignore` keeps the build scripts and tests off the site.

Production is [arkade.run](https://arkade.run). Wrangler attaches that hostname as a custom domain and enables previews on it, so a preview is `<preview>.arkade.run`. The `workers.dev` hostname stays available: production is `compiler.<account>.workers.dev` and a preview is `<preview>-compiler.<account>.workers.dev`. The zone `arkade.run` has to be on the same Cloudflare account, with no existing CNAME on the apex.
