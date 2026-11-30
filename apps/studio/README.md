# Arkade Studio

Studio is the graph tab in the [Arkade Playground](../../docs/playground.md). It opens on the Escrow and OrderBook atomic fill with two inputs, a FilledEscrow successor, a payout, and a Bitcoin-enforced exit for each contract actor.

## Develop the Studio module

From the repository root with Node.js 22.12 or later:

```sh
npm --prefix packages/compiler-ir ci --include=dev
npm --prefix packages/compiler-ir run build
npm --prefix apps/studio ci --include=dev
npm --prefix apps/studio run dev
```

The dev server previews the module by itself. To run Studio in the Playground with the shared compiler controls and source editor, run `./playground/build.sh` and `./playground/serve.sh` from the repository root.

## Walk through the demo

1. Select **fill** to inspect the ordered inputs, witness arguments, asset amounts, and successor bindings. Use the palette or draw from an actor's right port to a transition, then from the transition to an actor or a destination.
2. Change **Output 0 satoshis** from `4000` to `4001`. The graph highlights the affected path and participants, and the **Diagnostics** tab explains the imbalance. Restore `4000` to compile the latest graph.
3. Open **Arkade source** and **Artifact JSON** to inspect the same contract in both forms. **Export project** downloads the graph, generated sources, and official JSON artifacts as a ZIP.
4. Click **Simulate path**, then **Run simulation**. Change **Input 0 preimage** to `feed` to see the hashlock fail. Select **Order refund** to simulate its Bitcoin exit and try a confirmation age below its CSV delay.

Studio runs the selected Playground compiler in a worker. In the Playground, **Open in source editor** opens the generated files in the Explorer. Source and artifact views follow the current revision. Graph edits are stored in this browser, and **Import graph** accepts a Graph IR JSON file.

The demo models zero-fee transfers of existing assets, including peer and successor checks. Simulation evaluates the supported graph rules with mock outpoints, constructor state, signatures, and protocol outputs. It hashes the entered preimage with Web Crypto. It does not execute Arkade Script bytecode or verify real signatures. The example asset IDs and keys are for demonstration.

## Verify

```sh
npm --prefix apps/studio exec -- playwright install chromium
npm --prefix apps/studio run build
npm --prefix apps/studio run test:e2e
./playground/build.sh
npm --prefix apps/studio run test:playground
```

Chromium checks compilation, editing and simulation in Studio. The Playground test checks both modes on one page, shared compiler settings, and generated source handoff to Monaco.
