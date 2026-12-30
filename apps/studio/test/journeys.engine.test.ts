import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { compile } from "@arkade-os/compiler";
import { GraphIRSchema, lowerGraphToArk } from "@arkade-os/compiler-ir";
import { hex, ripemd160, sha256, utf8 } from "../src/engine/bytes.ts";
import { checkAssets } from "../src/engine/assets.ts";
import { examples } from "../src/engine/examples.ts";
import { inspectArtifact, outputRules } from "../src/engine/inspect.ts";
import {
  addFunding, addGraphContract, addRecipient, addSourceContract, addStep, addSuccessor, addWalletBatch, batchFlows, cardOf, clearHashlock, confirmationOf, defaultBatchLifetime, definitionKey, deriveGraph, emptyDoc,
  expiryOf, finalizationNote, finalizationOf, fromGraph, fundingIssues, isOnchain, onchainStep, parseDoc, producerOf, removeItem, setFundingKind,
  type StudioDoc,
} from "../src/engine/plan.ts";
import { advanceBlocks, timelineOf } from "../src/engine/timeline.ts";
import { carriesPackets, routeOf } from "../src/engine/routes.ts";
import { assetBindingIssues, missingPackets, proofMessage, simulateStep, World, type Check, type Definition, type Definitions } from "../src/engine/simulate.ts";
import { readSnapshot } from "../src/engine/snapshot.ts";

const repo = new URL("../../../", import.meta.url);
const source = (path: string) => readFileSync(new URL(path, repo), "utf8");
// These tests load the published compiler, which can trail the tree: the tree's examples pin the version it will release next.
// A pragma only gates the compiler version, so it is blanked, which keeps line numbers. Drop this once the dependency is the tree's version.
const unpinned = (text: string) => text.replace(/^pragma arkade .*;/m, "");
const explorer: Record<string, string> = {
  "single_sig/single_sig.ark": unpinned(source("examples/single_sig/single_sig.ark")),
  "htlc/htlc.ark": unpinned(source("examples/htlc/htlc.ark")),
  "escrow/escrow.ark": unpinned(source("examples/escrow/escrow.ark")),
  "controlled_mint/controlled_mint.ark": unpinned(source("examples/controlled_mint/controlled_mint.ark")),
  "studio/counter.ark": source("tests/e2e/contracts/counter.ark"),
  "studio/counter_rules.ark": source("tests/e2e/contracts/counter_rules.ark"),
  "studio/renewable_vault.ark": source("apps/studio/examples/renewable_vault.ark"),
};
const sample = () => GraphIRSchema.parse(JSON.parse(source("packages/compiler-ir/examples/escrow-orderbook.json")));

async function compiled(entry: string, files: Record<string, string>): Promise<Definition> {
  const { artifact, debug, diagnostics } = await compile({ entry, files }, { optimize: true, debug: true });
  assert.ok(artifact, `${entry}: ${diagnostics.map(({ message }) => message).join("\n")}`);
  return { artifact: artifact!, debug, paths: inspectArtifact(artifact!, debug), entry };
}

// Mirrors the workspace: Explorer contracts compile first, then the graph that may construct them.
async function workspaceFor(doc: StudioDoc) {
  const byKey = new Map<string, Definition>();
  for (const { definition } of doc.cards) {
    if (definition.kind === "source" && !byKey.has(definitionKey(definition))) byKey.set(definitionKey(definition), await compiled(definition.entry, explorer));
  }
  const imported = (entry: string) => {
    const artifact = byKey.get(`source:${entry}`)?.artifact;
    return artifact && { name: artifact.contractName, parameters: artifact.constructorInputs };
  };
  const derived = deriveGraph(doc, imported);
  const files: Record<string, string> = {};
  if (derived.graph) {
    const project = lowerGraphToArk(derived.graph);
    for (const file of project.imports) Object.assign(files, byKey.get(`source:${file}`)?.artifact.source?.files);
    Object.assign(files, project.files);
    for (const actor of derived.graph.actors) byKey.set(`graph:${actor.id}`, await compiled(`${actor.name}.ark`, files));
  }
  const definitions: Definitions = (card) => byKey.get(definitionKey(card.definition));
  return { definitions, imported, files, ...derived };
}

const definitionsFor = async (doc: StudioDoc) => (await workspaceFor(doc)).definitions;

const failed = (checks: Check[]) => checks.filter(({ status }) => status === "fail" || status === "unsupported");
const example = (id: string) => examples.find((entry) => entry.id === id)!.build("studio");
const stepOf = (doc: StudioDoc, id: string) => doc.steps.find((step) => step.id === id)!;

// Fixtures written by the build before expiry, snapshots and supply changes existed. UPDATE_GOLDEN is not offered here:
// a saved document that stops opening is the regression.
const fixtures = new URL("./fixtures/", import.meta.url);
const saved = (id: string) => parseDoc(JSON.parse(readFileSync(new URL(`saved/${id}.json`, fixtures), "utf8")));

test("documents saved by an earlier build still open, and their generated source is unchanged", () => {
  for (const file of readdirSync(new URL("saved/", fixtures))) {
    const doc = saved(file.replace(/\.json$/, ""));
    assert.deepEqual(parseDoc(JSON.parse(JSON.stringify(doc))), doc, file);
  }
  const reviewed = new URL("funded-asset/", fixtures);
  const lowered = lowerGraphToArk(deriveGraph(saved("funded-asset")).graph!).files;
  assert.deepEqual(Object.fromEntries(readdirSync(reviewed).map((name) => [name, readFileSync(new URL(name, reviewed), "utf8").replaceAll("\r\n", "\n")])), lowered);
});

test("a version 1 graph lowers to the same source after a round trip through the plan", () => {
  const derived = deriveGraph(fromGraph(sample()));
  assert.deepEqual(derived.issues, []);
  assert.deepEqual(lowerGraphToArk(derived.graph!).files, lowerGraphToArk(sample()).files);
});

test("path inspection names what fixes each Escrow output and which paths stay open", async () => {
  const escrow = await compiled("escrow/escrow.ark", explorer);
  const complete = escrow.paths.find(({ name }) => name === "complete")!;
  const rules = outputRules(complete, 0);
  assert.deepEqual(rules.get(0)!.map(({ rule }) => [rule.subject, rule.script?.kind === "parameter" ? rule.script.name : rule.script?.kind]),
    [["value", undefined], ["script", "partyBScript"]]);
  assert.equal(rules.get(1)!.some(({ rule }) => rule.script?.kind === "parameter" && rule.script.name === "partyAScript"), true);
  assert.equal(rules.get(0)![1].statement.message, "output 0 not party B");
  assert.deepEqual([rules.get(0)![1].statement.when, rules.get(1)![0].statement.when], [undefined, "surplus > DUST"]);
  assert.deepEqual(escrow.paths.find(({ name }) => name === "cancel")!.timeGates, ["<timeoutAt>"]);
  const exit = escrow.paths.find(({ name }) => name === "unilateral")!;
  assert.deepEqual([exit.enforcement, exit.exit, exit.leaves[0].signers], ["bitcoin", true, ["<partyAPk>", "<partyBPk>"]]);

  const single = await compiled("single_sig/single_sig.ark", explorer);
  assert.equal(single.paths.find(({ name }) => name === "spend")!.outputs, "open");
});

test("a rule names the if or else it sits under, and a compiler-made branch names none", async () => {
  const folder = new URL("examples/option/", repo);
  const files = Object.fromEntries(readdirSync(folder).filter((name) => name.endsWith(".ark")).map((name) => [name, unpinned(readFileSync(new URL(name, folder), "utf8"))]));
  const settle = (await compiled("option_vault.ark", files)).paths.find(({ name }) => name === "settle")!;
  const when = (text: string) => settle.statements.filter((statement) => statement.text.includes(text)).map((statement) => statement.when);
  assert.deepEqual(when("writer short"), ["ph <= DUST", "not (writerAmt <= DUST)"]);
  assert.deepEqual(when("writerAmt <= DUST")[0], "not (ph <= DUST)");
  // An early return makes the compiler wrap what follows in a branch of its own, which is no source condition.
  assert.deepEqual([...new Set(when("a <= c && c <= b"))], [undefined]);
});

test("an open output is planned, and an HTLC claim fixes its successor's key", async () => {
  const doc = emptyDoc();
  const single = addSourceContract(doc, "single_sig/single_sig.ark", {});
  const preimage = utf8("secret");
  const htlc = addSourceContract(doc, "htlc/htlc.ark", { preimageHash: hex(ripemd160(sha256(preimage))) });
  const spend = addStep(doc, single, "spend", "arkade", [{}]);
  stepOf(doc, spend).outputs[0].target = { kind: "card", id: htlc };
  const claim = addStep(doc, htlc, "claim", "arkade", [{}]);
  const unproven = failed(simulateStep(doc, claim, await definitionsFor(doc))!.checks);
  assert.deepEqual(unproven.map(({ layer, label }) => [layer, label]), [["bitcoin", "Input 0 · HTLC.claim: tapscript leaf claim"]]);
  stepOf(doc, claim).inputs[0].witness.preimage = hex(preimage);
  const definitions = await definitionsFor(doc);
  const pathOf = (id: string) => (input: StudioDoc["steps"][number]["inputs"][number]) =>
    definitions(cardOf(doc, input.from.id)!)!.paths.find(({ name }) => name === (input.path ?? id));

  assert.equal(routeOf(doc, stepOf(doc, spend), 0, pathOf(spend)).status, "planned");
  assert.equal(routeOf(doc, stepOf(doc, claim), 0, pathOf(claim)).status, "enforced");
  assert.deepEqual(failed(simulateStep(doc, spend, definitions)!.checks), []);
  assert.deepEqual(failed(simulateStep(doc, claim, definitions)!.checks), []);

  const receiver = addSourceContract(doc, "single_sig/single_sig.ark", {});
  stepOf(doc, claim).outputs[0].target = { kind: "card", id: receiver };
  const routed = simulateStep(doc, claim, definitions)!;
  assert.deepEqual(failed(routed.checks), []);
  const next = addStep(doc, receiver, "spend", "arkade", [{}]);
  assert.deepEqual(failed(simulateStep(doc, next, definitions)!.checks).map(({ label }) => label), ["Output 0: no recipient"]);
  doc.recipients.push({ id: "payee", label: "Payee", outputKey: "" });
  stepOf(doc, next).outputs[0].target = { kind: "recipient", id: "payee" };
  assert.deepEqual(failed(simulateStep(doc, next, definitions)!.checks), []);

  stepOf(doc, claim).outputs[0].target = { kind: "card", id: htlc };
  const wrong = failed(simulateStep(doc, claim, definitions)!.checks).find(({ layer }) => layer === "contract")!;
  assert.match(wrong.label, /new SingleSig\(receiver\)/);
});

test("a chain of two graph-authored spends derives its paths from the steps and simulates", async () => {
  const doc = emptyDoc();
  const cards = [addGraphContract(doc), addGraphContract(doc), addGraphContract(doc)];
  const steps = [0, 1].map((index) => {
    const step = addStep(doc, cards[index], undefined, "arkade", [{}]);
    assert.equal(deriveGraph(doc).issues.at(-1)?.code, "unresolved-output");
    stepOf(doc, step).outputs[0].target = { kind: "card", id: cards[index + 1] };
    return step;
  });
  assert.deepEqual(deriveGraph(doc).issues, []);
  const definitions = await definitionsFor(doc);
  for (const step of steps) {
    assert.deepEqual(failed(simulateStep(doc, step, definitions)!.checks), [], step);
    // A BTC-only generated path tests `tx.packet.has(0)`; that is not a required packet.
    assert.deepEqual(missingPackets(doc, stepOf(doc, step), new World(doc, definitions)), []);
  }
  assert.equal(definitions(cardOf(doc, cards[1])!)!.paths.map(({ name }) => name).join(), "spend2,unilateralExit");
});

test("a graph-authored path shares its transaction with a wallet input and an imported contract", async () => {
  const doc = emptyDoc();
  const [vault, next] = [addGraphContract(doc), addGraphContract(doc)];
  const wallet = addFunding(doc, "arkade");
  const single = addSourceContract(doc, "single_sig/single_sig.ark", {});
  const step = addStep(doc, vault, undefined, "arkade", [{}]);
  const target = stepOf(doc, step);
  target.inputs.push({ from: { kind: "funding", id: wallet }, witness: {} }, { from: { kind: "card", id: single }, path: "spend", witness: {} });
  const total = [10_000n, BigInt(doc.funding[0].sats), 10_000n].reduce((sum, sats) => sum + sats);
  Object.assign(target.outputs[0], { target: { kind: "card", id: next }, sats: String(total) });

  const { graph, issues } = deriveGraph(doc);
  assert.deepEqual(issues, []);
  assert.deepEqual(graph!.transitions[0].inputs.map((slot) => ("actor" in slot ? "actor" : slot.external)), ["actor", wallet, single]);
  const definitions = await definitionsFor(doc);
  assert.deepEqual(failed(simulateStep(doc, step, definitions)!.checks), []);

  // The generated path binds the wallet input's amount, so a different one fails the statement that reads it.
  const short = structuredClone(doc);
  short.funding[0].sats = String(BigInt(doc.funding[0].sats) - 1n);
  const stopped = failed(simulateStep(short, step, definitions)!.checks).find(({ layer, first }) => layer === "contract" && first)!;
  assert.equal(stopped.label, `require(tx.inputs[1].value == ${doc.funding[0].sats});`);

  // A version 1 file with an external input opens with that input as funding.
  assert.deepEqual(fromGraph(graph!).steps[0].inputs.map(({ from }) => from.kind), ["card", "funding", "funding"]);
});

test("a graph-authored path constructs an imported contract from that contract's own values", async () => {
  const doc = emptyDoc();
  const vault = addGraphContract(doc);
  const keys = ["79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"];
  const htlc = addSourceContract(doc, "htlc/htlc.ark", { sender: keys[0], receiver: keys[1], preimageHash: "11".repeat(20), refundTime: "1800000000" });
  const step = addStep(doc, vault, undefined, "arkade", [{}]);
  stepOf(doc, step).outputs[0].target = { kind: "card", id: htlc };

  const { definitions, imported, files, issues } = await workspaceFor(doc);
  assert.deepEqual(issues, []);
  assert.match(files["Vault1.ark"], new RegExp(`tx\\.outputs\\[0\\]\\.script == new HTLC\\(0x${keys[0]}, 0x${keys[1]}, 0x${"11".repeat(20)}, 1800000000\\)`));
  assert.deepEqual(Object.keys(files).sort(), ["Vault1.ark", "htlc/htlc.ark", "single_sig/single_sig.ark"]);
  assert.deepEqual(failed(simulateStep(doc, step, definitions)!.checks), []);

  // Another contract in that output is not the one the path constructs.
  const swapped = structuredClone(doc);
  const other = addSourceContract(swapped, "single_sig/single_sig.ark", { user: keys[1] });
  stepOf(swapped, step).outputs[0].target = { kind: "card", id: other };
  const stopped = failed(simulateStep(swapped, step, definitions)!.checks).find(({ layer, first }) => layer === "contract" && first)!;
  assert.match(stopped.label, /tx\.outputs\[0\]\.script == new HTLC\(/);

  // A constructor value neither set nor shared with the spent contract leaves nothing to generate.
  delete cardOf(doc, htlc)!.bindings.receiver;
  assert.match(deriveGraph(doc, imported).issues[0].message, /constructs HTLC, and the generated path must fix its script\. Set receiver on that contract/);
  assert.match(deriveGraph(doc).issues[0].message, /constructs htlc\/htlc\.ark, which has not compiled\./);
});

test("a graph-authored contract issues, reissues and burns under its control asset", async () => {
  const doc = example("mint-authority");
  const { definitions, graph, issues } = await workspaceFor(doc);
  assert.deepEqual(issues, []);
  assert.deepEqual(graph!.transitions.map((edge) => [edge.id, edge.supply, edge.issues]), [
    ["mint", undefined, [{ id: "badge", control: "ctrl" }]],
    ["reissue", [{ asset: "points", kind: "reissue", amount: "500" }], undefined],
    ["burn", [{ asset: "points", kind: "burn", amount: "300" }], undefined],
  ]);
  const reports = Object.fromEntries(doc.steps.map(({ id }) => [id, simulateStep(doc, id, definitions)!]));
  for (const [id, report] of Object.entries(reports)) assert.deepEqual(failed(report.checks), [], id);
  // A read names an asset by its txid in display byte order, as the inspector shows it.
  const points = doc.assets.find(({ id }) => id === "points")!.origin as { txid: string; gidx: number };
  assert.equal(reports.reissue.checks.flatMap(({ reads }) => reads ?? []).some(({ what }) => what.includes(`.assets.lookup(${points.txid.slice(0, 8)}…:${points.gidx})`)), true);
  // A reissue needs a control asset: CTRL has none, POINTS has CTRL.
  const fixed = structuredClone(doc);
  stepOf(fixed, "mint").ops.push({ asset: "ctrl", kind: "reissue", amount: "1" }, { asset: "points", kind: "reissue", amount: "1" });
  assert.deepEqual(checkAssets(fixed, stepOf(fixed, "mint")).filter(({ code }) => code === "fixed-supply").map(({ message }) => message),
    ["mint: CTRL has no control asset, so its supply is fixed and it cannot be reissued."]);
  // Studio passes the issued group's packet position to the generated path.
  assert.equal(reports.mint.checks.find(({ label }) => label === "require(studioIssue0.isFresh);")?.status, "pass");
  assert.deepEqual(reports.mint.flows.map(({ label, fresh }) => [label, fresh]), [["CTRL", false], ["POINTS", false], ["BADGE", true]]);

  const stoppedAt = (id: string, change: (step: StudioDoc["steps"][number]) => void) => {
    const changed = structuredClone(doc);
    change(stepOf(changed, id));
    return failed(simulateStep(changed, id, definitions)!.checks).find(({ layer, first }) => layer === "contract" && first)!.label;
  };
  assert.equal(stoppedAt("mint", (step) => { step.ops[0].amount = "20"; step.outputs[1].assets[0].amount = "20"; }),
    "require(tx.outputs[1].assets.lookup(studioIssue0.assetId) == 21);");
  assert.match(stoppedAt("burn", (step) => { step.ops[0].amount = "301"; step.outputs[0].assets[1].amount = "699"; }),
    /^require\(tx\.outputs\[0\]\.assets\.lookup\(AssetId \{ txid: 0x1032547698badcfe.*\}\) == 700\);$/);
  assert.match(stoppedAt("reissue", (step) => { step.ops[0].amount = "501"; step.outputs[1].assets[0].amount = "501"; }),
    /^require\(tx\.outputs\[1\]\.assets\.lookup\(AssetId \{ txid: 0x1032547698badcfe.*\}\) == 500\);$/);

  // A Graph IR file with an issue opens with the asset and its operation.
  const opened = fromGraph(graph!);
  assert.deepEqual([opened.steps[0].ops, opened.assets.find(({ id }) => id === "badge")], [
    [{ asset: "badge", kind: "issue", amount: "21" }], { id: "badge", label: "badge", origin: { kind: "issued", step: "mint" }, control: "ctrl" },
  ]);
  assert.deepEqual(opened.steps[1].ops, [{ asset: "points", kind: "reissue", amount: "500" }]);

  // Nor can the issuing step hand its new asset to a graph-authored contract, whose paths could never spend it.
  const kept = structuredClone(doc);
  stepOf(kept, "mint").outputs[0].assets.push({ asset: "badge", amount: "1" });
  assert.deepEqual(deriveGraph(kept).issues.filter(({ ids }) => ids[0] === "mint").map(({ code }) => code), ["issued-to-graph"]);

  // An asset issued on the graph has no ID a later generated path could name: not the step that holds it, nor the one that spends it.
  const later = structuredClone(doc);
  stepOf(later, "reissue").outputs[0].assets.push({ asset: "badge", amount: "1" });
  assert.deepEqual(deriveGraph(later).issues.map(({ code, ids }) => [code, ids]), [["draft-asset", ["reissue"]], ["draft-asset", ["burn"]]]);
});

test("the atomic fill passes with pending values and names the failing assertion", async () => {
  const doc = fromGraph(sample());
  const definitions = await definitionsFor(doc);
  const report = simulateStep(doc, "atomic-fill", definitions)!;
  assert.deepEqual(failed(report.checks), []);
  assert.equal(report.checks.filter(({ layer, status }) => layer === "contract" && status === "pass").length > 40, true);
  assert.equal(report.assumptions.some(({ path }) => path === "maker"), true);
  assert.deepEqual(report.outputs.map(({ label }) => label), ["Output 0", "Output 1", "Output 2 · extension", "Output 3 · P2A anchor"]);

  stepOf(doc, "atomic-fill").inputs[0].witness.makerSig = "missing";
  const unsigned = failed(simulateStep(doc, "atomic-fill", definitions)!.checks);
  const first = unsigned.find((check) => check.first)!;
  assert.deepEqual([first.input, first.label], [0, "require(checkSig(makerSig, maker));"]);
  assert.equal(unsigned.some(({ layer, input }) => layer === "bitcoin" && input === 0), true);
  assert.equal(unsigned.some(({ input, layer }) => input === 1 && layer === "contract"), false);
  const rows = simulateStep(doc, "atomic-fill", definitions)!.checks.filter(({ layer, line }) => layer === "contract" && line !== undefined);
  const stop = rows.findIndex((check) => check.first);
  assert.deepEqual(rows.map(({ input, context }, at) => input === 0 && at > stop ? context : !context), rows.map(() => true));
});

test("less asset funding than the path expects fails the lookup that reads it", async () => {
  const doc = example("funded-asset");
  const definitions = await definitionsFor(doc);
  assert.deepEqual(failed(simulateStep(doc, "settle", definitions)!.checks), []);

  const short = structuredClone(doc);
  short.funding[0].assets[0].amount = "11";
  const checks = failed(simulateStep(short, "settle", definitions)!.checks);
  const assertion = checks.find(({ layer, first }) => layer === "contract" && first)!;
  assert.match(assertion.label, /tx\.inputs\[0\]\.assets\.lookup\(.*\) == 12/);
  assert.equal(assertion.reads!.at(-1)!.value, "11 units");
  assert.equal(checks.some(({ layer, label }) => layer === "plan" && /TOKEN/.test(label)), true);
});

test("the Bitcoin exit is blocked until the relative lock passes, and the operator gates the offchain spend", async () => {
  const doc = example("bitcoin-exit");
  const definitions = await definitionsFor(doc);
  const [spend, exit] = doc.steps.filter(({ scope }) => scope !== "batch");
  const card = spend.inputs[0].from.id;
  const lock = (target: StudioDoc) => simulateStep(target, exit.id, definitions)!.checks.find(({ layer }) => layer === "bitcoin")!;

  assert.deepEqual(failed(simulateStep(doc, spend.id, definitions)!.checks), []);
  assert.match(lock(doc).detail!, /not onchain yet/);

  doc.scenario.published[card] = { height: 101, time: doc.scenario.tipTime + 600 };
  Object.assign(doc.scenario, { height: 101, tipTime: doc.scenario.tipTime + 600 });
  assert.match(lock(doc).detail!, /relative lock not reached: 0 of 1024 s of median time past since confirmation at height 101/);
  Object.assign(doc.scenario, { height: 102, tipTime: doc.scenario.tipTime + 600 });
  assert.equal(lock(doc).status, "fail");
  Object.assign(doc.scenario, { height: 103, tipTime: doc.scenario.tipTime + 600 });
  assert.equal(lock(doc).status, "pass");

  doc.scenario.operatorAvailable = false;
  const blocked = failed(simulateStep(doc, spend.id, definitions)!.checks);
  assert.equal(blocked.some(({ detail }) => /operator is unavailable/.test(detail ?? "")), true);
  assert.equal(lock(doc).status, "pass");
});

test("boarding and exit steps cannot create asset units, and only an offchain step reports a loss", () => {
  const doc = example("bitcoin-exit");
  doc.assets.push({ id: "token", label: "TOKEN", origin: { kind: "external", txid: "ab".repeat(32), gidx: 0 } });
  const [boarding, pay, exit] = doc.steps;
  boarding.outputs[0].assets = [{ asset: "token", amount: "5" }];
  const codes = (step: StudioDoc["steps"][number]) => checkAssets(doc, step).map(({ severity, code }) => `${severity} ${code}`);
  assert.deepEqual([codes(boarding), codes(pay), codes(exit)], [["error asset-imbalance"], ["error asset-loss"], []]);
});

test("a vault renews inside its window into a new batch, and an expired output can only be renewed", async () => {
  const doc = example("expiry-renewal");
  const definitions = await definitionsFor(doc);
  const [renew, spend] = doc.steps;
  const funding = { kind: "funding" as const, id: doc.funding[0].id };
  const stopsAt = (target: StudioDoc, id: string) => failed(simulateStep(target, id, definitions)!.checks).find(({ layer, first }) => layer === "contract" && first);
  const event = (target: StudioDoc, id: string) => timelineOf(target, new World(target, definitions)).find((entry) => entry.id === id)!;

  // Two days to expiry and a one-day window: the renewal path is closed.
  assert.deepEqual(expiryOf(doc, funding), { at: doc.scenario.now + 172_800, batch: funding.id, basis: "set" });
  assert.equal(stopsAt(doc, renew.id)!.label, 'require(checkTime(this.expiry - renewalWindow), "renewal window not open");');
  assert.equal(event(doc, renew.id).status, "blocked");
  assert.match(event(doc, renew.id).waits[0].what, /86400 s before the batch expiry$/);
  assert.equal(event(doc, `expiry:${funding.id}`).status, "upcoming");

  // A day later it is open. The path runs as input 1 of a proof and pairs with output 0.
  advanceBlocks(doc.scenario, 144);
  const report = simulateStep(doc, renew.id, definitions)!;
  assert.deepEqual(failed(report.checks), []);
  assert.equal(report.checks.find(({ label }) => label.startsWith("require(this.tunnel("))!.reads!.at(-1)!.value, "output 0 against input 1");
  assert.equal(event(doc, renew.id).status, "ready");

  const change = (edit: (target: StudioDoc) => void) => { const next = structuredClone(doc); edit(next); return stopsAt(next, renew.id)!; };
  assert.match(change((target) => { target.steps[0].outputs[0].sats = "19499"; }).label, /"fee above the bound"\);$/);
  const elsewhere = change((target) => { target.steps[0].outputs[0].target = { kind: "recipient", id: addRecipient(target) }; });
  assert.deepEqual([elsewhere.label.endsWith('"output does not continue this vault");'), elsewhere.detail!.includes("selected output does not preserve source script")], [true, true]);

  // Confirming it starts a batch: the output expires one lifetime after the confirmation, and the later spend keeps that expiry.
  advanceBlocks(doc.scenario, 1);
  doc.scenario.executed[renew.id] = { height: doc.scenario.height, time: doc.scenario.now };
  const renewed = { kind: "card" as const, id: renew.outputs[0].target!.id };
  assert.deepEqual(expiryOf(doc, renewed), { at: doc.scenario.now + defaultBatchLifetime, batch: renew.id, basis: "set" });
  assert.deepEqual(failed(simulateStep(doc, spend.id, definitions)!.checks), []);

  // Left alone the output expires: the operator rejects an offchain spend, still accepts a renewal, and can sweep the batch.
  const late = example("expiry-renewal");
  advanceBlocks(late.scenario, 300);
  const direct = addStep(late, late.cards[0].id, "spend", "arkade", [{}]);
  stepOf(late, direct).outputs[0].target = { kind: "recipient", id: late.recipients[0].id };
  assert.deepEqual(failed(simulateStep(late, direct, definitions)!.checks).map(({ label }) => label), ["Input 0: expired"]);
  assert.match(event(late, direct).waits[0].what, /^a renewal: this input's batch has expired$/);
  assert.deepEqual(failed(simulateStep(late, late.steps[0].id, definitions)!.checks), []);
  assert.deepEqual([event(late, `expiry:${funding.id}`).status, event(late, `sweep:${funding.id}`).action?.kind], ["done", "sweep"]);

  // An output is expired once the clock is past its expiry, not at it.
  const edge = example("expiry-renewal");
  edge.scenario.now = edge.funding[0].expiresAt!;
  assert.equal(event(edge, `expiry:${funding.id}`).status, "upcoming");
  edge.scenario.now += 1;
  assert.equal(event(edge, `expiry:${funding.id}`).status, "done");

  // Onchain there is no batch, so a path that reads this.expiry stops at that read.
  const onchain = example("expiry-renewal");
  onchain.funding[0].kind = "bitcoin";
  const reads = addStep(onchain, onchain.cards[0].id, "renew", "arkade", [{}]);
  assert.match(stopsAt(onchain, reads)!.detail!, /at OP_PUSHEXPIRY · OP_PUSHEXPIRY expiry not set$/);

  // An Arkade transaction's outputs keep the earliest expiry among what it spends.
  const mixed = emptyDoc();
  const cards = [100_000, 50_000].map((ahead) => {
    const id = addSourceContract(mixed, "single_sig/single_sig.ark", {});
    cardOf(mixed, id)!.funding = addFunding(mixed, "arkade");
    mixed.funding.at(-1)!.expiresAt = mixed.scenario.now + ahead;
    return id;
  });
  const joined = addStep(mixed, cards[0], "spend", "arkade", [{}]);
  stepOf(mixed, joined).inputs.push({ from: { kind: "card", id: cards[1] }, path: "spend", witness: {} });
  const merged = addSourceContract(mixed, "single_sig/single_sig.ark", {});
  stepOf(mixed, joined).outputs[0].target = { kind: "card", id: merged };
  assert.deepEqual(expiryOf(mixed, { kind: "card", id: merged }), { at: mixed.scenario.now + 50_000, batch: mixed.funding[1].id, basis: "set" });
});

test("a graph-authored contract that opts in gets a renewal path anyone can use near expiry", async () => {
  const doc = emptyDoc();
  const vault = addGraphContract(doc);
  doc.definitions[0].renewal = { window: 7200, maxFee: "100" };
  cardOf(doc, vault)!.funding = addFunding(doc, "arkade");
  doc.funding[0].expiresAt = doc.scenario.now + 3600;
  const renew = addStep(doc, vault, "renew", "batch", [{ sats: "9900" }]);
  stepOf(doc, renew).outputs[0].target = { kind: "card", id: addSuccessor(doc, vault) };

  const { definitions, files, graph, issues } = await workspaceFor(doc);
  assert.deepEqual([issues, graph!.transitions], [[], []]);
  assert.match(files["Vault1.ark"], /\/\/ Graph renewal: contract-1\n.*\n\s+function renew\(\) \{/);
  assert.deepEqual(failed(simulateStep(doc, renew, definitions)!.checks), []);
  stepOf(doc, renew).outputs[0].sats = "9899";
  assert.equal(failed(simulateStep(doc, renew, definitions)!.checks).find(({ layer, first }) => layer === "contract" && first)!.label,
    "require(tx.outputs[this.activeInputIndex - 1].value + 100 >= tx.input.current.value);");
});

test("a pasted output is read as the indexer, the SDK or Esplora writes it, and anything else is refused", () => {
  const observed = new Date("2026-12-01T10:00:00Z");
  const [seen, clock] = [observed.getTime() / 1000, { height: 100, now: 1_800_000_000 }];
  const [a, b] = ["ab".repeat(32), "cd".repeat(32)];
  const read = (value: unknown, known: StudioDoc["assets"] = []) => readSnapshot(JSON.stringify(value), known, clock, observed);
  // Six days left when observed. The mock clock starts in 2027, so the output keeps the time it had left instead of reading as expired.
  const indexer = {
    outpoint: { txid: a, vout: 0 }, createdAt: "1767225600", expiresAt: String(seen + 518_400), amount: "50000", script: `5120${b}`,
    isPreconfirmed: true, isSwept: false, isUnrolled: false, isSpent: false, spentBy: "", commitmentTxids: [], settledBy: "", arkTxid: "",
    assets: [{ assetId: `${b}0300`, amount: "7" }], depth: 1,
  };
  assert.deepEqual(read({ vtxos: [indexer, indexer], page: { current: 0, next: 0, total: 1 } }), {
    format: "the operator's indexer",
    remarks: ["The first of 2 outputs was read.", "Its batch expires 2026-12-07 10:00 UTC, 518400 s after it was observed. The scenario keeps its own clock, where that is 2027-01-21 08:00 UTC."],
    assets: [{ id: "asset-1", label: "ASSET1", origin: { kind: "external", txid: b, gidx: 3 } }],
    funding: {
      kind: "arkade", origin: "snapshot", sats: "50000", assets: [{ asset: "asset-1", amount: "7" }], expiresAt: clock.now + 518_400,
      note: `${a}:0, observed 2026-12-01T10:00Z, expiring 2026-12-07 10:00 UTC`, outpoint: `${a}:0`,
    },
  });
  // An asset the plan already has keeps its entry. A flagged output keeps the first state the operator would check.
  const known: StudioDoc["assets"] = [{ id: "token", label: "TOKEN", origin: { kind: "external", txid: b.toUpperCase(), gidx: 3 } }];
  const spent = read({ ...indexer, isSpent: true, isSwept: true, expiresAt: "144" }, known);
  assert.deepEqual([spent.assets, spent.funding.assets, spent.funding.expiresAt, spent.funding.state], [[], [{ asset: "token", amount: "7" }], undefined, "spent"]);
  assert.deepEqual(spent.remarks, ["Its expiry is block height 144, which Studio does not model, so its expiry is assumed.", "The source reports this output as spent: nothing can spend it again."]);
  const swept = read({ ...indexer, isSwept: true, expiresAt: String(seen - 3600) }).funding;
  assert.deepEqual([swept.state, swept.expiresAt], ["swept", clock.now - 3600]);

  const coin = {
    txid: a, vout: 1, value: 20_000, status: { confirmed: false, isLeaf: false }, createdAt: "2026-01-01T00:00:00.000Z", script: `5120${b}`,
    isUnrolled: false, expiresAt: "2026-01-31T00:00:00.000Z",
  };
  assert.deepEqual(read(coin).funding, {
    kind: "arkade", origin: "snapshot", sats: "20000", assets: [], note: `${a}:1, observed 2026-12-01T10:00Z, expiring 2026-01-31 00:00 UTC`, expiresAt: clock.now + 1_769_817_600 - seen,
    outpoint: `${a}:1`,
  });
  assert.equal(read({ ...coin, isUnrolled: true }).funding.state, "unrolled");
  assert.deepEqual(read({ ...coin, assets: [{ assetId: `${b}0000`, amount: 5 }] }).funding.assets, [{ asset: "asset-1", amount: "5" }]);
  assert.equal(read({ ...coin, assets: [{ assetId: "token", amount: {} }] }).remarks.at(-1), "Its assets were not read: their amounts are not decimal strings or numbers.");

  const utxo = { txid: a, vout: 2, value: 100_000, status: { confirmed: true, block_height: 870_000, block_hash: b, block_time: 1_767_225_600 } };
  assert.deepEqual(read([utxo]).funding, {
    kind: "bitcoin", origin: "snapshot", sats: "100000", assets: [], confirmedAt: 100, note: `${a}:2, confirmed at Bitcoin height 870000, observed 2026-12-01T10:00Z`,
    outpoint: `${a}:2`,
  });
  assert.deepEqual(read(utxo).remarks, ["The mock chain keeps its own heights, so Studio places it at the scenario's tip, height 100."]);
  assert.deepEqual([read({ ...utxo, status: { confirmed: false } }).funding.confirmedAt, read({ ...utxo, status: { confirmed: false } }).remarks],
    [101, ["It is unconfirmed, so Studio mines it in the scenario's next block."]]);

  const refused = (value: unknown) => { try { read(value); } catch (error) { return (error as Error).message; } return "accepted"; };
  assert.throws(() => readSnapshot("vtxo ab:0", [], clock), /^Error: That is not JSON\./);
  const unread = "This is not an output Studio reads. It reads an indexer output (with outpoint), an SDK coin (with script) or an Esplora UTXO (with status).";
  assert.deepEqual([
    refused([]), refused("text"), refused({ ...indexer, outpoint: { txid: "ab", vout: 0 } }), refused({ ...indexer, amount: "-5" }),
    refused({ ...indexer, assets: [{ assetId: b, amount: "7" }] }), refused({ ...utxo, value: "100000" }), refused({ txid: a, vout: 0 }), refused({}),
    refused({ ...indexer, expiresAt: "9999999999999999" }),
  ], [
    "The list is empty.", "Expected one output object.", "outpoint.txid: expected a 64-character hex transaction ID", "amount: expected a whole number",
    "assets.0.assetId: expected a 68-character hex asset ID", "value: Invalid input: expected number, received string", unread, unread,
    "expiresAt: expected a Unix time in seconds",
  ]);
});

test("a snapshot's spent, swept or unrolled output limits what can spend it, and no transaction mixes an onchain input with a virtual one", async () => {
  const doc = example("expiry-renewal");
  const definitions = await definitionsFor(doc);
  const [renew, spend] = doc.steps;
  const vault = doc.cards[0].id;
  const direct = addStep(doc, vault, "spend", "arkade", [{}]);
  stepOf(doc, direct).outputs[0].target = { kind: "recipient", id: doc.recipients[0].id };
  const exit = addStep(doc, vault, "unilateral", "exit", [{}]);
  // A day in, the renewal window is open and nothing has expired.
  advanceBlocks(doc.scenario, 144);
  const observed = (state: StudioDoc["funding"][number]["state"]) => {
    const next = structuredClone(doc);
    next.funding[0].state = state;
    const verdict = (id: string) => simulateStep(next, id, definitions)!.checks.flatMap(({ status, label }) => (/: (spent|swept|unrolled)$/.test(label) ? [`${status} ${label.split(": ")[1]}`] : []));
    return { next, verdicts: [verdict(direct), verdict(renew.id), verdict(exit)], events: timelineOf(next, new World(next, definitions)) };
  };
  // arkd rejects a spent input everywhere, an unrolled one offchain, and a swept one offchain but not in a new batch.
  assert.deepEqual(observed(undefined).verdicts, [[], [], []]);
  assert.deepEqual(observed("spent").verdicts, [["fail spent"], ["fail spent"], ["fail spent"]]);
  assert.deepEqual(observed("swept").verdicts, [["fail swept"], [], ["fail swept"]]);
  assert.deepEqual(observed("unrolled").verdicts, [["fail unrolled"], ["warn unrolled"], []]);

  const find = (events: ReturnType<typeof timelineOf>, id: string) => events.find((entry) => entry.id === id)!;
  const funding = doc.funding[0].id;
  const swept = observed("swept").events;
  assert.match(find(swept, funding).detail, /^Swept, as its snapshot reports\. Only a renewal can recover it\.$/);
  assert.deepEqual([find(swept, `sweep:${funding}`).status, find(swept, renew.id).status], ["done", "ready"]);
  assert.equal(find(swept, direct).waits.some(({ what }) => what === "a renewal: the operator swept this input's batch"), true);
  const spent = observed("spent").events;
  assert.match(find(spent, funding).detail, /^Spent already, as its snapshot reports\./);
  assert.equal(find(spent, renew.id).waits.some(({ what }) => what === "nothing: its snapshot reports this input as spent"), true);

  // The funding row follows the scenario: available, then spent by the step that ran.
  assert.match(find(observed(undefined).events, funding).detail, /^Available now\. Its batch expires /);
  const ran = structuredClone(doc);
  ran.scenario.executed[renew.id] = { height: 245, time: ran.scenario.now };
  assert.equal(find(timelineOf(ran, new World(ran, definitions)), funding).detail, "Spent by renew at height 245.");
  // A step whose input another step has yet to create says so, since its simulation assumes that step ran.
  const waiting = (target: StudioDoc) => simulateStep(target, spend.id, definitions)!.checks.filter(({ label }) => label === "Input 0: not created yet").map(({ status, detail }) => [status, detail]);
  assert.deepEqual([waiting(doc), waiting(ran)], [[["warn", "renew creates this input and has not run in the scenario. This run assumes it has."]], []]);

  // A Bitcoin UTXO beside a virtual output is a plan error, a failing check and a wait.
  doc.funding.push({ id: "utxo", label: "Deposit", kind: "bitcoin", origin: "fixture", sats: "5000", assets: [], packets: [], confirmedAt: 100 });
  stepOf(doc, direct).inputs.push({ from: { kind: "funding", id: "utxo" }, witness: {} });
  const mixed = "It is an onchain output, and input 0 of this step is a virtual output. One Arkade transaction spends one kind: board it in a batch first, or spend it in a transaction of its own.";
  assert.deepEqual(fundingIssues(doc).map(({ code, ids, message }) => [code, ids, message]), [["funding-kind", [direct, "utxo"], `spend #2: input 1, Deposit: ${mixed}`]]);
  assert.deepEqual(failed(simulateStep(doc, direct, definitions)!.checks).filter(({ label }) => label === "Input 1: cannot be spent here").map(({ detail }) => detail), [mixed]);
  assert.equal(find(timelineOf(doc, new World(doc, definitions)), direct).waits.some(({ since }) => since === mixed), true);
  assert.equal(onchainStep(doc, stepOf(doc, direct)), false);
});

const owner = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
// A SingleSig held in a Bitcoin UTXO, with one step that spends it through `path`.
function onchainSingleSig(path: string, scope: StudioDoc["steps"][number]["scope"]) {
  const doc = emptyDoc();
  const card = addSourceContract(doc, "single_sig/single_sig.ark", { user: owner });
  cardOf(doc, card)!.funding = addFunding(doc, "bitcoin");
  doc.funding[0].sats = "50000";
  doc.recipients.push({ id: "payee", label: "Payee", outputKey: owner });
  const step = stepOf(doc, addStep(doc, card, path, scope, [{}]));
  step.outputs[0].target = { kind: "recipient", id: "payee" };
  return { doc, card, step };
}

test("a contract in a Bitcoin UTXO is spent onchain: the extension and no anchor, a miner fee, no expiry, and the Bitcoin lane", async () => {
  const { doc, step } = onchainSingleSig("spend", "arkade");
  doc.assets.push({ id: "token", label: "TOKEN", origin: { kind: "external", txid: "ab".repeat(32), gidx: 0 } });
  doc.funding[0].assets = [{ asset: "token", amount: "7" }];
  Object.assign(step.outputs[0], { sats: "49000", assets: [{ asset: "token", amount: "7" }] });
  const definitions = await definitionsFor(doc);
  const { from } = step.inputs[0];
  assert.deepEqual([isOnchain(doc, from), onchainStep(doc, step), expiryOf(doc, from), fundingIssues(doc)], [true, true, undefined, []]);

  const report = simulateStep(doc, step.id, definitions)!;
  assert.deepEqual(failed(report.checks), []);
  assert.deepEqual(report.outputs.map(({ label }) => label), ["Output 0", "Output 1 · extension"]);
  assert.equal(report.checks.find(({ label }) => label === "Sats balance")!.detail, "50000 in, 49000 out, fee 1000.");
  assert.deepEqual(report.packets.map(({ kind }) => kind), ["asset", "emulator"]);
  assert.match(report.checks.find(({ label }) => label === "Assets: not checked onchain yet")!.detail!, /asset support for onchain contracts is planned/);

  const events = timelineOf(doc, new World(doc, definitions));
  const event = events.find(({ id }) => id === step.id)!;
  assert.deepEqual([event.lane, event.status, event.action], ["bitcoin", "ready", { kind: "run", id: step.id, label: "Confirm in scenario (mines 1 block)", mines: true }]);
  assert.deepEqual(events.filter(({ id }) => /^(expiry|sweep):/.test(id)), []);
  doc.scenario.operatorAvailable = false;
  assert.equal(timelineOf(doc, new World(doc, definitions)).find(({ id }) => id === step.id)!.status, "blocked");

  doc.scenario.operatorAvailable = true;
  step.outputs[0].assets[0].amount = "8";
  const unbalanced = simulateStep(doc, step.id, definitions)!.checks;
  const verdicts = unbalanced.filter(({ layer }) => layer === "asset");
  assert.deepEqual([...new Set(verdicts.map(({ status }) => status))].sort(), ["pass", "warn"]);
  assert.match(verdicts.find(({ status }) => status === "warn")!.detail!, /The operator does not check this on an onchain transaction yet\.$/);
  assert.deepEqual(failed(unbalanced).map(({ layer, label }) => [layer, label.split(",")[0]]), [["plan", "1 unit(s) of TOKEN leave in outputs"]]);
});

test("a boarding takes a wallet's Bitcoin UTXO without assets, and a renewal takes a virtual output", () => {
  const doc = example("bitcoin-exit");
  const [boarding] = doc.steps;
  const reasons = (target: StudioDoc) => fundingIssues(target).map(({ ids, message }) => [ids[0], message.slice(message.indexOf(": ") + 2)]);
  assert.deepEqual(reasons(doc), []);
  doc.assets.push({ id: "token", label: "TOKEN", origin: { kind: "external", txid: "ab".repeat(32), gidx: 0 } });
  doc.funding[0].assets = [{ asset: "token", amount: "5" }];
  assert.deepEqual(reasons(doc), [[boarding.id, "input 0, Onchain deposit: It holds assets, and a boarding moves sats only: Arkade does not yet move assets between onchain and virtual outputs."]]);
  // A batch step has no fixed flow: once its input is a virtual output, the same step renews it.
  Object.assign(doc.funding[0], { kind: "arkade", assets: [] });
  assert.deepEqual(reasons(doc), []);

  const { doc: onchain, step } = onchainSingleSig("spend", "batch");
  assert.deepEqual([reasons(onchain), batchFlows(onchain, step)], [[], ["boarding"]]);
  onchain.funding[0].assets = [{ asset: "token", amount: "5" }];
  assert.match(reasons(onchain)[0][1], /^input 0: It holds assets, and a boarding moves sats only/);

  const named = emptyDoc();
  addFunding(named, "bitcoin");
  addFunding(named, "bitcoin");
  named.funding[1].label = "Savings";
  named.funding.forEach((funding) => setFundingKind(funding, "arkade"));
  assert.deepEqual(named.funding.map(({ label, kind }) => [label, kind]), [["Arkade virtual output", "arkade"], ["Savings", "arkade"]]);
});

test("a virtual output leaves in a collaborative exit: the proof lists its onchain output, the change stays virtual, and a renewal path refuses it", async () => {
  const doc = example("collaborative-exit");
  const definitions = await definitionsFor(doc);
  const [step] = doc.steps;
  assert.deepEqual([batchFlows(doc, step), fundingIssues(doc), JSON.parse(proofMessage(doc, step)).onchain_output_indexes], [["renewal", "collaborative exit"], [], [0]]);
  const report = simulateStep(doc, step.id, definitions)!;
  assert.deepEqual(failed(report.checks), []);
  assert.equal(report.checks.find(({ label }) => label === "Sats balance")!.detail, "50000 in, 49500 out, fee 500.");

  // Paid to a contract, the onchain output is an onchain contract: in no batch, and confirmed with the commitment transaction.
  step.outputs[0].target = { kind: "card", id: addSourceContract(doc, "single_sig/single_sig.ark", { user: owner }) };
  const [paid, change] = step.outputs.map(({ target }) => ({ kind: "card" as const, id: target!.id }));
  assert.deepEqual([isOnchain(doc, paid), expiryOf(doc, paid), isOnchain(doc, change), expiryOf(doc, change)?.basis], [true, undefined, false, "estimated"]);
  const events = () => timelineOf(doc, new World(doc, definitions)).filter(({ id }) => id.startsWith(step.id));
  assert.deepEqual(events().map(({ lane, title, status }) => [lane, title, status]),
    [["arkade", "offboard: renewal and collaborative exit in a new batch", "ready"], ["bitcoin", "Onchain output paid by a collaborative exit", "blocked"]]);
  doc.scenario.operatorAvailable = false;
  assert.equal(events()[0].waits[0].what, "the operator's signature");
  doc.scenario.operatorAvailable = true;
  advanceBlocks(doc.scenario, 1);
  doc.scenario.executed[step.id] = { height: doc.scenario.height, time: doc.scenario.tipTime };
  assert.deepEqual([events().map(({ status }) => status), confirmationOf(doc, paid)], [["done", "done"], doc.scenario.executed[step.id]]);

  step.outputs[0].assets = [{ asset: "token", amount: "1" }];
  assert.match(fundingIssues(doc)[0].message, /^offboard: output 0: It leaves in a collaborative exit and holds assets\. Arkade does not yet move assets/);

  const lifecycle = example("asset-lifecycle");
  const issued = { kind: "card" as const, id: lifecycle.steps[0].outputs[0].target!.id };
  const expiry = expiryOf(lifecycle, issued);
  lifecycle.steps[0].outputs[0].onchain = true;
  assert.deepEqual([expiryOf(lifecycle, issued), isOnchain(lifecycle, issued)], [expiry, false]);

  const twice = example("collaborative-exit");
  twice.steps[0].outputs[1] = { ...twice.steps[0].outputs[0], sats: "19500" };
  const ids = timelineOf(twice, new World(twice, await definitionsFor(twice))).map(({ id }) => id);
  assert.equal(new Set(ids).size, ids.length, ids.join());

  const vault = example("expiry-renewal");
  advanceBlocks(vault.scenario, 144);
  vault.steps[0].outputs[0].onchain = true;
  const stop = failed(simulateStep(vault, vault.steps[0].id, await definitionsFor(vault))!.checks).find(({ layer, first }) => layer === "contract" && first)!;
  assert.match(stop.label, /"proof exits an output onchain"\);$/);
});

test("one batch boards a wallet's Bitcoin UTXO and renews a virtual output, and a draft an earlier build saved opens into it", async () => {
  const doc = example("expiry-renewal");
  const [renew] = doc.steps;
  doc.funding.push({ id: "utxo", label: "Deposit", kind: "bitcoin", origin: "fixture", sats: "5000", assets: [], packets: [], confirmedAt: doc.scenario.height });
  renew.inputs.push({ from: { kind: "funding", id: "utxo" }, witness: {} });
  renew.outputs.push({ sats: "5000", assets: [] });
  assert.deepEqual([batchFlows(doc, renew), fundingIssues(doc)], [["boarding", "renewal"], []]);
  const events = timelineOf(doc, new World(doc, await definitionsFor(doc)));
  const event = events.find(({ id }) => id === renew.id)!;
  assert.deepEqual([event.lane, event.title], ["bitcoin", "renew: boarding and renewal in a new batch"]);
  assert.equal([...event.waits, ...event.cleared].some(({ what }) => what === "1 confirmation(s) of the funding transaction (scenario assumption)"), true);
  assert.equal(events.find(({ id }) => id === `${renew.id}:${renew.outputs[0].target!.id}`)!.title, "Virtual output created in the new batch");

  const { doc: held, step: board } = onchainSingleSig("spend", "batch");
  const boarded = timelineOf(held, new World(held, await definitionsFor(held))).find(({ id }) => id === board.id)!;
  assert.deepEqual([failed(simulateStep(held, board.id, await definitionsFor(held))!.checks), boarded.lane, boarded.status, boarded.cleared.map(({ what }) => what)],
    [[], "bitcoin", "ready", ["1 confirmation(s) of the funding transaction (scenario assumption)"]]);

  held.scenario.confirmations = 0;
  held.funding[0].confirmedAt = held.scenario.height + 5;
  assert.deepEqual(timelineOf(held, new World(held, await definitionsFor(held))).find(({ id }) => id === board.id)!.waits.map(({ what }) => what), ["the funding transaction to be mined"]);

  const authored = emptyDoc();
  const defining = addStep(authored, addGraphContract(authored), undefined, "batch", [{}]);
  const derived = deriveGraph(authored);
  assert.deepEqual([derived.issues.map(({ code }) => code), derived.graph?.transitions ?? []], [["path-scope"], []]);
  assert.equal(failed(simulateStep(authored, defining, await definitionsFor(authored))!.checks).some(({ label }) => label === "Input 0: defines a path"), true);

  const earlier = JSON.parse(JSON.stringify(example("expiry-renewal")).replace('"scope":"batch"', '"scope":"renewal"'));
  assert.deepEqual([earlier.steps[0].scope, parseDoc(earlier).steps.map(({ scope }) => scope)], ["renewal", ["batch", "arkade"]]);
});

test("an onchain chain whose every step spends both outputs of the one before is read once per step", () => {
  const doc = emptyDoc();
  const place = () => addSourceContract(doc, "single_sig/single_sig.ark", {});
  let pair = [place(), place()];
  for (const id of pair) cardOf(doc, id)!.funding = addFunding(doc, "bitcoin");
  for (let level = 0; level < 16; level++) {
    const step = stepOf(doc, addStep(doc, pair[0], "spend", "arkade", [{}, {}]));
    step.inputs.push({ from: { kind: "card", id: pair[1] }, path: "spend", witness: {} });
    pair = step.outputs.map((output) => (output.target = { kind: "card", id: place() }).id);
  }
  // Counted, not timed: read once per path the lookups double with every level, and a deeper chain would never return.
  let lookups = 0;
  const find = doc.cards.find.bind(doc.cards);
  doc.cards.find = ((...args: Parameters<typeof find>) => { lookups += 1; return find(...args); }) as typeof find;
  assert.equal(isOnchain(doc, { kind: "card", id: pair[0] }), true);
  assert.ok(lookups < 200, `${lookups} card lookups`);
});

test("a batch asks a forfeit of a virtual output that could still be unrolled, and spends a Bitcoin UTXO or an unrolled output itself", async () => {
  const doc = example("expiry-renewal");
  const [renew] = doc.steps;
  const [vault] = renew.inputs;
  const need = (target: StudioDoc = doc) => finalizationOf(target, target.steps[0].inputs[0]);
  assert.equal(need(), "forfeit");
  assert.equal(finalizationNote(doc, vault), "Needs a forfeit, the transaction that gives this output to the operator once the commitment transaction confirms. "
    + "It is signed through the same path, and the operator signs only for a registration proof in which that path passed.");
  assert.match(timelineOf(doc, new World(doc, await definitionsFor(doc))).find(({ id }) => id === renew.id)!.detail, /A forfeit gives each virtual output it spends to the operator once that transaction confirms\.$/);

  // Expired is not swept: the output can still be unrolled, so the forfeit stays. Swept, the operator holds it already.
  advanceBlocks(doc.scenario, 400);
  const expiry = expiryOf(doc, vault.from)!;
  assert.deepEqual([doc.scenario.now > expiry.at, need()], [true, "forfeit"]);
  doc.scenario.swept = { [expiry.batch]: { height: doc.scenario.height, time: doc.scenario.now } };
  assert.deepEqual([need(), finalizationNote(doc, vault)], ["none", "Needs no forfeit: its batch was swept, so the operator already holds this output."]);

  // Unrolled either way, as its snapshot reports it or by an exit started in the scenario, the commitment transaction spends it.
  const reported = example("expiry-renewal");
  reported.funding[0].state = "unrolled";
  const started = example("expiry-renewal");
  const twin = addSourceContract(started, "single_sig/single_sig.ark", {});
  cardOf(started, twin)!.funding = started.funding[0].id;
  started.scenario.published[twin] = { height: started.scenario.height, time: started.scenario.now };
  assert.deepEqual([need(reported), need(started)], ["commitment", "commitment"]);

  const { doc: held, step: board } = onchainSingleSig("spend", "batch");
  assert.equal(finalizationNote(held, board.inputs[0]), "Needs no forfeit: the commitment transaction spends this output itself. "
    + "That input is signed through the same path, and the operator signs only for a registration proof in which that path passed.");

  // A wallet's own output takes the batch step of its kind, and no path runs for it.
  const wallet = emptyDoc();
  const [utxo, virtual] = [addFunding(wallet, "bitcoin"), addFunding(wallet, "arkade")];
  const steps = [utxo, virtual].map((id) => stepOf(wallet, addWalletBatch(wallet, id)));
  assert.deepEqual(steps.map((step) => [step.id, step.name, batchFlows(wallet, step), finalizationOf(wallet, step.inputs[0])]),
    [[`boarding-${utxo}`, "boarding", ["boarding"], "commitment"], [`offboard-${virtual}`, "offboard", ["collaborative exit"], "forfeit"]]);
  assert.deepEqual([fundingIssues(wallet), finalizationNote(wallet, steps[1].inputs[0]).endsWith("It is signed by its wallet.")], [[], true]);
  wallet.assets.push({ id: "token", label: "TOKEN", origin: { kind: "external", txid: "ab".repeat(32), gidx: 0 } });
  wallet.funding[1].assets = [{ asset: "token", amount: "5" }];
  assert.deepEqual(checkAssets(wallet, steps[1]).map(({ severity, code }) => [severity, code]), [["error", "asset-loss"]]);
});

test("a step lists an extension output exactly when its transaction carries a packet, in every example and for a wallet's own spend", async () => {
  const check = async (doc: StudioDoc, name: string) => {
    const world = new World(doc, await definitionsFor(doc));
    for (const step of doc.steps.filter(({ scope }) => scope === "arkade")) {
      const carried = world.build(step)!.tx.outputs.length - step.outputs.length - (onchainStep(doc, step) ? 0 : 1);
      assert.equal(carried, carriesPackets(doc, step, (input) => world.pathOf(step, input)) ? 1 : 0, `${name}: ${step.id}`);
    }
  };
  for (const { id, build } of examples) await check(build("studio"), id);
  const wallet = emptyDoc();
  wallet.recipients.push({ id: "payee", label: "Payee", outputKey: owner });
  wallet.steps.push({ id: "pay", name: "pay", scope: "arkade", ops: [], packets: [], inputs: [{ from: { kind: "funding", id: addFunding(wallet, "arkade") }, witness: {} }],
    outputs: [{ target: { kind: "recipient", id: "payee" }, sats: "10000", assets: [] }] });
  assert.equal(carriesPackets(wallet, wallet.steps[0], () => undefined), false);
  await check(wallet, "wallet");
});

test("a Bitcoin UTXO saved without a height is mined when the file opens", () => {
  const { doc } = onchainSingleSig("unilateral", "exit");
  delete doc.funding[0].confirmedAt;
  const opened = parseDoc(structuredClone(doc));
  advanceBlocks(opened.scenario, 2);
  assert.equal(confirmationOf(opened, { kind: "funding", id: opened.funding[0].id })!.height, opened.scenario.height - 2);
});

test("a path that spends an actor at the holding a preserved output has spends that output", () => {
  const state = [{ name: "owner", type: "pubkey" }];
  const signed = (sats: string) => ({ actor: "vault", sats, assets: [], witness: [{ name: "ownerSig", type: "signature" }], authorization: { signature: "ownerSig", key: "owner" } });
  const keep = (id: string, sats: string, out: string) => ({ id, name: id, onchain: true, inputs: [signed(sats)], outputs: [{ target: { kind: "preserve", actor: "vault" }, sats: out, assets: [] }] });
  const graph = (transitions: object[]) => GraphIRSchema.parse({
    version: 1, assets: [], destinations: [], transitions,
    actors: [{ id: "vault", name: "Vault", state, exit: { id: "vault-exit", key: "owner", delay: { kind: "operator" } }, assetBindings: [] }],
  });
  const producers = (transitions: object[]) => {
    const doc = fromGraph(graph(transitions));
    return [doc.steps.map(({ inputs: [{ from }] }) => producerOf(doc, from.id)?.step.id), doc.funding.length, lowerGraphToArk(deriveGraph(doc).graph!).files];
  };
  const chain = [keep("trim", "10000", "9500"), keep("again", "9500", "9000")];
  assert.deepEqual(producers(chain), [[undefined, "trim"], 1, lowerGraphToArk(graph(chain)).files]);
  // At the holding an unproduced output has, the paths stay alternatives of that output.
  const same = [keep("hold", "10000", "10000"), keep("other", "10000", "9000")];
  assert.deepEqual(producers(same).slice(0, 2), [[undefined, undefined], 1]);
});

test("a Bitcoin-enforced path spends an onchain output without an unroll, once its relative lock has passed", async () => {
  const { doc, step } = onchainSingleSig("unilateral", "exit");
  const definitions = await definitionsFor(doc);
  const event = () => timelineOf(doc, new World(doc, definitions)).find(({ id }) => id === step.id)!;
  const lock = () => simulateStep(doc, step.id, definitions)!.checks.find(({ layer }) => layer === "bitcoin")!;
  assert.deepEqual([event().status, event().action, event().waits.some(({ what }) => what === "the output to be published onchain")], ["blocked", undefined, false]);
  assert.match(lock().detail!, /relative lock not reached: 0 of 1024 s of median time past since confirmation at height 100/);
  advanceBlocks(doc.scenario, 2);
  assert.deepEqual([event().status, lock().status], ["ready", "pass"]);
  doc.assets.push({ id: "token", label: "TOKEN", origin: { kind: "external", txid: "ab".repeat(32), gidx: 0 } });
  doc.funding[0].assets = [{ asset: "token", amount: "7" }];
  assert.match(simulateStep(doc, step.id, definitions)!.checks.find(({ label }) => label === "Assets: untracked after the exit")!.detail!, /^A unilateral exit stops the tracking of assets, for now\./);

  // What an onchain transaction creates is confirmed when that transaction is.
  const { doc: chain, step: pay } = onchainSingleSig("spend", "arkade");
  const made = addSourceContract(chain, "single_sig/single_sig.ark", { user: owner });
  pay.outputs[0].target = { kind: "card", id: made };
  assert.equal(confirmationOf(chain, { kind: "card", id: made }), undefined);
  chain.scenario.executed[pay.id] = { height: 101, time: chain.scenario.tipTime + 600 };
  assert.deepEqual(confirmationOf(chain, { kind: "card", id: made }), chain.scenario.executed[pay.id]);
});

test("a path defined by an onchain step is generated for onchain execution, and the mark survives a round trip", async () => {
  const doc = emptyDoc();
  const card = addGraphContract(doc);
  cardOf(doc, card)!.funding = addFunding(doc, "bitcoin");
  doc.recipients.push({ id: "payee", label: "Payee", outputKey: owner });
  const step = stepOf(doc, addStep(doc, card, undefined, "arkade", [{}]));
  Object.assign(step.outputs[0], { target: { kind: "recipient", id: "payee" }, sats: "9500" });
  const { graph, issues, definitions } = await workspaceFor(doc);
  assert.deepEqual(issues, []);
  assert.equal(graph!.transitions[0].onchain, true);
  const [source] = Object.values(lowerGraphToArk(graph!).files);
  assert.match(source, /require\(tx\.numOutputs == 2\);/);
  assert.match(source, /miner fee of 500 sats/);
  assert.deepEqual(failed(simulateStep(doc, step.id, definitions)!.checks), []);

  const reopened = deriveGraph(fromGraph(graph!)).graph!;
  assert.deepEqual([reopened.transitions[0].onchain, lowerGraphToArk(reopened).files], [true, lowerGraphToArk(graph!).files]);
  // One actor spent at one holding, offchain by one path and onchain by another: each path keeps its own execution.
  const both = GraphIRSchema.parse({ ...graph, transitions: [{ ...graph!.transitions[0], id: "virtual", name: "virtual", onchain: undefined, outputs: [{ ...graph!.transitions[0].outputs[0], sats: "10000" }] }, graph!.transitions[0]] });
  assert.deepEqual(deriveGraph(fromGraph(both)).graph!.transitions.map(({ onchain }) => onchain), [undefined, true]);
  // A wallet input of an onchain path opens as a Bitcoin UTXO, so the path is still onchain.
  const funded = GraphIRSchema.parse({ ...graph, transitions: [{ ...graph!.transitions[0], inputs: [...graph!.transitions[0].inputs, { external: "wallet", sats: "700", assets: [] }] }] });
  const opened = fromGraph(funded);
  assert.deepEqual([opened.funding.map(({ kind }) => kind), deriveGraph(opened).graph!.transitions[0].onchain], [["bitcoin", "bitcoin"], true]);

  // An offchain plan carries no mark at all, so its graph is the one earlier builds wrote.
  doc.funding[0].kind = "arkade";
  step.outputs[0].sats = "10000";
  assert.equal("onchain" in deriveGraph(doc).graph!.transitions[0], false);
});

test("an output is onchain exactly when it has no batch expiry, in every example", () => {
  for (const { id, build } of examples) {
    const doc = build("studio");
    for (const step of doc.steps) for (const { from } of step.inputs) assert.equal(isOnchain(doc, from), expiryOf(doc, from) === undefined, `${id}: ${step.id}`);
  }
});

test("a version 1 graph opens as written: paths at different holdings, slots named alike, and the argument it names", async () => {
  const pubkey = (name: string) => ({ name, type: "pubkey" });
  const single = (field: string) => ({ kind: "import", file: "single_sig/single_sig.ark", contract: "SingleSig", parameters: [pubkey("user")], arguments: [{ kind: "state", field }] });
  const spend = (id: string, vault: string, wallet: string, target: unknown) => ({
    id, name: id,
    inputs: [
      { actor: "vault", sats: vault, assets: [], witness: [{ name: "ownerSig", type: "signature" }], authorization: { signature: "ownerSig", key: "owner" } },
      { external: "wallet", sats: wallet, assets: [] },
    ],
    outputs: [{ target, sats: String(BigInt(vault) + BigInt(wallet)), assets: [] }],
  });
  const graph = GraphIRSchema.parse({
    version: 1, assets: [], destinations: [],
    actors: [{ id: "vault", name: "Vault", state: [pubkey("owner"), pubkey("user"), pubkey("maker")], exit: { id: "vault-exit", key: "owner", delay: { kind: "operator" } }, assetBindings: [] }],
    transitions: [
      spend("small", "330", "500", single("user")),
      spend("large", "660", "700", single("maker")),
    ],
  });
  const doc = fromGraph(graph);
  assert.deepEqual(doc.funding.map(({ id, label, sats }) => [id, label, sats]), [["wallet", "wallet", "500"], ["wallet-2", "wallet", "700"]]);
  assert.deepEqual(doc.cards.filter(({ definition }) => definition.kind === "graph").map(({ assumed }) => assumed.sats), ["330", "660"]);

  const { graph: derived, issues } = await workspaceFor(doc);
  assert.deepEqual(issues, []);
  assert.deepEqual(derived!.transitions.map(({ inputs }) => inputs.map(({ sats }) => sats)), [["330", "500"], ["660", "700"]]);
  assert.deepEqual(derived!.transitions.map(({ outputs: [{ target }] }) => target.kind === "import" && target.arguments[0]), [{ kind: "state", field: "user" }, { kind: "state", field: "maker" }]);
  // Only the second slot's name differs, which the generated source carries in a comment.
  assert.equal(lowerGraphToArk(derived!).files["Vault.ark"].replace("wallet-2", "wallet"), lowerGraphToArk(graph).files["Vault.ark"]);
});

test("a version 1 graph that constructs one actor twice, or names a transition like a card, opens into a file that reopens", () => {
  const state = [{ name: "owner", type: "pubkey" }];
  const actor = (id: string, name: string) => ({ id, name, state, exit: { id: `${id}-exit`, key: "owner", delay: { kind: "operator" } }, assetBindings: [] });
  const signed = (id: string, sats: string) => ({ actor: id, sats, assets: [], witness: [{ name: "ownerSig", type: "signature" }], authorization: { signature: "ownerSig", key: "owner" } });
  const build = (id: string, sats: string, wallet: object[] = []) => ({
    id, name: id.replace("-", ""), inputs: [signed("vault", sats), ...wallet],
    outputs: [{ target: { kind: "actor", id: "box", arguments: [{ kind: "state", field: "owner" }] }, sats: String(BigInt(sats) + (wallet.length ? 500n : 0n)), assets: [] }],
  });
  const graph = GraphIRSchema.parse({
    version: 1, assets: [], actors: [actor("vault", "Vault"), actor("box", "Box")],
    destinations: [{ id: "payee", outputKey: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" }],
    transitions: [
      // The IDs collide on purpose: an external slot named like a later transition, and a transition named like a generated card.
      build("first", "330", [{ external: "last", sats: "500", assets: [] }]),
      build("card-1", "660"),
      { id: "last", name: "last", inputs: [signed("box", "660")], outputs: [{ target: { kind: "destination", id: "payee" }, sats: "660", assets: [] }] },
    ],
  });
  const doc = fromGraph(graph);
  const ids = [...doc.cards, ...doc.steps, ...doc.funding, ...doc.recipients].map(({ id }) => id);
  assert.equal(new Set(ids).size, ids.length, ids.join());
  assert.deepEqual([doc.funding.map(({ id }) => id), doc.steps.map(({ outputs: [{ target }] }) => target!.id), doc.steps[2].inputs[0].from.id], [["last-2"], ["box", "card-3", "payee"], "card-3"]);
  assert.doesNotThrow(() => parseDoc(structuredClone(doc)));
  assert.equal(lowerGraphToArk(deriveGraph(doc).graph!).files["Vault.ark"].replace("last-2", "last"), lowerGraphToArk(graph).files["Vault.ark"]);
  assert.equal(lowerGraphToArk(deriveGraph(doc).graph!).files["Box.ark"], lowerGraphToArk(graph).files["Box.ark"]);

  // An actor spent and constructed in one transition still opens into a plan that reopens. The lowering refuses that graph either way.
  const loop = GraphIRSchema.parse({ ...graph, transitions: [{ ...build("again", "330"), inputs: [signed("box", "330")] }, build("later", "330")] });
  const looped = fromGraph(loop);
  assert.doesNotThrow(() => parseDoc(structuredClone(looped)));
  assert.equal(new Set(looped.cards.map(({ id }) => id)).size, looped.cards.length);
  assert.throws(() => lowerGraphToArk(loop), /Circular reference/);

  // A path keeps the second box constructed, and a path listed first spends the box a later one constructs.
  const pay = { id: "early", name: "early", inputs: [signed("box", "330")], outputs: [{ target: { kind: "destination", id: "payee" }, sats: "330", assets: [] }] };
  const keep = { id: "keep", name: "keep", inputs: [signed("box", "660")], outputs: [{ target: { kind: "preserve", actor: "box" }, sats: "660", assets: [] }] };
  const between = [pay, build("mid", "660"), build("late", "330")];
  for (const transitions of [[build("first", "830"), build("second", "660"), keep], [pay, build("late", "330")], between]) {
    const given = GraphIRSchema.parse({ ...graph, transitions });
    const opened = fromGraph(given);
    assert.doesNotThrow(() => parseDoc(structuredClone(opened)));
    assert.deepEqual(lowerGraphToArk(deriveGraph(opened).graph!).files, lowerGraphToArk(given).files);
  }
  // The later output at the spent holding is still that path's input after another output of the actor took a card of its own.
  const linked = fromGraph(GraphIRSchema.parse({ ...graph, transitions: between }));
  assert.equal(producerOf(linked, linked.steps[0].inputs[0].from.id)?.step.id, "late");
});

test("a removed input leaves the packet state on its input, and a new step never takes an ID an issued asset still names", () => {
  const doc = emptyDoc();
  const [first, second] = [addSourceContract(doc, "single_sig/single_sig.ark", {}), addSourceContract(doc, "single_sig/single_sig.ark", {})];
  const funding = addFunding(doc, "arkade");
  const step = stepOf(doc, addStep(doc, first, "spend", "arkade", [{}]));
  const wallet = () => ({ from: { kind: "funding" as const, id: funding }, witness: {} });
  step.inputs.unshift(wallet());
  step.inputs.push(wallet(), { from: { kind: "card", id: second }, path: "spend", witness: {} });
  step.state = { type: 2, input: 3, output: 0 };
  removeItem(doc, funding);
  assert.deepEqual([step.inputs.map(({ from }) => from.id), step.state], [[first, second], { type: 2, input: 1, output: 0 }]);
  removeItem(doc, second);
  assert.deepEqual([step.inputs.length, step.state], [1, undefined]);

  const genesis = addStep(doc, first, "spend", "arkade", [{}]);
  doc.assets.push({ id: "token", label: "TOKEN", origin: { kind: "issued", step: genesis } });
  removeItem(doc, genesis);
  assert.notEqual(addStep(doc, first, "spend", "arkade", [{}]), genesis);
  const utxo = addFunding(doc, "bitcoin");
  doc.assets.push({ id: "other", label: "OTHER", origin: { kind: "issued", step: `boarding-${utxo}` } });
  assert.equal(addWalletBatch(doc, utxo), `boarding-${utxo}-2`);
});

test("clearing a hashlock takes its witness and its field with it, unless something still needs them", () => {
  let lower = () => {};
  const cleared = (prepare: (doc: StudioDoc, card: string, step: StudioDoc["steps"][number]) => void = () => {}) => {
    const doc = emptyDoc();
    const card = addGraphContract(doc);
    const step = stepOf(doc, addStep(doc, card, undefined, "arkade", [{}]));
    doc.recipients.push({ id: "payee", label: "payee", outputKey: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" });
    step.outputs[0].target = { kind: "recipient", id: "payee" };
    lower = () => lowerGraphToArk(deriveGraph(doc).graph!);
    const guard = step.inputs[0].guard!;
    doc.definitions[0].state.push({ name: "digest1", type: "bytes32" });
    guard.witness.push({ name: "preimage1", type: "bytes" });
    guard.hashlock = { digest: "digest1", preimage: "preimage1" };
    prepare(doc, card, step);
    clearHashlock(doc, step.inputs[0]);
    return [guard.hashlock, guard.witness.map(({ name }) => name), doc.definitions[0].state.map(({ name }) => name)];
  };
  assert.deepEqual(cleared(), [undefined, ["ownerSig"], ["owner"]]);
  assert.doesNotThrow(lower);
  assert.deepEqual(cleared((doc, card) => { cardOf(doc, card)!.bindings.digest1 = "11".repeat(32); }), [undefined, ["ownerSig"], ["owner", "digest1"]]);
  assert.throws(lower, /No spend condition commits constructor field "digest1"/);
  assert.deepEqual(cleared((_doc, _card, step) => { step.inputs[0].guard!.equals = [{ witness: "preimage1", state: "digest1" }]; }), [undefined, ["ownerSig", "preimage1"], ["owner", "digest1"]]);
  const spelled = [{ kind: "state" as const, field: "owner" }, { kind: "literal" as const, value: "00".repeat(32) }];
  assert.deepEqual(cleared((doc, card, step) => { Object.assign(step.outputs[0], { target: { kind: "card", id: addSuccessor(doc, card) }, arguments: spelled }); }), [undefined, ["ownerSig"], ["owner", "digest1"]]);
  assert.deepEqual(cleared((_doc, _card, step) => { step.inputs[0].guard!.peer = { kind: "contract", arguments: spelled }; }), [undefined, ["ownerSig"], ["owner", "digest1"]]);
});

test("one output is spent once, however a step names it, and a removed step leaves no record behind", async () => {
  const doc = emptyDoc();
  const [funded, other] = [addSourceContract(doc, "single_sig/single_sig.ark", {}), addSourceContract(doc, "single_sig/single_sig.ark", {})];
  const funding = addFunding(doc, "arkade");
  cardOf(doc, funded)!.funding = funding;
  const viaCard = addStep(doc, funded, "spend", "arkade", [{}]);
  const viaFunding = addStep(doc, other, "spend", "arkade", [{}]);
  stepOf(doc, viaFunding).inputs.push({ from: { kind: "funding", id: funding }, witness: {} });
  const definitions = await definitionsFor(doc);
  const labels = (id: string) => simulateStep(doc, id, definitions)!.checks.filter(({ layer, status }) => layer === "plan" && status !== "pass").map(({ label }) => label);
  const waits = (id: string) => timelineOf(doc, new World(doc, definitions)).find((entry) => entry.id === id)!.waits.map(({ what }) => what);

  assert.equal(labels(viaCard).includes("Input 0: spent by an alternative"), true);
  doc.scenario.executed[viaFunding] = { height: 101, time: doc.scenario.now };
  assert.equal(labels(viaCard).includes("Input 0: already spent"), true);
  assert.deepEqual(waits(viaCard), ["nothing: this input is already spent"]);

  stepOf(doc, viaCard).inputs.push({ from: { kind: "funding", id: funding }, witness: {} });
  assert.equal(labels(viaCard).includes("Input 1: spent twice"), true);
  const twin = addFunding(doc, "arkade");
  for (const entry of doc.funding) entry.outpoint = `${"ab".repeat(32)}:0`;
  stepOf(doc, viaCard).inputs[1].from.id = twin;
  assert.equal(labels(viaCard).includes("Input 1: spent twice"), true);
  stepOf(doc, viaCard).inputs[1].from.id = funding;
  for (const entry of doc.funding) delete entry.outpoint;

  doc.positions[viaFunding] = { x: 1, y: 1 };
  stepOf(doc, viaFunding).inputs.pop();
  removeItem(doc, other);
  assert.deepEqual([doc.steps.map(({ id }) => id), doc.scenario.executed, doc.positions[viaFunding]], [[viaCard], {}, undefined]);

  const family = emptyDoc();
  const root = addSourceContract(family, "single_sig/single_sig.ark", { user: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" });
  const [first, second] = [addSuccessor(family, root), addSuccessor(family, root)];
  removeItem(family, root);
  assert.deepEqual(family.cards.map(({ id, sameAs, bindings }) => [id, sameAs, Object.keys(bindings)]), [[first, undefined, ["user"]], [second, first, []]]);

  const twice = emptyDoc();
  const [spent, made] = [addSourceContract(twice, "single_sig/single_sig.ark", {}), addSourceContract(twice, "single_sig/single_sig.ark", {})];
  stepOf(twice, addStep(twice, spent, "spend", "arkade", [{}, {}])).outputs.forEach((output) => { output.target = { kind: "card", id: made }; });
  assert.throws(() => parseDoc(twice), /Two outputs create the contract/);

  // Steps of an example do not share one guard object, which an edit to one would change in all.
  const [mint, reissue] = example("mint-authority").steps;
  assert.notEqual(mint.inputs[0].guard, reissue.inputs[0].guard);
});

test("a hand-entered asset ID binds the same bytes as following the plan's asset", async () => {
  const doc = emptyDoc();
  const [token, ctrl] = ["0123456789abcdef".repeat(4), "fedcba9876543210".repeat(4)];
  doc.assets.push({ id: "token", label: "TOKEN", origin: { kind: "external", txid: token, gidx: 3 } }, { id: "ctrl", label: "CTRL", origin: { kind: "external", txid: ctrl, gidx: 0 } });
  const issuerPk = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
  const followed = addSourceContract(doc, "controlled_mint/controlled_mint.ark", { tokenAssetId: { $asset: "token" }, ctrlAssetId: { $asset: "ctrl" }, issuerPk });
  const typed = addSourceContract(doc, "controlled_mint/controlled_mint.ark", { tokenAssetId: { txid: token, gidx: "3" }, ctrlAssetId: { txid: ctrl, gidx: "0" }, issuerPk });
  const world = new World(doc, await definitionsFor(doc));
  assert.equal(hex(world.scriptOf(cardOf(doc, typed)!).program), hex(world.scriptOf(cardOf(doc, followed)!).program));
});

test("a graph-authored path waits for its recipient's key, and its simulation says what is missing", async () => {
  const doc = emptyDoc();
  const step = addStep(doc, addGraphContract(doc), undefined, "arkade", [{}]);
  stepOf(doc, step).outputs[0].target = { kind: "recipient", id: addRecipient(doc) };
  // Generated source can be exported, so a blank key leaves the path out instead of lowering a stand-in nobody holds.
  const pending = await workspaceFor(doc);
  assert.deepEqual([pending.issues.map(({ severity, code }) => [severity, code]), pending.graph!.transitions], [[["info", "pending-recipient"]], []]);
  const blocked = failed(simulateStep(doc, step, pending.definitions, pending.issues[0].message)!.checks).find(({ layer }) => layer === "contract")!;
  assert.equal(blocked.detail, "This step defines the path, and the path is not generated yet. spend1: output 0 pays Recipient 1, whose key is not set. Enter the key to generate this path.");

  doc.recipients[0].outputKey = "79be";
  assert.deepEqual(deriveGraph(doc).issues.map(({ severity, message }) => [severity, message]), [["error", "Recipient 1: a Taproot output key is 64 hex characters (32 bytes)."]]);
  doc.recipients[0].outputKey = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
  const ready = await workspaceFor(doc);
  assert.deepEqual(ready.issues, []);
  assert.deepEqual(failed(simulateStep(doc, step, ready.definitions)!.checks), []);
});

test("an AssetId field follows a plan asset, but not one its own creating transaction issues", async () => {
  const follows = { tokenAssetId: { $asset: "token" }, ctrlAssetId: { $asset: "ctrl" }, issuerPk: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" };
  const entry = "controlled_mint/controlled_mint.ark";
  // The transfer step pays 300 TOKEN, an asset issued on the graph, to a contract that names it through the plan.
  const doc = example("asset-lifecycle");
  const mint = addSourceContract(doc, entry, follows);
  stepOf(doc, "transfer").outputs[0].target = { kind: "card", id: mint };
  const burn = addStep(doc, mint, "burn", "arkade", [{}]);
  Object.assign(stepOf(doc, burn), { ops: [{ asset: "token", kind: "burn", amount: "100" }] });
  stepOf(doc, burn).inputs[0].witness = { amount: "100" };
  Object.assign(stepOf(doc, burn).outputs[0], { target: { kind: "card", id: addSuccessor(doc, mint) }, assets: [{ asset: "token", amount: "200" }] });

  const definitions = await definitionsFor(doc);
  assert.deepEqual(assetBindingIssues(doc, new World(doc, definitions)), []);
  const report = simulateStep(doc, burn, definitions)!;
  assert.deepEqual(failed(report.checks), []);
  assert.equal(report.assumptions.some(({ path }) => path.startsWith("tokenAssetId")), false);
  assert.equal(report.checks.flatMap(({ reads }) => reads ?? []).find(({ what }) => what.startsWith("tx.assetGroups.lookup("))!.value, "group 0");

  // An ID typed by hand that is not TOKEN's makes the group lookup miss.
  const typed = structuredClone(doc);
  cardOf(typed, mint)!.bindings.tokenAssetId = { txid: "11".repeat(32), gidx: "0" };
  assert.match(failed(simulateStep(typed, burn, definitions)!.checks).find(({ layer, first }) => layer === "contract" && first)!.label, /tx\.assetGroups\.lookup\(tokenAssetId\)/);

  // An asset's ID is its issuing transaction's ID, which commits to the scripts that transaction creates.
  const cyclic = example("asset-lifecycle");
  const self = addSourceContract(cyclic, entry, follows);
  stepOf(cyclic, "issue").outputs[0].target = { kind: "card", id: self };
  const spend = addStep(cyclic, self, "burn", "arkade", [{}]);
  const world = new World(cyclic, definitions);
  assert.deepEqual(assetBindingIssues(cyclic, world).map(({ ids, message }) => [ids, message]), [
    [[self], "tokenAssetId: TOKEN is issued by issue, whose transaction ID depends on this contract's own script. Bind it in a contract created later."],
    [[self], "ctrlAssetId: CTRL is issued by issue, whose transaction ID depends on this contract's own script. Bind it in a contract created later."],
  ]);
  assert.equal(failed(simulateStep(cyclic, spend, definitions)!.checks).filter(({ label }) => label === "Input 0: unresolved asset binding").length, 2);
});

test("an asset is issued, reissued under its control asset, transferred and burned", async () => {
  const doc = example("asset-lifecycle");
  const definitions = await definitionsFor(doc);
  const reports = Object.fromEntries(doc.steps.map(({ id }) => [id, simulateStep(doc, id, definitions)!]));
  for (const [id, report] of Object.entries(reports)) assert.deepEqual(failed(report.checks), [], id);

  const token = (id: string) => reports[id].flows.find(({ label }) => label === "TOKEN")!;
  assert.deepEqual([token("issue").fresh, token("issue").out], [true, 1000n]);
  assert.equal(token("issue").id, `${reports.issue.txid}:1`);
  assert.equal(token("reissue").id, token("issue").id);
  assert.deepEqual([token("reissue").in, token("reissue").issued, token("reissue").out], [1000n, 500n, 1500n]);
  assert.deepEqual([token("burn").in, token("burn").burned, token("burn").out], [1200n, 200n, 1000n]);
  assert.equal(reports.issue.packets.some(({ kind }) => kind === "asset"), true);

  const uncontrolled = structuredClone(doc);
  stepOf(uncontrolled, "reissue").inputs.splice(1, 1);
  const rejected = failed(simulateStep(uncontrolled, "reissue", definitions)!.checks);
  assert.equal(rejected.find(({ label }) => label === "Reissue TOKEN")!.detail, "control asset CTRL is not spent in the tx");
  assert.equal(rejected.find(({ label }) => label === "Outputs exceed inputs: CTRL")!.detail,
    "1 unit(s) have no source, which the protocol treats as a reissue: asset CTRL does not have a control asset");
  assert.deepEqual(rejected.filter(({ layer }) => layer === "asset").map(({ label }) => label), ["Reissue TOKEN", "Outputs exceed inputs: CTRL"]);

  const lost = structuredClone(doc);
  stepOf(lost, "burn").ops = [];
  assert.equal(failed(simulateStep(lost, "burn", definitions)!.checks).some(({ label }) => /would be lost/.test(label)), true);

  const held = stepOf(doc, "burn").outputs[0].target!.id;
  const next = addStep(doc, held, "spend", "arkade", [{}, {}]);
  assert.deepEqual(stepOf(doc, next).outputs.map(({ assets }) => assets), [[{ asset: "token", amount: "1000" }], []]);
});

test("the packet counter carries 1, 2, 3 and rejects a skipped value, a missing packet and a wrong successor", async () => {
  const doc = example("packet-counter");
  const definitions = await definitionsFor(doc);
  const [first, second] = doc.steps;
  for (const { id } of doc.steps) assert.deepEqual(failed(simulateStep(doc, id, definitions)!.checks), [], id);
  assert.deepEqual(simulateStep(doc, first.id, definitions)!.state, { type: 2, input: 0, output: 0, previous: "01", proposed: "02", origin: "funding input Counter at 1" });
  assert.equal(simulateStep(doc, second.id, definitions)!.state!.previous, "02");

  const change = (edit: (target: StudioDoc) => void) => {
    const next = structuredClone(doc);
    edit(next);
    return failed(simulateStep(next, first.id, definitions)!.checks).find(({ layer }) => layer === "contract")!;
  };
  const skipped = change((target) => { target.steps[0].packets[0].hex = "03"; });
  assert.deepEqual([skipped.label, skipped.line], ["CounterRules.increments();", 5]);
  assert.match(skipped.detail!, /OP_NUMEQUALVERIFY failed/);
  assert.deepEqual(skipped.reads!.map(({ what, value }) => [what, value]), [["tx.inputs[0].packet(2)", "0x01"], ["tx.packet(2)", "0x03"]]);

  const omitted = change((target) => { target.steps[0].packets = []; });
  assert.match(omitted.detail!, /OP_VERIFY failed/);
  assert.equal(omitted.reads!.at(-1)!.value, "absent");

  const missing = (target: StudioDoc) => missingPackets(target, target.steps[0], new World(target, definitions)).map(({ message }) => message);
  assert.deepEqual(missing(doc), []);
  const bare = structuredClone(doc);
  bare.steps[0].packets = [];
  bare.funding[0].packets = [];
  assert.deepEqual(missing(bare), [
    "increment #1: increment on input 0 reads packet 2 of the transaction that created input 0, but that transaction carries none.",
    "increment #1: increment on input 0 reads packet 2 of this transaction, but the step carries none.",
  ]);

  const elsewhere = change((target) => {
    target.recipients.push({ id: "other", label: "Other", outputKey: "" });
    target.steps[0].outputs[0].target = { kind: "recipient", id: "other" };
  });
  assert.deepEqual([elsewhere.label, elsewhere.line], ["CounterRules.persists();", 6]);
  assert.match(elsewhere.detail!, /OP_EQUALVERIFY failed/);
});

test("without a source map, results fall back to one row per script", async () => {
  const doc = example("packet-counter");
  const mapped = await definitionsFor(doc);
  const definitions: Definitions = (card) => {
    const { artifact, entry } = mapped(card)!;
    return { artifact, entry, debug: null, paths: inspectArtifact(artifact, null) };
  };
  const passing = simulateStep(doc, doc.steps[0].id, definitions)!.checks.filter(({ layer }) => layer === "contract");
  assert.deepEqual(passing.map(({ status, label }) => [status, label]), [["pass", "Input 0 · Counter.increment: Arkade Script"]]);
  doc.steps[0].packets[0].hex = "03";
  const failing = simulateStep(doc, doc.steps[0].id, definitions)!.checks.filter(({ layer }) => layer === "contract");
  assert.deepEqual(failing.map(({ status, label, detail }) => [status, label, detail]),
    [["fail", "Input 0 · Counter.increment: Arkade Script", "at OP_NUMEQUALVERIFY · OP_NUMEQUALVERIFY failed"]]);
  assert.deepEqual(failing[0].reads!.slice(0, 2).map(({ what }) => what), ["tx.inputs[0].packet(2)", "tx.packet(2)"]);
});

test("an opened document must resolve every reference it makes", () => {
  for (const { id, build } of examples) assert.deepEqual(parseDoc(JSON.parse(JSON.stringify(build("studio")))), build("studio"), id);
  assert.deepEqual(parseDoc(JSON.parse(JSON.stringify(fromGraph(sample())))), fromGraph(sample()));
  const broken = (edit: (doc: StudioDoc) => void) => {
    const doc = example("packet-counter");
    edit(doc);
    return () => parseDoc(JSON.parse(JSON.stringify(doc)));
  };
  assert.throws(broken((doc) => { doc.steps[0].inputs[0].from.id = "gone"; }), /Step step-1 refers to "gone", which is not in the file\./);
  assert.throws(broken((doc) => { doc.steps[0].outputs[0].target = { kind: "card", id: "gone" }; }), /refers to "gone"/);
  assert.throws(broken((doc) => { doc.cards[1].sameAs = "gone"; }), /refers to "gone"/);
  assert.throws(broken((doc) => { doc.cards[1].id = doc.cards[0].id; }), /share the ID/);
  assert.throws(broken((doc) => { (doc as { version: number }).version = 1; }), /version/);
});
