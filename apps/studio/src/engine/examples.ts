import { addFunding, addRecipient, addSourceContract, addStep, addSuccessor, cardOf, emptyDoc, type StudioDoc } from "./plan.ts";

export interface Example {
  id: string;
  title: string;
  summary: string;
  /** Source files the example needs that the Explorer does not ship, relative to the folder Studio installs them in. */
  files?: readonly string[];
  /** `folder` is where those files were installed. */
  build(folder: string): StudioDoc;
}

const singleSig = "single_sig/single_sig.ark";
const key = (seed: number) => seed.toString(16).padStart(2, "0").repeat(32);
const stepOf = (doc: StudioDoc, id: string) => doc.steps.find((step) => step.id === id)!;

function counter(folder: string): StudioDoc {
  const doc = emptyDoc();
  const entry = `${folder}/counter.ark`;
  const funding = addFunding(doc, "arkade");
  Object.assign(doc.funding[0], { label: "Counter at 1", sats: "20000", packets: [{ type: 2, format: "counter", hex: "01" }] });
  let card = addSourceContract(doc, entry, {});
  cardOf(doc, card)!.funding = funding;
  for (const value of ["02", "03"]) {
    const step = addStep(doc, card, "increment", "arkade", [{}]);
    const next = addSuccessor(doc, card);
    Object.assign(stepOf(doc, step), { packets: [{ type: 2, format: "counter", hex: value }], state: { type: 2, input: 0, output: 0 } });
    stepOf(doc, step).outputs[0].target = { kind: "card", id: next };
    card = next;
  }
  // A recipient that is not the counter, for trying a wrong successor in a simulation.
  addRecipient(doc);
  doc.recipients[0].label = "Elsewhere";
  return doc;
}

function fundedAsset(): StudioDoc {
  const doc = emptyDoc();
  doc.assets.push({ id: "token", label: "TOKEN", origin: { kind: "external", txid: "ab".repeat(32), gidx: 0 } });
  const funding = addFunding(doc, "arkade");
  Object.assign(doc.funding[0], { label: "Alice's virtual output", sats: "10000", assets: [{ asset: "token", amount: "12" }] });
  doc.definitions.push(
    { id: "sale", name: "Sale", state: [{ name: "seller", type: "pubkey" }], exit: { id: "sale-exit", key: "seller", delay: { kind: "operator" } } },
    { id: "sold", name: "Sold", state: [{ name: "seller", type: "pubkey" }], exit: { id: "sold-exit", key: "seller", delay: { kind: "operator" } } },
  );
  doc.cards.push(
    { id: "sale-card", definition: { kind: "graph", id: "sale" }, bindings: {}, funding, assumed: { sats: "10000", assets: [] } },
    { id: "sold-card", definition: { kind: "graph", id: "sold" }, bindings: {}, assumed: { sats: "10000", assets: [] } },
  );
  const buyer = addRecipient(doc);
  Object.assign(doc.recipients[0], { label: "Buyer", outputKey: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" });
  doc.steps.push({
    id: "settle", name: "settle", scope: "arkade", ops: [], packets: [],
    inputs: [{ from: { kind: "card", id: "sale-card" }, witness: {}, guard: { witness: [{ name: "sellerSig", type: "signature" }], authorization: { signature: "sellerSig", key: "seller" } } }],
    outputs: [
      { target: { kind: "recipient", id: buyer }, sats: "1000", assets: [{ asset: "token", amount: "12" }] },
      { target: { kind: "card", id: "sold-card" }, sats: "9000", assets: [] },
    ],
  });
  return doc;
}

function bitcoinExit(): StudioDoc {
  const doc = emptyDoc();
  const funding = addFunding(doc, "bitcoin");
  Object.assign(doc.funding[0], { label: "Onchain deposit", sats: "50000", confirmedAt: doc.scenario.height });
  const card = addSourceContract(doc, singleSig, { user: key(0x11) });
  cardOf(doc, card)!.label = "Alice";
  doc.steps.push({
    id: "boarding", name: "boarding", scope: "batch", ops: [], packets: [],
    inputs: [{ from: { kind: "funding", id: funding }, witness: {} }], outputs: [{ target: { kind: "card", id: card }, sats: "50000", assets: [] }],
  });
  const merchant = addRecipient(doc);
  const cold = addRecipient(doc);
  Object.assign(doc.recipients[0], { label: "Merchant" });
  Object.assign(doc.recipients[1], { label: "Cold wallet" });
  const pay = addStep(doc, card, "spend", "arkade", [{}]);
  stepOf(doc, pay).outputs[0].target = { kind: "recipient", id: merchant };
  const exit = addStep(doc, card, "unilateral", "exit", [{ sats: "49000" }]);
  stepOf(doc, exit).outputs[0].target = { kind: "recipient", id: cold };
  return doc;
}

function collaborativeExit(): StudioDoc {
  const doc = emptyDoc();
  const funding = addFunding(doc, "arkade");
  Object.assign(doc.funding[0], { label: "Alice's virtual output", sats: "50000" });
  const card = addSourceContract(doc, singleSig, { user: key(0x11) });
  Object.assign(cardOf(doc, card)!, { label: "Alice", funding });
  const cold = addRecipient(doc);
  Object.assign(doc.recipients[0], { label: "Cold wallet" });
  // One batch pays the onchain output and keeps the change virtual. The 500 sats between are the operator's fee.
  const step = stepOf(doc, addStep(doc, card, "spend", "batch", [{ sats: "30000" }, { sats: "19500" }]));
  Object.assign(step, { name: "offboard" });
  Object.assign(step.outputs[0], { onchain: true, target: { kind: "recipient", id: cold } });
  Object.assign(step.outputs[1], { change: true, target: { kind: "card", id: addSuccessor(doc, card) } });
  return doc;
}

function onchainSpend(): StudioDoc {
  const doc = emptyDoc();
  doc.assets.push({ id: "token", label: "TOKEN", origin: { kind: "external", txid: "ab".repeat(32), gidx: 0 } });
  const funding = addFunding(doc, "bitcoin");
  Object.assign(doc.funding[0], { label: "Onchain UTXO", sats: "50000", assets: [{ asset: "token", amount: "12" }] });
  const card = addSourceContract(doc, singleSig, { user: key(0x11) });
  Object.assign(cardOf(doc, card)!, { label: "Alice", funding });
  const merchant = addRecipient(doc);
  const cold = addRecipient(doc);
  Object.assign(doc.recipients[0], { label: "Merchant" });
  Object.assign(doc.recipients[1], { label: "Cold wallet" });
  // The operator-enforced path leaves a miner fee; the Bitcoin-enforced one is its alternative, with no unroll to wait for.
  const pay = addStep(doc, card, "spend", "arkade", [{ sats: "49000" }]);
  Object.assign(stepOf(doc, pay), { name: "pay" });
  stepOf(doc, pay).outputs[0].target = { kind: "recipient", id: merchant };
  const exit = addStep(doc, card, "unilateral", "exit", [{ sats: "49000" }]);
  stepOf(doc, exit).outputs[0].target = { kind: "recipient", id: cold };
  return doc;
}

function assetLifecycle(): StudioDoc {
  const doc = emptyDoc();
  const funding = addFunding(doc, "arkade");
  Object.assign(doc.funding[0], { label: "Issuer's virtual output", sats: "20000" });
  doc.assets.push(
    { id: "ctrl", label: "CTRL", origin: { kind: "issued", step: "issue" } },
    { id: "token", label: "TOKEN", origin: { kind: "issued", step: "issue" }, control: "ctrl", metadata: { ticker: "TOKEN", decimals: "0" } },
  );
  const holder = (owner: number, label: string) => {
    const id = addSourceContract(doc, singleSig, { user: key(owner) });
    cardOf(doc, id)!.label = label;
    return id;
  };
  const [treasury, authority] = [holder(0x21, "Treasury"), holder(0x22, "Authority")];
  doc.steps.push({
    id: "issue", name: "issue", scope: "arkade", packets: [],
    ops: [{ asset: "ctrl", kind: "issue", amount: "1" }, { asset: "token", kind: "issue", amount: "1000" }],
    inputs: [{ from: { kind: "funding", id: funding }, witness: {} }],
    outputs: [
      { target: { kind: "card", id: treasury }, sats: "10000", assets: [{ asset: "token", amount: "1000" }] },
      { target: { kind: "card", id: authority }, sats: "10000", assets: [{ asset: "ctrl", amount: "1" }] },
    ],
  });
  const [treasury2, authority2] = [holder(0x21, "Treasury"), holder(0x22, "Authority")];
  doc.steps.push({
    id: "reissue", name: "reissue", scope: "arkade", packets: [], ops: [{ asset: "token", kind: "reissue", amount: "500" }],
    inputs: [{ from: { kind: "card", id: treasury }, path: "spend", witness: {} }, { from: { kind: "card", id: authority }, path: "spend", witness: {} }],
    outputs: [
      { target: { kind: "card", id: treasury2 }, sats: "10000", assets: [{ asset: "token", amount: "1500" }] },
      { target: { kind: "card", id: authority2 }, sats: "10000", assets: [{ asset: "ctrl", amount: "1" }] },
    ],
  });
  const [customer, treasury3] = [holder(0x23, "Customer"), holder(0x21, "Treasury")];
  doc.steps.push({
    id: "transfer", name: "transfer", scope: "arkade", packets: [], ops: [],
    inputs: [{ from: { kind: "card", id: treasury2 }, path: "spend", witness: {} }],
    outputs: [
      { target: { kind: "card", id: customer }, sats: "1000", assets: [{ asset: "token", amount: "300" }] },
      { target: { kind: "card", id: treasury3 }, sats: "9000", assets: [{ asset: "token", amount: "1200" }], change: true },
    ],
  });
  const treasury4 = holder(0x21, "Treasury");
  doc.steps.push({
    id: "burn", name: "burn", scope: "arkade", packets: [], ops: [{ asset: "token", kind: "burn", amount: "200" }],
    inputs: [{ from: { kind: "card", id: treasury3 }, path: "spend", witness: {} }],
    outputs: [{ target: { kind: "card", id: treasury4 }, sats: "9000", assets: [{ asset: "token", amount: "1000" }] }],
  });
  return doc;
}

// One graph-authored contract keeps the control asset and changes supply in three generated paths.
function mintAuthority(): StudioDoc {
  const doc = emptyDoc();
  doc.assets.push(
    { id: "ctrl", label: "CTRL", origin: { kind: "external", txid: "0123456789abcdef".repeat(4), gidx: 0 } },
    { id: "points", label: "POINTS", origin: { kind: "external", txid: "fedcba9876543210".repeat(4), gidx: 3 }, control: "ctrl" },
    { id: "badge", label: "BADGE", origin: { kind: "issued", step: "mint" }, control: "ctrl" },
  );
  const funding = addFunding(doc, "arkade");
  Object.assign(doc.funding[0], { label: "Authority's virtual output", sats: "10000", assets: [{ asset: "ctrl", amount: "1" }, { asset: "points", amount: "1000" }] });
  doc.definitions.push({ id: "authority", name: "Authority", state: [{ name: "issuer", type: "pubkey" }], exit: { id: "authority-exit", key: "issuer", delay: { kind: "operator" } } });
  const holder = (id: string, extra: object = {}) => {
    doc.cards.push({ id, definition: { kind: "graph", id: "authority" }, bindings: {}, assumed: { sats: "10000", assets: [] }, ...extra });
    return id;
  };
  const member = addRecipient(doc);
  Object.assign(doc.recipients[0], { label: "Member", outputKey: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" });
  const guard = { witness: [{ name: "issuerSig", type: "signature" }], authorization: { signature: "issuerSig", key: "issuer" } };
  const held = (points: string) => [{ asset: "ctrl", amount: "1" }, { asset: "points", amount: points }];
  const step = (id: string, from: string, to: string, kept: string, points: string, ops: StudioDoc["steps"][number]["ops"], paid: { asset: string; amount: string }[]) => {
    doc.steps.push({
      id, name: id, scope: "arkade", ops, packets: [],
      inputs: [{ from: { kind: "card", id: from }, witness: {}, guard: structuredClone(guard) }],
      outputs: [
        { target: { kind: "card", id: to }, sats: kept, assets: held(points) },
        ...(paid.length ? [{ target: { kind: "recipient" as const, id: member }, sats: "330", assets: paid }] : []),
      ],
    });
  };
  const first = holder("authority-1", { funding });
  step("mint", first, holder("authority-2", { sameAs: first }), "9670", "1000", [{ asset: "badge", kind: "issue", amount: "21" }], [{ asset: "badge", amount: "21" }]);
  step("reissue", "authority-2", holder("authority-3", { sameAs: first }), "9340", "1000", [{ asset: "points", kind: "reissue", amount: "500" }], [{ asset: "points", amount: "500" }]);
  step("burn", "authority-3", holder("authority-4", { sameAs: first }), "9340", "700", [{ asset: "points", kind: "burn", amount: "300" }], []);
  return doc;
}

function renewal(folder: string): StudioDoc {
  const doc = emptyDoc();
  const funding = addFunding(doc, "arkade");
  Object.assign(doc.funding[0], { label: "Vault's virtual output", sats: "20000", expiresAt: doc.scenario.now + 172_800 });
  const vault = addSourceContract(doc, `${folder}/renewable_vault.ark`, { owner: key(0x31), renewalWindow: "86400", maxFee: "500" });
  cardOf(doc, vault)!.funding = funding;
  const renew = addStep(doc, vault, "renew", "batch", [{ sats: "19700" }]);
  const renewed = addSuccessor(doc, vault);
  stepOf(doc, renew).outputs[0].target = { kind: "card", id: renewed };
  const payee = addRecipient(doc);
  doc.recipients[0].label = "Payee";
  const spend = addStep(doc, renewed, "spend", "arkade", [{}]);
  stepOf(doc, spend).outputs[0].target = { kind: "recipient", id: payee };
  return doc;
}

export const examples: Example[] = [
  { id: "funded-asset", title: "Funded asset spend", summary: "An Arkade virtual output funds a graph-authored spend with sats and an asset.", build: fundedAsset },
  { id: "bitcoin-exit", title: "Bitcoin funding and exit", summary: "A Bitcoin UTXO boards, then is spent offchain or exits on Bitcoin.", build: bitcoinExit },
  { id: "collaborative-exit", title: "Collaborative exit", summary: "A virtual output leaves through a batch: the commitment transaction pays an onchain output, and the change stays virtual.", build: collaborativeExit },
  { id: "onchain-spend", title: "Onchain contract spend", summary: "A contract in a Bitcoin UTXO, with an asset, is spent onchain: no boarding, a miner fee, no batch expiry.", build: onchainSpend },
  { id: "asset-lifecycle", title: "Asset lifecycle", summary: "Issue, reissue with a control asset, transfer and burn across four transactions.", build: assetLifecycle },
  { id: "mint-authority", title: "Mint authority", summary: "A graph-authored contract issues, reissues and burns under its control asset.", build: mintAuthority },
  { id: "expiry-renewal", title: "Expiry and renewal", summary: "A vault nears its batch expiry, is renewed into a new batch, then spent.", files: ["renewable_vault.ark"], build: renewal },
  { id: "packet-counter", title: "Packet counter", summary: "A counter whose state travels in a transaction packet: 1, 2, 3.", files: ["counter.ark", "counter_rules.ark"], build: counter },
];
