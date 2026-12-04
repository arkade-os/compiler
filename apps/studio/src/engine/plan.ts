import { z } from "zod";
import { isActorInput, type GraphIR, type StateField, type TransitionEdge, type TransitionInput, type Value as GraphValue } from "@arkade-os/compiler-ir";
import type { Value } from "./instantiate.ts";

const id = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]*$/);
const amount = z.string().regex(/^\d{1,19}$/);
const allocation = z.strictObject({ asset: id, amount });
const field = z.strictObject({ name: z.string(), type: z.string() });
const value: z.ZodType<Value> = z.lazy(() => z.union([z.string(), z.boolean(), z.array(value), z.record(z.string(), value)]));
const graphValue = z.union([
  z.strictObject({ kind: z.literal("state"), field: z.string() }),
  z.strictObject({ kind: z.literal("literal"), value: z.json() }),
]);
const packet = z.strictObject({ type: z.int().min(0).max(255), format: z.string(), hex: z.string().regex(/^(?:[0-9a-f]{2})*$/i) });
const point = z.strictObject({ x: z.number(), y: z.number() });
const mark = z.strictObject({ height: z.int(), time: z.int() });
const guard = z.strictObject({
  witness: z.array(field),
  authorization: z.strictObject({ signature: z.string(), key: z.string() }),
  hashlock: z.strictObject({ preimage: z.string(), digest: z.string() }).optional(),
  equals: z.array(z.strictObject({ witness: z.string(), state: z.string() })).optional(),
  peer: z.union([
    z.strictObject({ kind: z.literal("asset"), asset: z.string() }),
    z.strictObject({ kind: z.literal("contract"), arguments: z.array(graphValue) }),
  ]).optional(),
});
const delay = z.union([
  z.strictObject({ kind: z.literal("operator") }),
  z.strictObject({ kind: z.literal("seconds"), seconds: z.number() }),
]);

export const StudioDocSchema = z.strictObject({
  version: z.literal(2),
  structs: z.array(z.strictObject({ name: z.string(), fields: z.array(field) })),
  definitions: z.array(z.strictObject({
    id, name: z.string(), state: z.array(field),
    exit: z.strictObject({ id, key: z.string(), delay }),
    renewal: z.strictObject({ window: z.int().positive(), maxFee: amount }).optional(),
  })),
  cards: z.array(z.strictObject({
    id,
    definition: z.union([
      z.strictObject({ kind: z.literal("source"), entry: z.string() }),
      z.strictObject({ kind: z.literal("graph"), id }),
    ]),
    label: z.string().optional(),
    bindings: z.record(z.string(), value),
    sameAs: id.optional(),
    funding: id.optional(),
    assumed: z.strictObject({ sats: amount, assets: z.array(allocation) }),
  })),
  recipients: z.array(z.strictObject({ id, label: z.string(), outputKey: z.string() })),
  funding: z.array(z.strictObject({
    id, label: z.string(),
    kind: z.enum(["bitcoin", "arkade"]),
    origin: z.enum(["fixture", "snapshot"]),
    note: z.string().optional(),
    sats: amount, assets: z.array(allocation), packets: z.array(packet),
    confirmedAt: z.int().optional(),
    expiresAt: z.int().optional(),
    state: z.enum(["spent", "swept", "unrolled"]).optional(),
    outpoint: z.string().optional(),
  })),
  steps: z.array(z.strictObject({
    id, name: z.string(),
    // Earlier builds wrote a batch step as `boarding` or `renewal`.
    scope: z.preprocess((scope) => (scope === "boarding" || scope === "renewal" ? "batch" : scope), z.enum(["arkade", "batch", "exit"])),
    inputs: z.array(z.strictObject({
      from: z.strictObject({ kind: z.enum(["card", "funding"]), id }),
      path: z.string().optional(),
      guard: guard.optional(),
      witness: z.record(z.string(), z.string()),
    })),
    outputs: z.array(z.strictObject({
      target: z.strictObject({ kind: z.enum(["card", "recipient"]), id }).optional(),
      sats: amount, assets: z.array(allocation),
      arguments: z.array(graphValue).optional(),
      change: z.boolean().optional(),
      // In a batch step: the commitment transaction pays this output on Bitcoin, which is a collaborative exit.
      onchain: z.boolean().optional(),
    })),
    ops: z.array(z.strictObject({ asset: id, kind: z.enum(["issue", "reissue", "burn"]), amount })),
    packets: z.array(packet),
    state: z.strictObject({ type: z.int(), input: z.int(), output: z.int() }).optional(),
    notBefore: z.union([z.int().positive(), z.strictObject({ kind: z.literal("state"), field: z.string() })]).optional(),
  })),
  assets: z.array(z.strictObject({
    id, label: z.string(),
    origin: z.union([
      z.strictObject({ kind: z.literal("external"), txid: z.string().regex(/^[0-9a-f]{64}$/i), gidx: z.int().min(0).max(65_535) }),
      z.strictObject({ kind: z.literal("issued"), step: id }),
    ]),
    control: id.optional(),
    metadata: z.record(z.string(), z.string()).optional(),
  })),
  scenario: z.strictObject({
    height: z.int(), tipTime: z.int(), now: z.int(),
    blockSeconds: z.int().positive(), confirmations: z.int().min(0), exitDelay: z.int().positive(),
    operatorAvailable: z.boolean(),
    executed: z.record(z.string(), mark), published: z.record(z.string(), mark),
    batchLifetime: z.int().positive().optional(),
    swept: z.record(z.string(), mark).optional(),
  }),
  positions: z.record(z.string(), point),
});

export type StudioDoc = z.infer<typeof StudioDocSchema>;
export type GraphDefinition = StudioDoc["definitions"][number];
export type ContractCard = StudioDoc["cards"][number];
export type DefinitionRef = ContractCard["definition"];
export type Recipient = StudioDoc["recipients"][number];
export type FundingInput = StudioDoc["funding"][number];
export type Step = StudioDoc["steps"][number];
export type StepInput = Step["inputs"][number];
export type StepOutput = Step["outputs"][number];
export type PlanPacket = Step["packets"][number];
export type PlanAsset = StudioDoc["assets"][number];
export type Scenario = StudioDoc["scenario"];
export type Allocation = z.infer<typeof allocation>;
export type Holding = ContractCard["assumed"];
export type Guard = NonNullable<StepInput["guard"]>;
export type Point = z.infer<typeof point>;

export interface PlanIssue {
  severity: "error" | "warning" | "info";
  code: string;
  message: string;
  ids: string[];
}

const mockGenesis = 1_800_000_000;
/** arkd's default `VTXO_TREE_EXPIRY`, in seconds. An operator sets its own. */
export const defaultBatchLifetime = 604_672;

export function newScenario(): Scenario {
  return {
    height: 100, tipTime: mockGenesis, now: mockGenesis, blockSeconds: 600, confirmations: 1, exitDelay: 1024,
    operatorAvailable: true, executed: {}, published: {},
  };
}

export function emptyDoc(): StudioDoc {
  return {
    version: 2, structs: [], definitions: [], cards: [], recipients: [], funding: [], steps: [], assets: [],
    scenario: newScenario(), positions: {},
  };
}

/**
 * Parses a saved or opened document. Beyond its shape, every reference must resolve, since the
 * interface follows references without checking them again.
 */
export function parseDoc(input: unknown): StudioDoc {
  const parsed = StudioDocSchema.safeParse(input);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new Error([issue.path.join("."), issue.message].filter(Boolean).join(": "));
  }
  const doc = parsed.data;
  // A Bitcoin UTXO saved without a height is mined when the file opens, not at whatever the tip is later.
  for (const funding of doc.funding) if (funding.kind === "bitcoin") funding.confirmedAt ??= doc.scenario.height;
  // Canvas items share one namespace. A definition may carry the ID of its card, as an opened version 1 graph does.
  const ids = [...doc.cards, ...doc.steps, ...doc.funding, ...doc.recipients].map((item) => item.id);
  const duplicate = ids.find((entry, index) => ids.indexOf(entry) !== index);
  if (duplicate) throw new Error(`Two items share the ID "${duplicate}".`);
  const cards = new Set(doc.cards.map((card) => card.id));
  const funding = new Set(doc.funding.map((entry) => entry.id));
  const recipients = new Set(doc.recipients.map((entry) => entry.id));
  const missing = (what: string, ref: string) => { throw new Error(`${what} refers to "${ref}", which is not in the file.`); };
  for (const card of doc.cards) {
    const { definition } = card;
    if (definition.kind === "graph" && !doc.definitions.some((entry) => entry.id === definition.id)) missing(`Contract ${card.id}`, definition.id);
    if (card.sameAs !== undefined && (!cards.has(card.sameAs) || rootOf(doc, card).sameAs !== undefined)) missing(`Contract ${card.id}`, card.sameAs);
    if (card.funding !== undefined && !funding.has(card.funding)) missing(`Contract ${card.id}`, card.funding);
  }
  for (const step of doc.steps) {
    if (!step.inputs.length) throw new Error(`Step ${step.id} has no input.`);
    for (const { from } of step.inputs) if (!(from.kind === "card" ? cards : funding).has(from.id)) missing(`Step ${step.id}`, from.id);
    for (const { target } of step.outputs) if (target && !(target.kind === "card" ? cards : recipients).has(target.id)) missing(`Step ${step.id}`, target.id);
  }
  const made = doc.steps.flatMap((step) => step.outputs.flatMap(({ target }) => (target?.kind === "card" ? [target.id] : [])));
  const twice = made.find((entry, index) => made.indexOf(entry) !== index);
  if (twice) throw new Error(`Two outputs create the contract "${twice}".`);
  return doc;
}

export const definitionKey = (ref: DefinitionRef) => (ref.kind === "source" ? `source:${ref.entry}` : `graph:${ref.id}`);

export function allIds(doc: StudioDoc): string[] {
  return [
    ...doc.definitions.flatMap((definition) => [definition.id, definition.exit.id]),
    ...doc.cards.map((card) => card.id), ...doc.recipients.map((recipient) => recipient.id),
    ...doc.funding.map((funding) => funding.id), ...doc.steps.map((step) => step.id),
  ];
}

/** IDs no new step may take: every item's, and a removed step's while an issued asset still names it as its genesis. */
export const takenIds = (doc: StudioDoc) => [...allIds(doc), ...doc.assets.flatMap(({ origin }) => (origin.kind === "issued" ? [origin.step] : []))];

export function unused(prefix: string, taken: readonly string[], start = 1): string {
  let index = start;
  while (taken.includes(`${prefix}${index}`)) index += 1;
  return `${prefix}${index}`;
}

export const cardOf = (doc: StudioDoc, cardId: string) => doc.cards.find((card) => card.id === cardId);

export function graphDefinitionOf(doc: StudioDoc, { definition }: ContractCard): GraphDefinition | undefined {
  return definition.kind === "graph" ? doc.definitions.find((entry) => entry.id === definition.id) : undefined;
}

/** The card whose bindings a successor shares. */
export function rootOf(doc: StudioDoc, card: ContractCard): ContractCard {
  let current = card;
  for (let depth = 0; current.sameAs && depth < doc.cards.length; depth++) {
    const next = cardOf(doc, current.sameAs);
    if (!next) break;
    current = next;
  }
  return current;
}

export function producerOf(doc: StudioDoc, cardId: string): { step: Step; index: number } | undefined {
  for (const step of doc.steps) {
    const index = step.outputs.findIndex(({ target }) => target?.kind === "card" && target.id === cardId);
    if (index >= 0) return { step, index };
  }
}

export function consumersOf(doc: StudioDoc, kind: "card" | "funding", refId: string): { step: Step; index: number }[] {
  return doc.steps.flatMap((step) => step.inputs.flatMap(({ from }, index) =>
    from.kind === kind && from.id === refId ? [{ step, index }] : []));
}

export type HoldingSource = "step" | "funding" | "assumed";

/** What a card's output holds and where that value comes from. */
export function holdingOf(doc: StudioDoc, card: ContractCard): Holding & { source: HoldingSource; from?: string } {
  const produced = producerOf(doc, card.id);
  if (produced) {
    const { sats, assets } = produced.step.outputs[produced.index];
    return { sats, assets, source: "step", from: produced.step.id };
  }
  const funding = doc.funding.find(({ id: fundingId }) => fundingId === card.funding);
  if (funding) return { sats: funding.sats, assets: funding.assets, source: "funding", from: funding.id };
  return { ...card.assumed, source: "assumed" };
}

export function inputHolding(doc: StudioDoc, { from }: StepInput): Holding {
  if (from.kind === "funding") {
    const funding = doc.funding.find(({ id: fundingId }) => fundingId === from.id);
    return { sats: funding?.sats ?? "0", assets: funding?.assets ?? [] };
  }
  const card = cardOf(doc, from.id);
  return card ? holdingOf(doc, card) : { sats: "0", assets: [] };
}

export interface Expiry {
  /** Unix seconds. */
  at: number;
  /** The funding input or step whose batch the output belongs to. */
  batch: string;
  /** `set`: entered or confirmed. `assumed`: one batch lifetime from the scenario's start. `estimated`: its batch has not confirmed. */
  basis: "set" | "assumed" | "estimated";
}

/** When a virtual output expires. Boarding and renewal start a batch; an Arkade transaction keeps the earliest expiry it spends, as arkd does. */
export function expiryOf(doc: StudioDoc, from: StepInput["from"], seen = new Set<string>()): Expiry | undefined {
  const lifetime = doc.scenario.batchLifetime ?? defaultBatchLifetime;
  const ofFunding = (funding: FundingInput | undefined): Expiry | undefined => (funding?.kind !== "arkade" ? undefined
    : { at: funding.expiresAt ?? mockGenesis + lifetime, batch: funding.id, basis: funding.expiresAt === undefined ? "assumed" : "set" });
  if (from.kind === "funding") return ofFunding(doc.funding.find(({ id }) => id === from.id));
  const card = cardOf(doc, from.id);
  if (!card || seen.has(card.id)) return undefined;
  seen.add(card.id);
  const produced = producerOf(doc, card.id);
  if (!produced) return card.funding ? ofFunding(doc.funding.find(({ id }) => id === card.funding)) : { at: mockGenesis + lifetime, batch: card.id, basis: "assumed" };
  const { step } = produced;
  if (step.scope === "exit" || (step.scope === "batch" && step.outputs[produced.index].onchain)) return undefined;
  if (step.scope !== "arkade") {
    const confirmed = doc.scenario.executed[step.id];
    return { at: (confirmed?.time ?? doc.scenario.now) + lifetime, batch: step.id, basis: confirmed ? "set" : "estimated" };
  }
  const inherited = step.inputs.flatMap((input) => expiryOf(doc, input.from, seen) ?? []);
  return inherited.length ? inherited.reduce((earliest, next) => (next.at < earliest.at ? next : earliest)) : undefined;
}

/** An output is expired once the clock is past its expiry, as arkd's `IsExpired` reads it. */
export const isExpired = (expiry: Expiry, now: number) => now > expiry.at;

/** A Unix time as a date. A number no date can hold is shown as it is, since a field may hold one while it is typed. */
export const stamp = (seconds: number) => (Math.abs(seconds) <= 8_640_000_000_000
  ? `${new Date(seconds * 1000).toISOString().replace("T", " ").slice(0, 16)} UTC` : `Unix time ${seconds}`);

/** The funding input a step input spends directly: itself, or the one assigned to a contract no step creates. */
export function fundingOf(doc: StudioDoc, from: StepInput["from"]): FundingInput | undefined {
  const id = from.kind === "funding" ? from.id : producerOf(doc, from.id) ? undefined : cardOf(doc, from.id)?.funding;
  return doc.funding.find((entry) => entry.id === id);
}

/** The output an input spends. A funding input and the contract it funds name one output. */
export function coinOf(doc: StudioDoc, from: StepInput["from"]): string {
  const funding = fundingOf(doc, from);
  // Two funding inputs read from one observed outpoint are one output too.
  return funding ? funding.outpoint ?? funding.id : from.id;
}

export function spendersOf(doc: StudioDoc, from: StepInput["from"]): { step: Step; index: number }[] {
  const coin = coinOf(doc, from);
  return doc.steps.flatMap((step) => step.inputs.flatMap((input, index) => (coinOf(doc, input.from) === coin ? [{ step, index }] : [])));
}

/** A batch's sweep: confirmed in the scenario, at a height, or reported by the snapshot its funding input was read from. */
export function sweptOf(doc: StudioDoc, batch: string): { height?: number } | undefined {
  return doc.scenario.swept?.[batch] ?? (doc.funding.find(({ id }) => id === batch)?.state === "swept" ? {} : undefined);
}

/**
 * Whether the output an input spends is an ordinary Bitcoin output and not a virtual one in a batch: a Bitcoin UTXO, what it
 * funds, and what an exit, a collaborative exit or an onchain transaction creates. A missing item or a loop reads as virtual, the layout with an anchor.
 */
export function isOnchain(doc: StudioDoc, from: StepInput["from"], path: readonly string[] = [], known = new Map<string, boolean>()): boolean {
  const bitcoin = (id?: string) => doc.funding.find((entry) => entry.id === id)?.kind === "bitcoin";
  if (from.kind === "funding") return bitcoin(from.id);
  const card = cardOf(doc, from.id);
  if (!card || path.includes(card.id)) return false;
  const produced = producerOf(doc, card.id);
  if (!produced) return bitcoin(card.funding);
  const { step, index } = produced;
  return step.scope === "exit" || (step.scope === "batch" && step.outputs[index].onchain === true) || onchainStep(doc, step, [...path, card.id], known);
}

/** An Arkade transaction that spends ordinary Bitcoin outputs, which Bitcoin confirms. With any virtual input it executes offchain. `known`: steps this call has classified already. */
export function onchainStep(doc: StudioDoc, step: Step, path: readonly string[] = [], known = new Map<string, boolean>()): boolean {
  if (step.scope !== "arkade") return false;
  if (!known.has(step.id)) known.set(step.id, step.inputs.every(({ from }) => isOnchain(doc, from, path, known)));
  return known.get(step.id)!;
}

/** What a batch step does. A Bitcoin UTXO boards, a virtual output is renewed into the new batch, and an onchain output leaves it in a collaborative exit. */
export function batchFlows(doc: StudioDoc, step: Step): ("boarding" | "renewal" | "collaborative exit")[] {
  if (step.scope !== "batch") return [];
  const kinds = step.inputs.map(({ from }) => isOnchain(doc, from));
  const stays = step.outputs.some(({ onchain }) => !onchain);
  return [
    ...(kinds.includes(true) ? ["boarding" as const] : []), ...(kinds.includes(false) && stays ? ["renewal" as const] : []),
    ...(step.outputs.some(({ onchain }) => onchain) ? ["collaborative exit" as const] : []),
  ];
}

export const noAssetMove = "Arkade does not yet move assets between onchain and virtual outputs.";

/**
 * What a batch's finalization asks of an input once the registration proof showed it can be spent. A virtual output that could still be
 * unrolled is forfeited, as arkd's `RequiresForfeit` reads it. The commitment transaction spends a Bitcoin UTXO or an unrolled output itself.
 */
export function finalizationOf(doc: StudioDoc, { from }: StepInput): "forfeit" | "commitment" | "none" {
  const coin = coinOf(doc, from);
  const unrolled = fundingOf(doc, from)?.state === "unrolled" || Object.keys(doc.scenario.published).some((id) => coinOf(doc, { kind: "card", id }) === coin);
  if (unrolled || isOnchain(doc, from)) return "commitment";
  const expiry = expiryOf(doc, from);
  return expiry && sweptOf(doc, expiry.batch) ? "none" : "forfeit";
}

/** The same in words. Studio builds neither the forfeit nor the commitment transaction, so this states a requirement and checks nothing. */
export function finalizationNote(doc: StudioDoc, input: StepInput): string {
  const need = finalizationOf(doc, input);
  if (need === "none") return "Needs no forfeit: its batch was swept, so the operator already holds this output.";
  const [what, signed] = need === "forfeit" ? ["a forfeit, the transaction that gives this output to the operator once the commitment transaction confirms", "It"]
    : ["no forfeit: the commitment transaction spends this output itself", "That input"];
  return input.from.kind === "funding" ? `Needs ${what}. ${signed} is signed by its wallet.`
    : `Needs ${what}. ${signed} is signed through the same path, and the operator signs only for a registration proof in which that path passed.`;
}

/** When the onchain output an input spends confirmed, which a relative lock counts from. A Bitcoin UTXO stores a height, so its time is that many block intervals before the tip. */
export function confirmationOf(doc: StudioDoc, from: StepInput["from"]): { height: number; time: number } | undefined {
  const { scenario } = doc;
  if (from.kind === "card" && scenario.published[from.id]) return scenario.published[from.id];
  const funding = fundingOf(doc, from);
  if (funding?.kind === "bitcoin") {
    const height = funding.confirmedAt ?? scenario.height;
    return height > scenario.height ? undefined : { height, time: scenario.tipTime - (scenario.height - height) * scenario.blockSeconds };
  }
  const produced = from.kind === "card" ? producerOf(doc, from.id) : undefined;
  return produced && isOnchain(doc, from) ? scenario.executed[produced.step.id] : undefined;
}

/** Why a step cannot spend an input where its output is, if it cannot. */
export function misplaced(doc: StudioDoc, step: Step, { from }: StepInput): string | undefined {
  const onchain = isOnchain(doc, from);
  // A Bitcoin UTXO boards from a wallet, or from a contract through its operator-enforced path.
  if (step.scope === "batch") return onchain && inputHolding(doc, { from, witness: {} }).assets.length ? `It holds assets, and a boarding moves sats only: ${noAssetMove}` : undefined;
  if (step.scope === "exit" || onchain === isOnchain(doc, step.inputs[0].from)) return undefined;
  return onchain
    ? "It is an onchain output, and input 0 of this step is a virtual output. One Arkade transaction spends one kind: board it in a batch first, or spend it in a transaction of its own."
    : "It is a virtual output, and input 0 of this step is an onchain output. One Arkade transaction spends one kind: take it onchain first, in a collaborative exit or a Bitcoin exit, or spend it in a transaction of its own.";
}

/** Inputs a step cannot spend where their outputs are, and assets a collaborative exit would take onchain. */
export function fundingIssues(doc: StudioDoc): PlanIssue[] {
  return doc.steps.flatMap((step) => [...step.inputs.flatMap((input, index): PlanIssue[] => {
    const reason = misplaced(doc, step, input);
    if (!reason) return [];
    const { from } = input;
    const funding = from.kind === "funding" ? doc.funding.find(({ id }) => id === from.id) : undefined;
    return [{ severity: "error", code: "funding-kind", ids: [step.id, from.id], message: `${stepTitle(doc, step)}: input ${index}${funding ? `, ${funding.label}` : ""}: ${reason}` }];
  }), ...step.outputs.flatMap(({ onchain, assets }, index): PlanIssue[] => (step.scope === "batch" && onchain && assets.length
    ? [{ severity: "error", code: "funding-kind", ids: [step.id], message: `${stepTitle(doc, step)}: output ${index}: It leaves in a collaborative exit and holds assets. ${noAssetMove}` }] : []))]);
}

/** A registration proof puts its message in input 0, so a renewal's step input k is transaction input k + 1. */
export const inputOffset = (step: Step) => (step.scope === "batch" ? 1 : 0);

/** A step's name, numbered when another step shares it, so two are never shown alike. */
export function stepTitle(doc: StudioDoc, step: Step): string {
  const same = doc.steps.filter(({ name }) => name === step.name);
  return same.length > 1 ? `${step.name} #${same.findIndex(({ id }) => id === step.id) + 1}` : step.name;
}

/** An input whose path this step defines: a graph-authored contract spent through a path it does not name. */
export const definesPath = (doc: StudioDoc, { from, path }: StepInput) =>
  from.kind === "card" && path === undefined && cardOf(doc, from.id)?.definition.kind === "graph";

export const definesNote = "Only an Arkade transaction step defines a path. A batch uses the contract's renewal path, and an exit its exit path.";

/** A step that defines a path. Its other inputs, wallet inputs or imported contracts, are external to that path. */
export const isGraphStep = (doc: StudioDoc, step: Step): boolean => step.inputs.some((input) => definesPath(doc, input));

/** The definitions a step generates a path in, in input order. */
export const pathSources = (doc: StudioDoc, step: Step): GraphDefinition[] =>
  step.inputs.flatMap((input) => (definesPath(doc, input) ? [graphDefinitionOf(doc, cardOf(doc, input.from.id)!)!] : []));

function place(doc: StudioDoc, itemId: string, position?: Point) {
  if (position) doc.positions[itemId] = position;
}

export function addGraphContract(doc: StudioDoc, position?: Point): string {
  const taken = allIds(doc);
  const definitionId = unused("contract-", taken);
  const name = unused("Vault", doc.definitions.map((definition) => definition.name));
  doc.definitions.push({
    id: definitionId, name, state: [{ name: "owner", type: "pubkey" }],
    exit: { id: unused(`${definitionId}-exit-`, taken), key: "owner", delay: { kind: "operator" } },
  });
  const cardId = unused("card-", taken);
  doc.cards.push({ id: cardId, definition: { kind: "graph", id: definitionId }, bindings: {}, assumed: { sats: "10000", assets: [] } });
  place(doc, cardId, position);
  return cardId;
}

export function addSourceContract(doc: StudioDoc, entry: string, bindings: Record<string, Value>, position?: Point): string {
  const cardId = unused("card-", allIds(doc));
  doc.cards.push({ id: cardId, definition: { kind: "source", entry }, bindings, assumed: { sats: "10000", assets: [] } });
  place(doc, cardId, position);
  return cardId;
}

/** A further output locked by the same definition and bindings. */
export function addSuccessor(doc: StudioDoc, cardId: string, position?: Point): string {
  const card = cardOf(doc, cardId)!;
  const next = unused("card-", allIds(doc));
  doc.cards.push({ id: next, definition: card.definition, bindings: {}, sameAs: rootOf(doc, card).id, assumed: { sats: "10000", assets: [] } });
  place(doc, next, position);
  return next;
}

export function addRecipient(doc: StudioDoc, position?: Point): string {
  const recipientId = unused("recipient-", allIds(doc));
  doc.recipients.push({ id: recipientId, label: `Recipient ${doc.recipients.length + 1}`, outputKey: "" });
  place(doc, recipientId, position);
  return recipientId;
}

export const fundingLabel = (kind: FundingInput["kind"]) => (kind === "bitcoin" ? "Bitcoin UTXO" : "Arkade virtual output");

/** A label nobody chose follows the kind, so it never names the other one. */
export function setFundingKind(funding: FundingInput, kind: FundingInput["kind"]) {
  if (funding.label === fundingLabel(funding.kind)) funding.label = fundingLabel(kind);
  funding.kind = kind;
}

export function addFunding(doc: StudioDoc, kind: FundingInput["kind"], position?: Point): string {
  const fundingId = unused("funding-", allIds(doc));
  doc.funding.push({
    id: fundingId, label: fundingLabel(kind), kind, origin: "fixture",
    sats: "10000", assets: [], packets: [], ...(kind === "bitcoin" ? { confirmedAt: doc.scenario.height } : {}),
  });
  place(doc, fundingId, position);
  return fundingId;
}

export function defaultGuard(definition: GraphDefinition): Guard {
  const names = definition.state.map(({ name }) => name);
  const signature = names.includes("ownerSig") ? unused("ownerSig", names) : "ownerSig";
  return { witness: [{ name: signature, type: "signature" }], authorization: { signature, key: definition.exit.key } };
}

export interface OutputSeed { sats?: string }

/** A step that spends one card. Without a `path`, a graph-authored card gets a new path named after the step. */
export function addStep(doc: StudioDoc, cardId: string, path: string | undefined, scope: Step["scope"], outputs: OutputSeed[]): string {
  const card = cardOf(doc, cardId)!;
  const stepId = unused("step-", takenIds(doc));
  const definition = graphDefinitionOf(doc, card);
  const { sats, assets } = holdingOf(doc, card);
  doc.steps.push({
    id: stepId, name: path ?? unused("spend", doc.steps.map((step) => step.name)), scope,
    inputs: [{ from: { kind: "card", id: cardId }, witness: {}, ...(path === undefined ? (definition ? { guard: defaultGuard(definition) } : {}) : { path }) }],
    // A new step carries everything forward in output 0, so nothing is lost until the user says so.
    outputs: outputs.map((seed, index) => ({ sats: seed.sats ?? (index === 0 ? sats : "330"), assets: index === 0 && scope !== "exit" ? structuredClone(assets) : [] })),
    ops: [], packets: [],
  });
  return stepId;
}

/** A batch step for a wallet's own output: a Bitcoin UTXO boards, and a virtual output leaves in a collaborative exit. */
export function addWalletBatch(doc: StudioDoc, fundingId: string): string {
  const funding = doc.funding.find(({ id }) => id === fundingId)!;
  const name = funding.kind === "bitcoin" ? "boarding" : "offboard";
  const [named, taken] = [`${name}-${fundingId}`, takenIds(doc)];
  const stepId = taken.includes(named) ? unused(`${named}-`, taken, 2) : named;
  doc.steps.push({
    id: stepId, name, scope: "batch", ops: [], packets: [],
    inputs: [{ from: { kind: "funding", id: fundingId }, witness: {} }],
    outputs: [{ sats: funding.sats, assets: [], ...(funding.kind === "bitcoin" ? {} : { onchain: true }) }],
  });
  return stepId;
}

/** Removes one input. The packet state names its input by position, so it moves with that input or goes with it. */
export function removeInput(step: Step, index: number) {
  step.inputs.splice(index, 1);
  if (step.state?.input === index) delete step.state;
  else if (step.state && step.state.input > index) step.state.input -= 1;
}

/** Takes the hashlock off an input's path, with the witness and the constructor field it used when nothing else needs them. */
export function clearHashlock(doc: StudioDoc, input: StepInput) {
  const lock = input.guard?.hashlock;
  const card = cardOf(doc, input.from.id);
  const definition = card && graphDefinitionOf(doc, card);
  if (!input.guard || !lock || !definition) return;
  const guard = input.guard;
  delete guard.hashlock;
  if (guard.authorization.signature !== lock.preimage && !guard.equals?.some(({ witness }) => witness === lock.preimage)) {
    guard.witness = guard.witness.filter(({ name }) => name !== lock.preimage);
    delete input.witness[lock.preimage];
  }
  const cards = doc.cards.filter((entry) => entry.definition.kind === "graph" && entry.definition.id === definition.id);
  const names = (values: readonly GraphValue[] = []) => values.some((value) => value.kind === "state" && value.field === lock.digest);
  // The field stays while a card holds a value for it or a guard or an argument names it.
  const valued = cards.some(({ bindings }) => (bindings[lock.digest] ?? "") !== "");
  const named = doc.steps.some((step) => step.outputs.some((output) => names(output.arguments)) || step.inputs.some(({ guard: other }) =>
    other?.hashlock?.digest === lock.digest || other?.equals?.some(({ state }) => state === lock.digest) || (other?.peer?.kind === "contract" && names(other.peer.arguments))));
  // Constructor arguments are positional, so it also stays while any are spelled out for this contract, on an output or as a peer.
  const own = (id?: string) => cards.some((entry) => entry.id === id);
  const spelled = doc.steps.some((step) => step.outputs.some(({ target, arguments: given }) => given !== undefined && own(target?.id))
    || step.inputs.some(({ from, guard: other }) => other?.peer?.kind === "contract" && own(from.id)));
  if (!valued && !named && !spelled) definition.state = definition.state.filter(({ name }) => name !== lock.digest);
}

export function removeItem(doc: StudioDoc, itemId: string) {
  const dropInput = (kind: "card" | "funding") => {
    // From the last input down, so a step that names the item twice keeps its positions right.
    for (const step of doc.steps) for (let index = step.inputs.length - 1; index >= 0; index -= 1) {
      const { from } = step.inputs[index];
      if (from.kind === kind && from.id === itemId) removeInput(step, index);
    }
    doc.steps = doc.steps.filter((step) => step.inputs.length > 0);
  };
  const dropTarget = (kind: "card" | "recipient") => {
    for (const step of doc.steps) for (const output of step.outputs) {
      if (output.target?.kind === kind && output.target.id === itemId) delete output.target;
    }
  };
  const card = cardOf(doc, itemId);
  if (card) {
    doc.cards = doc.cards.filter((entry) => entry.id !== itemId);
    // Its successors shared its values: the first keeps them and the others follow that one.
    const [heir, ...others] = doc.cards.filter((other) => other.sameAs === itemId);
    if (heir) {
      delete heir.sameAs;
      heir.bindings = card.bindings;
      for (const other of others) other.sameAs = heir.id;
    }
    dropInput("card");
    dropTarget("card");
    const { definition } = card;
    if (definition.kind === "graph" && !doc.cards.some((entry) => entry.definition.kind === "graph" && entry.definition.id === definition.id)) {
      doc.definitions = doc.definitions.filter((entry) => entry.id !== definition.id);
    }
  }
  if (doc.recipients.some((entry) => entry.id === itemId)) {
    doc.recipients = doc.recipients.filter((entry) => entry.id !== itemId);
    dropTarget("recipient");
  }
  if (doc.funding.some((entry) => entry.id === itemId)) {
    doc.funding = doc.funding.filter((entry) => entry.id !== itemId);
    for (const entry of doc.cards) if (entry.funding === itemId) delete entry.funding;
    dropInput("funding");
  }
  doc.steps = doc.steps.filter((step) => step.id !== itemId);
  // A step that lost its last input went too. Every record of an item that is gone is dropped, since a later item can reuse its ID.
  const alive = new Set(allIds(doc));
  for (const records of [doc.positions, doc.scenario.executed, doc.scenario.published, doc.scenario.swept ?? {}]) {
    for (const key of Object.keys(records)) if (!alive.has(key)) delete records[key];
  }
}

function literalFor(type: string): GraphValue {
  if (type === "int") return { kind: "literal", value: "0" };
  if (type === "bool") return { kind: "literal", value: false };
  if (type === "bytes20") return { kind: "literal", value: "00".repeat(20) };
  if (type === "bytes32") return { kind: "literal", value: "00".repeat(32) };
  return { kind: "literal", value: "" };
}

/** Successor arguments default to the fields every spent definition shares by name and type. */
export function defaultArguments(target: GraphDefinition, sources: readonly GraphDefinition[]): GraphValue[] {
  const shared = (candidate: StateField) => sources.length > 0 && sources.every((source) =>
    source.state.some((entry) => entry.name === candidate.name && entry.type === candidate.type));
  return target.state.map((entry) => {
    if (shared(entry)) return { kind: "state", field: entry.name };
    const sameType = sources[0]?.state.find((candidate) => candidate.type === entry.type && shared(candidate));
    return sameType ? { kind: "state", field: sameType.name } : literalFor(entry.type);
  });
}

/** What a generated path needs to construct a contract it does not author. */
export interface ImportedContract { name: string; parameters: readonly StateField[] }

/** A value the successor's own card sets is a literal; otherwise a same-named field every spent contract has. */
function importArguments(parameters: readonly StateField[], bindings: Readonly<Record<string, Value>>, sources: readonly GraphDefinition[]): (GraphValue | undefined)[] {
  return parameters.map(({ name, type }): GraphValue | undefined => {
    const bound = bindings[name];
    if (typeof bound === "boolean" || (typeof bound === "string" && bound !== "")) {
      return { kind: "literal", value: type === "bool" ? bound === true || bound === "true" : bound };
    }
    const shared = sources.length > 0 && sources.every((source) => source.state.some((field) => field.name === name && field.type === type));
    return shared ? { kind: "state", field: name } : undefined;
  });
}

/**
 * Graph IR for the graph-authored definitions and the steps that define their paths. Steps the IR
 * cannot express are reported and left out, so the rest still compiles. `imported` describes an
 * Explorer contract once it has compiled.
 */
export function deriveGraph(doc: StudioDoc, imported?: (entry: string) => ImportedContract | undefined): { graph: GraphIR | null; issues: PlanIssue[] } {
  const issues: PlanIssue[] = [];
  const skip = (step: Step, code: string, message: string) => { issues.push({ severity: "error", code, message, ids: [step.id] }); };
  const definitionOf = (cardId: string) => {
    const card = cardOf(doc, cardId);
    return card && graphDefinitionOf(doc, card);
  };
  const assets = new Map<string, GraphIR["assets"][number]>();
  const bound = new Map(doc.definitions.map((definition) => [definition.id, new Set<string>()]));
  const destinations = new Map<string, GraphIR["destinations"][number]>();
  const transitions: TransitionEdge[] = [];

  for (const step of doc.steps) {
    // A step with an input it cannot spend is reported by `fundingIssues`, and no path is generated from it.
    if (!isGraphStep(doc, step) || step.inputs.some((input) => misplaced(doc, step, input))) continue;
    if (step.scope !== "arkade") { skip(step, "path-scope", `${stepTitle(doc, step)}: ${definesNote}`); continue; }
    const defining = step.inputs.map((input) => (definesPath(doc, input) ? definitionOf(input.from.id) : undefined));
    const inputCards = step.inputs.flatMap((input, index) => (defining[index] ? [cardOf(doc, input.from.id)!] : []));
    const sources = pathSources(doc, step);
    // An asset this step issues has no ID yet; its path names the issued group instead.
    const issued = doc.assets.filter(({ id, origin }) => origin.kind === "issued" && origin.step === step.id &&
      step.outputs.some((output) => output.assets.some(({ asset }) => asset === id)));
    const useAssets = (allocations: readonly { asset: string }[], definition?: GraphDefinition) => allocations.every(({ asset }) => {
      if (issued.some(({ id }) => id === asset)) return true;
      const entry = doc.assets.find((candidate) => candidate.id === asset);
      if (entry?.origin.kind !== "external") return false;
      assets.set(asset, { id: asset, txid: entry.origin.txid, gidx: entry.origin.gidx });
      if (definition) bound.get(definition.id)!.add(asset);
      return true;
    });
    let derivable = true;
    const inputs: TransitionInput[] = step.inputs.map((input, index) => {
      const { sats, assets: held } = inputHolding(doc, input);
      const definition = defining[index];
      derivable &&= useAssets(held, definition);
      return definition ? { actor: definition.id, sats, assets: held, ...(input.guard ?? defaultGuard(definition)) }
        : { external: input.from.id, sats, assets: held };
    });
    const outputs: TransitionEdge["outputs"] = [];
    for (const [index, output] of step.outputs.entries()) {
      const { target } = output;
      if (!target) {
        issues.push({ severity: "info", code: "unresolved-output", message: `${stepTitle(doc, step)}: choose a recipient for output ${index}.`, ids: [step.id] });
        derivable = false;
        continue;
      }
      if (target.kind === "recipient") {
        const recipient = doc.recipients.find((entry) => entry.id === target.id)!;
        if (!/^[0-9a-f]{64}$/i.test(recipient.outputKey)) {
          // Generated source can be exported, so it never carries a stand-in for a key nobody holds: the path waits for the key.
          issues.push(recipient.outputKey
            ? { severity: "error", code: "invalid-recipient", ids: [recipient.id, step.id], message: `${recipient.label}: a Taproot output key is 64 hex characters (32 bytes).` }
            : { severity: "info", code: "pending-recipient", ids: [step.id, recipient.id], message: `${stepTitle(doc, step)}: output ${index} pays ${recipient.label}, whose key is not set. Enter the key to generate this path.` });
          derivable = false;
          continue;
        }
        destinations.set(recipient.id, { id: recipient.id, outputKey: recipient.outputKey });
        derivable &&= useAssets(output.assets);
        outputs.push({ target: { kind: "destination", id: recipient.id }, sats: output.sats, assets: output.assets });
        continue;
      }
      const card = cardOf(doc, target.id)!;
      const definition = definitionOf(card.id);
      if (!definition) {
        const entry = card.definition.kind === "source" ? card.definition.entry : "";
        const contract = imported?.(entry);
        // A field of the spent contract that the output names wins over one inferred by name. A literal always comes from the card, where it is edited.
        const args = (contract ? importArguments(contract.parameters, rootOf(doc, card).bindings, sources) : [])
          .map((inferred, at) => (output.arguments?.[at]?.kind === "state" ? output.arguments[at] : inferred));
        const pending = contract?.parameters.filter((_, at) => !args[at]).map(({ name }) => name) ?? [];
        if (!contract || pending.length) {
          skip(step, "imported-successor", !contract ? `${stepTitle(doc, step)}: output ${index} constructs ${entry}, which has not compiled.`
            : `${stepTitle(doc, step)}: output ${index} constructs ${contract.name}, and the generated path must fix its script. Set ${pending.join(", ")} on that contract, or give every spent contract a field of the same name and type.`);
          derivable = false;
          continue;
        }
        derivable &&= useAssets(output.assets);
        outputs.push({
          target: { kind: "import", file: entry, contract: contract.name, parameters: contract.parameters.map(({ name, type }) => ({ name, type })), arguments: args as GraphValue[] },
          sats: output.sats, assets: output.assets,
        });
        continue;
      }
      const minted = issued.find(({ id }) => output.assets.some(({ asset }) => asset === id));
      if (minted) {
        // The asset's ID does not exist when the successor's source is generated, so no path of it could spend the output.
        skip(step, "issued-to-graph", `${stepTitle(doc, step)}: output ${index} gives ${minted.label}, which this step issues, to a graph-authored contract. No generated path could name it afterwards. Send it to a recipient or an Explorer contract.`);
        derivable = false;
        continue;
      }
      derivable &&= useAssets(output.assets, definition);
      const kept = inputCards.find((spent) => rootOf(doc, spent).id === rootOf(doc, card).id);
      outputs.push({
        target: kept ? { kind: "preserve", actor: definition.id }
          : { kind: "actor", id: definition.id, arguments: output.arguments ?? defaultArguments(definition, sources) },
        sats: output.sats, assets: output.assets,
      });
    }
    const supply = step.ops.flatMap(({ asset, kind, amount }) => (kind === "issue" ? [] : [{ asset, kind, amount }]));
    derivable &&= useAssets(supply) && useAssets(issued.flatMap(({ control }) => (control ? [{ asset: control }] : [])));
    if (!derivable) {
      if (!issues.some((issue) => issue.ids.includes(step.id))) {
        skip(step, "draft-asset", `${stepTitle(doc, step)}: a graph-authored path needs concrete asset IDs. Assets issued on the graph resolve only after their genesis step.`);
      }
      continue;
    }
    transitions.push({
      id: step.id, name: step.name, ...(step.notBefore === undefined ? {} : { notBefore: step.notBefore }),
      ...(onchainStep(doc, step) ? { onchain: true } : {}), inputs, outputs,
      ...(supply.length ? { supply } : {}),
      ...(issued.length ? { issues: issued.map(({ id, control }) => ({ id, ...(control ? { control } : {}) })) } : {}),
    });
  }

  if (!doc.definitions.length) return { graph: null, issues };
  return {
    issues,
    graph: {
      version: 1,
      ...(doc.structs.length ? { structs: doc.structs } : {}),
      assets: [...assets.values()],
      actors: doc.definitions.map((definition) => ({ ...definition, assetBindings: [...bound.get(definition.id)!] })),
      destinations: [...destinations.values()],
      transitions,
    },
  };
}

/** A plan for a version 1 graph file: one card per actor, plus a successor card for each preserved output. */
export function fromGraph(graph: GraphIR): StudioDoc {
  const doc = emptyDoc();
  doc.structs = graph.structs ?? [];
  doc.assets = graph.assets.map(({ id: assetId, txid, gidx }) => ({ id: assetId, label: assetId, origin: { kind: "external", txid, gidx } }));
  doc.recipients = graph.destinations.map(({ id: recipientId, outputKey }) => ({ id: recipientId, label: recipientId, outputKey }));
  for (const { assetBindings: _, ...definition } of graph.actors) {
    doc.definitions.push(definition);
    doc.cards.push({ id: definition.id, definition: { kind: "graph", id: definition.id }, bindings: {}, assumed: { sats: "10000", assets: [] } });
  }
  const holdings = new Map<string, string>();
  const constructed = new Set<string>();
  const preserved = new Set<string>();
  // An output is onchain or virtual as well as an amount, so a path of each kind gets its own card at one amount.
  const marked = new Set(graph.transitions.flatMap(({ id, onchain }) => (onchain ? [id] : [])));
  const holding = (sats: string, assets: readonly Allocation[], onchain: boolean) => JSON.stringify([sats, assets, onchain]);
  // A transition keeps its ID as a step, so no card made here may take the ID of one, including one still to come.
  const steps = new Set(graph.transitions.map(({ id }) => id));
  const taken = () => [...allIds(doc), ...steps];
  const settled = (id: string) => {
    const card = cardOf(doc, id)!;
    if (steps.has(id)) card.id = unused("card-", taken());
    return card;
  };
  for (const edge of graph.transitions) {
    const spent = edge.inputs.map((slot): StepInput["from"] => {
      const { sats, assets } = slot;
      if (!isActorInput(slot)) {
        // An external slot is named within its transition, so each one is its own funding input.
        const id = taken().includes(slot.external) ? unused(`${slot.external}-`, taken(), 2) : slot.external;
        doc.funding.push({ id, label: slot.external, origin: "fixture", sats, assets, packets: [], ...(edge.onchain ? { kind: "bitcoin", confirmedAt: doc.scenario.height } : { kind: "arkade" }) });
        return { kind: "funding", id };
      }
      // Paths of one actor can spend different holdings. Each holding is its own output of that contract, sharing its values.
      const held = holding(sats, assets, marked.has(edge.id));
      // An earlier output that constructs this actor with the same holding is the output this path spends.
      const made = (ids: Set<string>) => [...ids].map((id) => cardOf(doc, id)!).find((card) => {
        const built = card.definition.kind === "graph" && card.definition.id === slot.actor ? producerOf(doc, card.id) : undefined;
        return built !== undefined && holding(built.step.outputs[built.index].sats, built.step.outputs[built.index].assets, marked.has(built.step.id)) === held;
      });
      const instances = doc.cards.filter((card) => rootOf(doc, card).id === slot.actor && !producerOf(doc, card.id));
      // An output a path preserved is spent only at a holding no unproduced output has: at the same holding the paths are alternatives.
      const chained = made(constructed) ?? (instances.some(({ id }) => holdings.get(id) === held) ? undefined : made(preserved));
      const card = chained ?? instances.find(({ id }) => holdings.get(id) === held) ?? instances.find(({ id }) => !holdings.has(id)) ?? settled(addSuccessor(doc, slot.actor));
      holdings.set(card.id, held);
      if (!chained) card.assumed = { sats, assets };
      if (!chained && edge.onchain && !card.funding) {
        card.funding = unused("funding-", taken());
        doc.funding.push({ id: card.funding, label: fundingLabel("bitcoin"), kind: "bitcoin", origin: "fixture", sats, assets, packets: [], confirmedAt: doc.scenario.height });
      }
      return { kind: "card", id: card.id };
    });
    for (const { id: issue, control } of edge.issues ?? []) {
      doc.assets.push({ id: issue, label: issue, origin: { kind: "issued", step: edge.id }, ...(control ? { control } : {}) });
    }
    const allocated = (asset: string) => edge.outputs.flatMap(({ assets }) => assets).reduce((sum, entry) => (entry.asset === asset ? sum + BigInt(entry.amount) : sum), 0n);
    doc.steps.push({
      id: edge.id, name: edge.name, scope: "arkade", packets: [],
      ops: [...(edge.supply ?? []), ...(edge.issues ?? []).map(({ id: issue }) => ({ asset: issue, kind: "issue" as const, amount: String(allocated(issue)) }))],
      ...(edge.notBefore === undefined ? {} : { notBefore: edge.notBefore }),
      inputs: edge.inputs.map((slot, at) => {
        if (!isActorInput(slot)) return { from: spent[at], witness: {} };
        const { actor: _actor, sats: _sats, assets: _assets, ...guardOf } = slot;
        return { from: spent[at], guard: guardOf, witness: {} };
      }),
      outputs: edge.outputs.map(({ target, sats, assets }) => {
        if (target.kind === "destination") return { target: { kind: "recipient", id: target.id }, sats, assets };
        if (target.kind === "actor") {
          // A card is one output. The actor's own card is the first output that constructs it, unless a path spends that card at another
          // holding or in this same transition; any other output gets a card of its own.
          const free = !constructed.has(target.id) && !spent.some(({ id }) => id === target.id) && [undefined, holding(sats, assets, marked.has(edge.id))].includes(holdings.get(target.id));
          const id = free ? target.id : unused("card-", taken());
          if (!free) doc.cards.push({ id, definition: { kind: "graph", id: target.id }, bindings: {}, assumed: { sats: "10000", assets: [] } });
          // The new card is recorded, not the actor: a later output at the holding a listed path spends must still become that path's input.
          constructed.add(id);
          return { target: { kind: "card", id }, sats, assets, arguments: target.arguments };
        }
        if (target.kind === "import") {
          const literals = target.parameters.flatMap(({ name }, at) => {
            const argument = target.arguments[at];
            return argument?.kind === "literal" ? [[name, argument.value as Value] as const] : [];
          });
          const named = target.arguments.some(({ kind }) => kind === "state");
          return { target: { kind: "card", id: settled(addSourceContract(doc, target.file, Object.fromEntries(literals))).id }, sats, assets, ...(named ? { arguments: target.arguments } : {}) };
        }
        // The preserved output continues the card this transition spends, which need not be the actor's own card.
        const kept = spent[edge.inputs.findIndex((slot) => isActorInput(slot) && slot.actor === target.actor)];
        const id = settled(addSuccessor(doc, kept?.id ?? target.actor)).id;
        preserved.add(id);
        return { target: { kind: "card", id }, sats, assets };
      }),
    });
  }
  return doc;
}
