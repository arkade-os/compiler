import type { Parameter } from "@arkade-os/compiler";
import { exitName } from "@arkade-os/compiler-ir";
import type { PathInfo } from "./engine/inspect.ts";
import { structsOf } from "./engine/instantiate.ts";
import {
  batchFlows, cardOf, definitionKey, graphDefinitionOf, holdingOf, isOnchain, onchainStep, rootOf, type ContractCard, type Holding, type Point, type Step, type StepInput, type StudioDoc,
} from "./engine/plan.ts";
import { pathName, type PathLookup } from "./engine/routes.ts";
import type { Definitions } from "./engine/simulate.ts";
import type { Workspace } from "./useWorkspace";
import { sats } from "./values";

export interface PathRow {
  name: string;
  enforcement: "operator" | "bitcoin";
  exit: boolean;
  info?: PathInfo;
  /** A step spends through this name but the compiled contract has no such path. */
  missing: boolean;
}

export const compiledOf = (workspace: Workspace, card: ContractCard) => workspace.compiled.get(definitionKey(card.definition));

export function definitionsOf(workspace: Workspace): Definitions {
  return (card) => {
    const compiled = compiledOf(workspace, card);
    return compiled?.artifact ? { artifact: compiled.artifact, debug: compiled.debug, paths: compiled.paths, entry: compiled.entry } : undefined;
  };
}

export const graphDefinition = graphDefinitionOf;

/** The instance's own label when it has one, else its definition's name; numbered when another card shows the same. */
export function cardTitle(doc: StudioDoc, workspace: Workspace, card: ContractCard): string {
  // A successor is another output of its contract, so it goes by that contract's label.
  const base = (other: ContractCard) => other.label || rootOf(doc, other).label || definitionName(doc, workspace, other);
  const same = doc.cards.filter((other) => base(other) === base(card));
  return same.length > 1 ? `${base(card)} #${same.findIndex(({ id }) => id === card.id) + 1}` : base(card);
}

export function definitionName(doc: StudioDoc, workspace: Workspace, card: ContractCard): string {
  const { definition } = card;
  if (definition.kind === "graph") return graphDefinition(doc, card)?.name ?? "Contract";
  return compiledOf(workspace, card)?.artifact?.contractName ?? definition.entry.split("/").pop()!.replace(/\.ark$/, "");
}

export function constructorOf(doc: StudioDoc, workspace: Workspace, card: ContractCard): Parameter[] {
  return graphDefinition(doc, card)?.state ?? compiledOf(workspace, card)?.artifact?.constructorInputs ?? [];
}

export function structsFor(doc: StudioDoc, workspace: Workspace, card: ContractCard): ReadonlyMap<string, readonly Parameter[]> {
  const artifact = compiledOf(workspace, card)?.artifact;
  if (artifact) return structsOf(artifact);
  return new Map(doc.structs.map(({ name, fields }) => [name, fields]));
}

export function pathsOf(doc: StudioDoc, workspace: Workspace, card: ContractCard): PathRow[] {
  const compiled = compiledOf(workspace, card);
  const rows: PathRow[] = (compiled?.paths ?? []).map((info) =>
    ({ name: info.name, enforcement: info.enforcement, exit: info.exit, info, missing: false }));
  const used = doc.steps.flatMap((step) => step.inputs.flatMap((input) =>
    input.from.kind === "card" && cardOf(doc, input.from.id)?.definition.kind === card.definition.kind &&
    definitionKey(cardOf(doc, input.from.id)!.definition) === definitionKey(card.definition) ? [pathName(doc, step, input)!] : []));
  const graph = card.definition.kind === "graph";
  for (const name of new Set(used)) {
    if (name && !rows.some((row) => row.name === name)) {
      rows.push({ name, enforcement: "operator", exit: false, missing: Boolean(compiled?.artifact) && !graph });
    }
  }
  if (graph && !rows.some((row) => row.name === exitName)) rows.push({ name: exitName, enforcement: "bitcoin", exit: true, missing: false });
  return rows;
}

export function pathLookup(doc: StudioDoc, workspace: Workspace, step: Step): PathLookup {
  return (input: StepInput) => {
    const card = input.from.kind === "card" ? cardOf(doc, input.from.id) : undefined;
    const name = pathName(doc, step, input);
    return card && compiledOf(workspace, card)?.paths.find((path) => path.name === name);
  };
}

export function bindingCount(doc: StudioDoc, workspace: Workspace, card: ContractCard): { set: number; total: number } {
  const fields = constructorOf(doc, workspace, card);
  const { bindings } = rootOf(doc, card);
  return { total: fields.length, set: fields.filter(({ name }) => bindings[name] !== undefined && bindings[name] !== "").length };
}

export function assetLabel(doc: StudioDoc, asset: string): string {
  return doc.assets.find(({ id }) => id === asset)?.label ?? asset;
}

export function holdingText(doc: StudioDoc, { sats: amount, assets }: Holding): string {
  return [`${sats(amount)} sats`, ...assets.map((entry) => `${sats(entry.amount)} ${assetLabel(doc, entry.asset)}`)].join(" · ");
}

export const holdingSourceText = { step: "from a transaction", funding: "funding input", assumed: "assumed" } as const;

export function cardHolding(doc: StudioDoc, card: ContractCard) {
  const holding = holdingOf(doc, card);
  return { ...holding, text: holdingText(doc, holding) };
}

export function inputLabel(doc: StudioDoc, workspace: Workspace, { from }: StepInput): string {
  if (from.kind === "funding") return doc.funding.find(({ id }) => id === from.id)?.label ?? "Funding";
  const card = cardOf(doc, from.id);
  return card ? cardTitle(doc, workspace, card) : "Missing contract";
}

export function targetLabel(doc: StudioDoc, workspace: Workspace, target: Step["outputs"][number]["target"]): string {
  if (!target) return "No recipient";
  if (target.kind === "recipient") return doc.recipients.find(({ id }) => id === target.id)?.label ?? "Recipient";
  const card = cardOf(doc, target.id);
  return card ? cardTitle(doc, workspace, card) : "Missing contract";
}

export const scopeLabel = { arkade: "Arkade transaction", exit: "Bitcoin exit" } as const;

/** What a step is called. One that spends onchain outputs says so, and its Bitcoin-enforced path is no exit: nothing leaves a batch. */
export function stepKind(doc: StudioDoc, step: Step): string {
  if (onchainStep(doc, step)) return "Arkade transaction, onchain";
  if (step.scope === "batch") return ["Batch", batchFlows(doc, step).join(", ")].filter(Boolean).join(": ");
  return step.scope === "exit" && step.inputs.every(({ from }) => isOnchain(doc, from)) ? "Bitcoin-enforced spend" : scopeLabel[step.scope];
}

/** Whether the step spends or pays an output on Bitcoin. An offchain Arkade transaction and a renewal stay with virtual outputs. */
export const confirmsOnBitcoin = (doc: StudioDoc, step: Step) => step.scope === "exit" || onchainStep(doc, step) || batchFlows(doc, step).some((flow) => flow !== "renewal");

export interface Size { width: number; height: number }

/** Estimated card sizes, so a layout can be computed before anything is measured. */
export function itemSizes(doc: StudioDoc, workspace: Workspace): Map<string, Size> {
  const sizes = new Map<string, Size>();
  for (const { id } of doc.funding) sizes.set(id, { width: 230, height: 92 });
  for (const { id } of doc.recipients) sizes.set(id, { width: 220, height: 92 });
  for (const card of doc.cards) {
    // A source contract's paths are unknown until it compiles; leave room for a typical one.
    const rows = compiledOf(workspace, card) || card.definition.kind === "graph" ? Math.max(1, pathsOf(doc, workspace, card).length) : 4;
    sizes.set(card.id, { width: 260, height: 136 + rows * 28 });
  }
  for (const step of doc.steps) sizes.set(step.id, { width: 400, height: 74 + Math.max(step.inputs.length + 1, step.outputs.length + 2) * 28 });
  return sizes;
}

/** Columns follow the flow of value: funding, the contracts it funds, each step, then what the step creates. */
export function layout(doc: StudioDoc, sizes: ReadonlyMap<string, Size>): Map<string, Point> {
  const depth = new Map<string, number>();
  const depthOf = (id: string, seen = new Set<string>()): number => {
    const known = depth.get(id);
    if (known !== undefined) return known;
    if (seen.has(id)) return 0;
    seen.add(id);
    const step = doc.steps.find((entry) => entry.id === id);
    const producer = doc.steps.find((entry) => entry.outputs.some(({ target }) => target?.id === id));
    const value = doc.funding.some((funding) => funding.id === id) ? 0
      : step ? 1 + Math.max(0, ...step.inputs.map(({ from }) => depthOf(from.id, seen)))
        : producer ? 1 + depthOf(producer.id, seen) : 1;
    depth.set(id, value);
    return value;
  };
  const ids = [...doc.funding, ...doc.cards, ...doc.steps, ...doc.recipients].map((item) => item.id);
  const widths: number[] = [];
  for (const id of ids) widths[depthOf(id)] = Math.max(widths[depthOf(id)] ?? 0, sizes.get(id)?.width ?? 260);
  const left: number[] = [];
  for (let column = 0, x = 0; column < widths.length; column++) {
    left[column] = x;
    if (widths[column]) x += widths[column] + 90;
  }
  const positions = new Map<string, Point>();
  const columns = new Map<number, number>();
  for (const id of ids) {
    const column = depthOf(id);
    const y = columns.get(column) ?? 0;
    positions.set(id, { x: left[column], y });
    columns.set(column, y + (sizes.get(id)?.height ?? 120) + 36);
  }
  return positions;
}

/**
 * Gives every unplaced item a position and keeps it, so later edits never move a card the user
 * has already seen. A new item is nudged down until it overlaps nothing placed.
 */
export function pinPositions(doc: StudioDoc, workspace: Workspace, hints: Readonly<Record<string, Point | undefined>> = {}) {
  const sizes = itemSizes(doc, workspace);
  const auto = layout(doc, sizes);
  const placed = Object.entries(doc.positions).flatMap(([id, at]) => (sizes.has(id) ? [{ ...at, ...sizes.get(id)! }] : []));
  for (const [id, at] of auto) {
    if (doc.positions[id]) continue;
    const size = sizes.get(id)!;
    const spot = { ...(hints[id] ?? at) };
    const overlaps = () => placed.some((other) => spot.x < other.x + other.width + 24 && other.x < spot.x + size.width + 24 &&
      spot.y < other.y + other.height + 24 && other.y < spot.y + size.height + 24);
    for (let tries = 0; overlaps() && tries < 200; tries++) spot.y += 40;
    doc.positions[id] = spot;
    placed.push({ ...spot, ...size });
  }
}
