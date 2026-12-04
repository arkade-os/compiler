import type { CompilerArtifact, DebugInfo } from "@arkade-os/compiler";
import { P2A_ANCHOR_PROGRAM } from "@arkade-os/compiler-ir";
import { assetFlows, buildGroups, checkAssets, encodeAssetPacket, validateAssets, type AssetFlow } from "./assets.ts";
import { concat, decodeNum, empty, encodeNum, equal, hex, reversed, sha256, unhex, utf8, type Bytes } from "./bytes.ts";
import { outputRules, slotIndex, type LeafInfo, type PathInfo } from "./inspect.ts";
import { assetRef, badSignature, encodeScalar, leaves, lookup, Resolver, signed, structsOf, txidLeaves, type Assumption, type Bindings, type Environment, type Value } from "./instantiate.ts";
import { assetPacketType, checkPackets, decodePacket, emulatorPacketType, extensionScript, formatOf, type DecodedField } from "./packets.ts";
import {
  batchFlows, cardOf, coinOf, confirmationOf, defaultArguments, definesNote, definesPath, expiryOf, fundingOf, graphDefinitionOf, inputHolding, inputOffset, isExpired, isOnchain, misplaced, noAssetMove, onchainStep, pathSources,
  producerOf, rootOf,
  spendersOf, stamp, stepTitle, sweptOf, type ContractCard, type PlanIssue, type Step, type StepInput, type StudioDoc,
} from "./plan.ts";
import { pathName } from "./routes.ts";
import { run, type AssetGroup, type AssetId, type Item, type MockTx, type Read, type RunContext, type Script } from "./vm.ts";

export interface Definition { artifact: CompilerArtifact; debug: DebugInfo | null; paths: PathInfo[]; entry: string }
export type Definitions = (card: ContractCard) => Definition | undefined;

export type Layer = "plan" | "asset" | "contract" | "bitcoin";
export interface Check {
  layer: Layer;
  status: "pass" | "fail" | "warn" | "unsupported" | "skipped";
  label: string;
  detail?: string;
  input?: number;
  output?: number;
  file?: string;
  line?: number;
  reads?: Read[];
  /** The failure the operator would report for this input; later rows are shown for context. */
  first?: boolean;
  /** After the first failure: the operator never runs this, so its result only says what would happen next. */
  context?: boolean;
}

export interface SlotView { label: string; sats: string; assets: { label: string; amount: string }[]; script: string; note?: string }
export interface PacketView { type: number; kind: "asset" | "emulator" | "application"; name: string; hex: string; fields?: DecodedField[] | string }
export interface FlowView extends AssetFlow { id?: string }
export interface StateView { type: number; input: number; output: number; previous?: string; proposed?: string; origin: string }

export interface SimulationReport {
  ok: boolean;
  checks: Check[];
  assumptions: (Assumption & { card: string })[];
  txid: string;
  inputs: SlotView[];
  outputs: SlotView[];
  packets: PacketView[];
  flows: FlowView[];
  state?: StateView;
}

interface Coin { value: bigint; script: Script; assets: { asset: string; amount: bigint }[]; prevPackets?: ReadonlyMap<number, Bytes>; outpoint: Bytes; origin: string }
interface Built { tx: MockTx; coins: Coin[]; flows: AssetFlow[]; groups?: AssetGroup[]; notes: Map<number, string>; applicationOutputs: number }

const units = (text: string) => (/^\d+$/.test(text) ? BigInt(text) : 0n);
const anchor: Script = { program: unhex(P2A_ANCHOR_PROGRAM), version: 1 };
const short = ({ program, version }: Script) => (version < 0 ? `non-witness ${hex(program).slice(0, 12)}…` : `v${version} ${hex(program).slice(0, 12)}…`);

/** BIP68 sequence for a relative delay in seconds: the type flag (bit 22) and 512-second units. */
export const timeSequence = (seconds: number) => BigInt((1 << 22) | Math.min(0xffff, Math.ceil(seconds / 512)));

export function relativeLock(sequence: bigint): { kind: "seconds" | "blocks"; amount: number } | undefined {
  if (sequence & (1n << 31n)) return undefined;
  const amount = Number(sequence & 0xffffn);
  return sequence & (1n << 22n) ? { kind: "seconds", amount: amount * 512 } : { kind: "blocks", amount };
}

/** Everything a step's simulation derives from the plan, built once per document revision. */
export class World {
  readonly doc: StudioDoc;
  readonly definitions: Definitions;
  readonly environment: Environment;
  private readonly resolvers = new Map<string, Resolver | undefined>();
  private readonly built = new Map<string, Built | undefined>();
  private readonly busy = new Set<string>();

  constructor(doc: StudioDoc, definitions: Definitions) {
    this.doc = doc;
    this.definitions = definitions;
    this.environment = { operatorKey: sha256(utf8("arkade-studio/operator")), exitSequence: timeSequence(doc.scenario.exitDelay) };
  }

  pathOf(step: Step, input: StepInput): PathInfo | undefined {
    const card = input.from.kind === "card" ? cardOf(this.doc, input.from.id) : undefined;
    const name = pathName(this.doc, step, input);
    return card && this.definitions(card)?.paths.find((path) => path.name === name);
  }

  resolver(card: ContractCard): Resolver | undefined {
    const root = rootOf(this.doc, card);
    if (this.resolvers.has(root.id)) return this.resolvers.get(root.id);
    const definition = this.definitions(root);
    if (!definition || this.busy.has(`card:${root.id}`)) return undefined;
    this.busy.add(`card:${root.id}`);
    const resolver = new Resolver({ artifact: definition.artifact, bindings: this.bound(root), inherit: this.inherited(root, definition) }, this.environment);
    this.busy.delete(`card:${root.id}`);
    this.resolvers.set(root.id, resolver);
    return resolver;
  }

  /** Constructor scalars the creating transaction fixes: a generated successor's arguments, or a source `new C(...)`. */
  private inherited(card: ContractCard, definition: Definition): ((path: string) => Bytes | undefined) | undefined {
    const produced = producerOf(this.doc, card.id);
    if (!produced) return undefined;
    const { step, index } = produced;
    const first = step.inputs.find((input) => definesPath(this.doc, input));
    const source = first && cardOf(this.doc, first.from.id);
    const target = graphDefinitionOf(this.doc, card);
    if (target && source) {
      const sources = pathSources(this.doc, step);
      const args = step.outputs[index].arguments ?? defaultArguments(target, sources);
      return (path) => {
        const [head, ...rest] = path.split(".");
        const position = target.state.findIndex(({ name }) => name === head);
        const arg = args[position];
        if (!arg) return undefined;
        if (arg.kind === "state") return this.resolver(source)?.scalar([arg.field, ...rest].join("."));
        if (rest.length || arg.value === "" || arg.value === null) return undefined;
        try { return encodeScalar(arg.value as Value, target.state[position].type); } catch { return undefined; }
      };
    }
    for (const [position, input] of step.inputs.entries()) {
      const path = this.pathOf(step, input);
      const spent = input.from.kind === "card" ? cardOf(this.doc, input.from.id) : undefined;
      const rule = path && (outputRules(path, position + inputOffset(step)).get(index) ?? []).map(({ rule: found }) => found.script)
        .find((script) => script?.kind === "contract" && script.contract === definition.artifact.contractName);
      if (!rule || rule.kind !== "contract" || !spent) continue;
      const token = rule.token;
      const structs = structsOf(definition.artifact);
      const order = definition.artifact.constructorInputs.flatMap(({ name, type }) => leaves(name, type, structs)).map(([leaf]) => leaf);
      return (path) => {
        try { return this.resolver(spent)?.contractArguments(token)[order.indexOf(path)]; } catch { return undefined; }
      };
    }
    return undefined;
  }

  /** Why a constructor field cannot take a plan asset's ID, when it cannot. */
  unresolvedAsset(card: ContractCard, asset: string): string | undefined {
    const entry = this.doc.assets.find(({ id }) => id === asset);
    if (!entry) return `asset ${asset} is not in this plan.`;
    const { origin } = entry;
    if (origin.kind !== "issued") return undefined;
    const genesis = this.doc.steps.find(({ id }) => id === origin.step);
    if (!genesis) return `${entry.label} is issued by a step that is no longer on the graph.`;
    // An asset's ID is its issuing transaction's ID, which commits to every script that transaction and its ancestors create.
    return this.creates(genesis, rootOf(this.doc, card).id)
      ? `${entry.label} is issued by ${stepTitle(this.doc, genesis)}, whose transaction ID depends on this contract's own script. Bind it in a contract created later.` : undefined;
  }

  private creates(step: Step, root: string, seen = new Set<string>()): boolean {
    if (seen.has(step.id)) return false;
    seen.add(step.id);
    const made = step.outputs.some(({ target }) => {
      const card = target?.kind === "card" ? cardOf(this.doc, target.id) : undefined;
      return card !== undefined && rootOf(this.doc, card).id === root;
    });
    return made || step.inputs.some(({ from }) => {
      const produced = from.kind === "card" ? producerOf(this.doc, from.id) : undefined;
      return produced !== undefined && this.creates(produced.step, root, seen);
    });
  }

  /** A card's bindings with each plan-asset reference replaced by that asset's ID; an unresolvable one stays pending. */
  private bound(card: ContractCard): Bindings {
    return Object.fromEntries(Object.entries(card.bindings).map(([name, value]): [string, Value] => {
      const asset = assetRef(value);
      if (asset === undefined) return [name, value];
      const id = this.unresolvedAsset(card, asset) ? undefined : this.assetId(asset);
      return [name, id ? { txid: hex(reversed(id.txid)), gidx: String(id.gidx) } : ""];
    }));
  }

  scriptOf(card: ContractCard): Script {
    try { return this.resolver(card)?.script() ?? { program: sha256(utf8(`arkade-studio/uncompiled/${card.id}`)), version: 1 }; } catch {
      return { program: sha256(utf8(`arkade-studio/unresolved/${card.id}`)), version: 1 };
    }
  }

  assetId(asset: string): AssetId | undefined {
    const origin = this.doc.assets.find(({ id }) => id === asset)?.origin;
    if (!origin) return undefined;
    if (origin.kind === "external") return { txid: reversed(unhex(origin.txid)), gidx: origin.gidx };
    const genesis = this.doc.steps.find(({ id }) => id === origin.step);
    const built = genesis && this.build(genesis);
    const gidx = built ? built.flows.findIndex((flow) => flow.asset === asset) : -1;
    return built && gidx >= 0 ? { txid: built.tx.id, gidx } : undefined;
  }

  coin({ from }: StepInput): Coin | undefined {
    const amounts = (assets: readonly { asset: string; amount: string }[]) => assets.map(({ asset, amount }) => ({ asset, amount: units(amount) }));
    const packets = (list: readonly { type: number; hex: string }[]) => new Map(list.map(({ type, hex: data }) => [type, unhex(data)]));
    if (from.kind === "funding") {
      const funding = this.doc.funding.find(({ id }) => id === from.id);
      return funding && {
        value: units(funding.sats), assets: amounts(funding.assets), prevPackets: packets(funding.packets), origin: `funding input ${funding.label}`,
        script: { program: sha256(utf8(`arkade-studio/wallet/${funding.id}`)), version: 1 }, outpoint: concat(sha256(utf8(`funding:${funding.id}`)), encodeNum(0n)),
      };
    }
    const card = cardOf(this.doc, from.id);
    if (!card) return undefined;
    const script = this.scriptOf(card);
    const produced = producerOf(this.doc, card.id);
    if (produced) {
      const built = this.build(produced.step);
      const output = produced.step.outputs[produced.index];
      return built && {
        value: units(output.sats), assets: amounts(output.assets), script, prevPackets: built.tx.packets, origin: `output ${produced.index} of ${stepTitle(this.doc, produced.step)}`,
        outpoint: concat(built.tx.id, Uint8Array.of(produced.index)),
      };
    }
    const funding = this.doc.funding.find(({ id }) => id === card.funding);
    const outpoint = concat(sha256(utf8(`${funding ? "funding" : "assumed"}:${funding?.id ?? card.id}`)), encodeNum(0n));
    return funding
      ? { value: units(funding.sats), assets: amounts(funding.assets), script, prevPackets: packets(funding.packets), outpoint, origin: `funding input ${funding.label}` }
      : { value: units(card.assumed.sats), assets: amounts(card.assumed.assets), script, outpoint, origin: "an assumed amount" };
  }

  /** The script a spent path fixes for an output nobody routed. */
  private enforcedScript(step: Step, index: number, coins: readonly (Coin | undefined)[]): Script | undefined {
    for (const [position, input] of step.inputs.entries()) {
      const path = this.pathOf(step, input);
      const card = input.from.kind === "card" ? cardOf(this.doc, input.from.id) : undefined;
      const resolver = card && this.resolver(card);
      for (const { rule } of (path ? outputRules(path, position + inputOffset(step)).get(index) ?? [] : [])) {
        const { script } = rule;
        if (!script || !resolver) continue;
        try {
          if (script.kind === "contract") return { program: (resolver.item(script.token) as { push: Bytes }).push, version: 1 };
          if (script.kind === "parameter") return { program: resolver.scalar(`${script.name}.program`), version: Number(decodeNum(resolver.scalar(`${script.name}.version`))) };
          if (script.kind === "literal") return { program: unhex(script.program), version: 1 };
          if (script.kind === "input") {
            const slot = (script.slot.kind === "index" ? script.slot.index : script.slot.kind === "active" ? position + inputOffset(step) + script.slot.offset : -1) - inputOffset(step);
            if (coins[slot]) return coins[slot]!.script;
          }
        } catch { /* An unresolvable rule leaves the output unresolved. */ }
      }
    }
    return undefined;
  }

  build(step: Step): Built | undefined {
    if (this.built.has(step.id)) return this.built.get(step.id);
    if (this.busy.has(step.id)) return undefined;
    this.busy.add(step.id);
    const coins = step.inputs.map((input) => this.coin(input));
    const flows = assetFlows(this.doc, step);
    const notes = new Map<number, string>();
    const outputs = step.outputs.map(({ target, sats }, index) => {
      let script: Script | undefined;
      if (target?.kind === "card" && cardOf(this.doc, target.id)) script = this.scriptOf(cardOf(this.doc, target.id)!);
      else if (target?.kind === "recipient") {
        const key = this.doc.recipients.find(({ id }) => id === target.id)?.outputKey ?? "";
        script = { program: /^[0-9a-f]{64}$/i.test(key) ? unhex(key) : sha256(utf8(`arkade-studio/recipient/${target.id}`)), version: 1 };
        if (!/^[0-9a-f]{64}$/i.test(key)) notes.set(index, "assumed key");
      } else {
        script = this.enforcedScript(step, index, coins);
        if (script) notes.set(index, "as the spent path requires");
      }
      if (!script) notes.set(index, "no recipient");
      return { value: units(sats), script: script ?? { program: sha256(utf8(`arkade-studio/unrouted/${step.id}/${index}`)), version: 1 } };
    });
    const packets = new Map<number, Bytes>();
    let groups: AssetGroup[] | undefined;
    const offset = inputOffset(step);
    if (step.scope !== "exit") {
      if (flows.length) {
        const records = flows.map((flow) => ({ ...flow, inputs: flow.inputs.map((record) => ({ ...record, index: record.index + offset })) }));
        const metadata = flows.map(({ asset }) => this.doc.assets.find(({ id }) => id === asset)?.metadata);
        groups = buildGroups(records, (asset) => this.assetId(asset)).map((group, at) => (Object.keys(metadata[at] ?? {}).length ? { ...group, metadata: true } : group));
        packets.set(assetPacketType, encodeAssetPacket(groups, metadata));
      }
      if (step.inputs.some((input) => this.pathOf(step, input)?.enforcement === "operator")) packets.set(emulatorPacketType, utf8("arkade-studio/emulator-packet"));
      for (const { type, hex: data } of step.packets) if (!packets.has(type)) packets.set(type, unhex(data));
      if (packets.size) outputs.push({ value: 0n, script: { program: sha256(extensionScript(packets)), version: -1 } });
      // An onchain spend carries the extension output and no anchor.
      if (step.scope === "arkade" && !onchainStep(this.doc, step)) outputs.push({ value: 0n, script: anchor });
    }
    const id = sha256(concat(
      utf8(step.scope), ...coins.map((coin) => coin?.outpoint ?? empty),
      ...outputs.flatMap(({ value, script }) => [encodeNum(value), script.program, encodeNum(BigInt(script.version))]),
      ...[...packets].flatMap(([type, data]) => [Uint8Array.of(type), data]),
    ));
    const tx: MockTx = {
      id, outputs, packets, groups,
      inputs: [
        // A proof's first input spends the message commitment, which carries the script of the input after it.
        ...(offset ? [{ value: 0n, script: coins[0]?.script ?? { program: empty, version: -1 } }] : []),
        ...coins.map((coin) => ({
          value: coin?.value ?? 0n, script: coin?.script ?? { program: empty, version: -1 }, prevPackets: coin?.prevPackets,
          sequence: step.scope === "exit" ? Number(this.environment.exitSequence) : 0xfffffffe,
        })),
      ],
    };
    const built: Built = { tx, coins: coins.map((coin) => coin ?? { value: 0n, script: { program: empty, version: -1 }, assets: [], outpoint: empty, origin: "a missing item" }), flows, groups, notes, applicationOutputs: step.outputs.length };
    this.busy.delete(step.id);
    this.built.set(step.id, built);
    return built;
  }

  assumptions(): (Assumption & { card: string })[] {
    return [...this.resolvers].flatMap(([card, resolver]) => (resolver?.assumptions ?? []).map((entry) => ({ ...entry, card })));
  }
}

function witnessScalars(parameters: readonly { name: string; type: string }[], artifact: CompilerArtifact, values: Readonly<Record<string, string>>, defaults: Readonly<Record<string, Bytes>>): Bytes[] {
  const structs = structsOf(artifact);
  return parameters.flatMap(({ name, type }) => {
    const text = values[name] ?? "";
    if (type === "signature") return [text === "missing" ? empty : text === "invalid" ? badSignature : signed];
    if (!text && defaults[name]) return [defaults[name]];
    const flat = leaves(name, type, structs);
    if (flat.length === 1 && flat[0][0] === name) {
      try { return [encodeScalar(text || (type === "int" || type === "AssetGroup" ? "0" : type === "bool" ? false : ""), type)]; } catch { return [empty]; }
    }
    let parsed: Value = {};
    try { parsed = JSON.parse(text) as Value; } catch { /* Missing or malformed values run as empty items. */ }
    const txids = new Set(txidLeaves(name, type, structs));
    return flat.map(([leaf, leafType]) => {
      const found = lookup({ [name]: parsed }, leaf);
      try { return found === undefined ? empty : txids.has(leaf) ? reversed(encodeScalar(found, leafType)) : encodeScalar(found, leafType); } catch { return empty; }
    });
  });
}

export const defaultPreimage = utf8("arkade-studio");

/** Packet positions of the groups a step issues, in order: what a generated path's `AssetGroup` witnesses default to. */
export const issuedGroups = (flows: readonly AssetFlow[]) => flows.flatMap((flow, at) => (flow.fresh && flow.outputs.length ? [at] : []));

/** The message a mock registration proof commits to, with the fields and order of ark-lib's `RegisterMessage`. */
export const proofMessage = ({ scenario }: StudioDoc, step: Step) => JSON.stringify({
  type: "register", onchain_output_indexes: step.outputs.flatMap(({ onchain }, index) => (onchain ? [index] : [])),
  valid_at: scenario.now, expire_at: scenario.now + 120, cosigners_public_keys: [],
});

/** Witness defaults that make a generated path's own guards consistent with assumed constructor values. */
function guardDefaults(world: World, input: StepInput): Record<string, Bytes> {
  const card = input.from.kind === "card" ? cardOf(world.doc, input.from.id) : undefined;
  const resolver = card && world.resolver(card);
  const defaults: Record<string, Bytes> = {};
  if (!input.guard || !resolver) return defaults;
  if (input.guard.hashlock) defaults[input.guard.hashlock.preimage] = defaultPreimage;
  for (const { witness, state } of input.guard.equals ?? []) {
    try { defaults[witness] = resolver.scalar(state); } catch { /* A composite field needs an explicit witness. */ }
  }
  return defaults;
}

/** A pending digest takes the hash of the default preimage, so an untouched hashlock passes. Returns what it assumed. */
function seedHashlocks(world: World): (Assumption & { card: string })[] {
  const seeded: (Assumption & { card: string })[] = [];
  for (const step of world.doc.steps) for (const input of step.inputs) {
    const card = input.from.kind === "card" ? cardOf(world.doc, input.from.id) : undefined;
    const digest = input.guard?.hashlock?.digest;
    const root = card && rootOf(world.doc, card);
    if (!root || !digest || (root.bindings[digest] !== undefined && root.bindings[digest] !== "")) continue;
    root.bindings[digest] = hex(sha256(defaultPreimage));
    seeded.push({ card: root.id, path: digest, type: "bytes32", value: "the SHA-256 of the default preimage witness" });
  }
  return seeded;
}

function lockContext(doc: StudioDoc, step: Step, input: StepInput): Pick<RunContext, "relativeLock" | "absoluteLock"> {
  const { scenario } = doc;
  const published = confirmationOf(doc, input.from);
  return {
    relativeLock(sequence) {
      const lock = relativeLock(sequence);
      if (!lock || lock.amount === 0) return undefined;
      if (step.scope !== "exit") return "a relative lock applies to a Bitcoin spend of a confirmed output";
      if (!published) {
        return `the output is not ${isOnchain(doc, input.from) ? "confirmed" : "onchain"} yet. ${isOnchain(doc, input.from) ? "The" : "Start the exit to publish it; the"} ${lock.amount} ${
          lock.kind === "seconds" ? "s" : "block"} relative lock ${isOnchain(doc, input.from) ? "counts" : "then counts"} from its confirmation`;
      }
      const elapsed = lock.kind === "seconds" ? scenario.tipTime - published.time : scenario.height - published.height;
      return elapsed >= lock.amount ? undefined
        : `relative lock not reached: ${elapsed} of ${lock.amount} ${lock.kind === "seconds" ? "s of median time past" : "blocks"} since confirmation at height ${published.height}`;
    },
    absoluteLock(locktime) {
      const byHeight = locktime < 500_000_000n;
      const current = BigInt(byHeight ? scenario.height : scenario.tipTime);
      return current >= locktime ? undefined : `absolute lock not reached: ${byHeight ? "height" : "time"} ${current} of ${locktime}`;
    },
  };
}

function statementChecks(path: PathInfo, result: ReturnType<typeof run>, items: readonly Item[], position: number, label: string, file?: string): Check[] {
  const checks: Check[] = [];
  const firstAt = result.failedAt;
  const inRange = (at: number, [from, to]: [number, number]) => at >= from && (at < to || (at === items.length && to === items.length));
  const claimed = new Set<number>();
  const seen = new Set<string>();
  for (const statement of path.statements) {
    const key = `${statement.line}:${statement.text}`;
    const failures = result.failures.filter(({ at }) => inRange(at, statement.asm));
    failures.forEach(({ at }) => claimed.add(at));
    if (seen.has(key) && !failures.length) continue;
    seen.add(key);
    const ran = statement.asm[0] < statement.asm[1] && result.ran.slice(statement.asm[0], statement.asm[1]).some(Boolean);
    const stopped = result.stoppedAt !== undefined && statement.asm[0] > result.stoppedAt;
    const failed = failures[0];
    const opcode = failed && failed.at < items.length && "op" in items[failed.at] ? (items[failed.at] as { op: string }).op : undefined;
    checks.push({
      layer: "contract", input: position, file, line: statement.line, label: statement.text,
      status: failed ? (result.unsupported && failed.at === result.stoppedAt ? "unsupported" : "fail") : stopped || !ran ? "skipped" : "pass",
      detail: failed ? [statement.message && `"${statement.message}"`, opcode && `at ${opcode}`, failed.error].filter(Boolean).join(" · ")
        : stopped ? "Not reached: execution stopped earlier." : !ran ? "Not run: its branch was not taken." : statement.message && `"${statement.message}"`,
      reads: result.reads.filter(({ at }) => at >= statement.asm[0] && at < statement.asm[1]),
      first: Boolean(failed) && failed.at === firstAt,
      context: firstAt !== undefined && statement.asm[0] > firstAt,
    });
  }
  for (const failure of result.failures) {
    if (claimed.has(failure.at)) continue;
    const opcode = failure.at < items.length && "op" in items[failure.at] ? (items[failure.at] as { op: string }).op : undefined;
    checks.push({
      layer: "contract", input: position, file, first: failure.at === firstAt,
      status: result.unsupported && failure.at === result.stoppedAt ? "unsupported" : "fail",
      label: path.mapped ? `${label}: witness shape or final stack` : `${label}: Arkade Script`,
      detail: [opcode && `at ${opcode}`, failure.error].filter(Boolean).join(" · "),
      reads: path.mapped ? undefined : result.reads,
    });
  }
  if (!path.statements.length && result.ok) checks.push({ layer: "contract", input: position, file, status: "pass", label: `${label}: Arkade Script`, detail: "The script ran to a single true item.", reads: result.reads });
  return checks;
}

function leafCheck(world: World, step: Step, position: number, input: StepInput, leaf: LeafInfo, resolver: Resolver, operatorSigns: boolean | undefined, label: string): Check {
  const signatures = leaf.witness.filter(({ type }) => type === "signature").map(({ name, injected }) =>
    (injected ? (operatorSigns ? signed : empty) : input.witness[name] === "missing" ? empty : input.witness[name] === "invalid" ? badSignature : signed));
  const others = leaf.witness.filter(({ type }) => type !== "signature").map(({ name }) => {
    try { return unhex(input.witness[name] ?? ""); } catch { return empty; }
  });
  let items: Item[];
  try { items = leaf.asm.map((token) => resolver.item(token)); } catch (error) {
    return { layer: "bitcoin", input: position, status: "unsupported", label: `${label}: tapscript leaf ${leaf.name}`, detail: error instanceof Error ? error.message : String(error) };
  }
  const built = world.build(step)!;
  const result = run(items, [...signatures.reverse(), ...others], {
    tx: built.tx, inputIndex: position + inputOffset(step), now: BigInt(world.doc.scenario.now),
    checkSig: (signature) => equal(signature, signed), checkSigFromStack: (signature) => equal(signature, signed),
    ...lockContext(world.doc, step, input),
  });
  const who = leaf.signers.map((key) => (key.startsWith("<OPERATOR_KEY") ? "the operator" : key.replaceAll(/[<>]/g, ""))).join(" and ");
  const operatorMissing = leaf.operator && !operatorSigns;
  return {
    layer: "bitcoin", input: position, status: result.unsupported ? "unsupported" : result.ok ? "pass" : "fail",
    label: `${label}: tapscript leaf ${leaf.name}`, reads: result.reads,
    detail: result.ok ? `Signed by ${who || "nobody"}${leaf.csv ? ", relative lock satisfied" : ""}${leaf.hash ? ", preimage matches" : ""}.`
      : operatorMissing ? `The operator did not sign: ${world.doc.scenario.operatorAvailable ? "its Arkade Script did not pass" : "the operator is unavailable in this scenario"}.`
        : result.error,
  };
}

/** Inputs whose contract compiled but no longer declares the path the step spends through. */
export function missingPaths(doc: StudioDoc, step: Step, world: World): PlanIssue[] {
  return step.inputs.flatMap((input, position): PlanIssue[] => {
    const card = input.from.kind === "card" ? cardOf(doc, input.from.id) : undefined;
    const definition = card && world.definitions(card);
    if (!card || !definition || definesPath(doc, input) || world.pathOf(step, input)) return [];
    return [{
      severity: "error", code: "missing-path", ids: [step.id, card.id],
      message: `${stepTitle(doc, step)}: input ${position} spends ${definition.artifact.contractName} through "${pathName(doc, step, input)}", which its source no longer declares. Choose another path or edit the source.`,
    }];
  });
}

/** Constructor fields bound to a plan asset whose ID they cannot take. */
export function assetBindingIssues(doc: StudioDoc, world: World): PlanIssue[] {
  return doc.cards.flatMap((card) => Object.entries(card.bindings).flatMap(([field, value]): PlanIssue[] => {
    const asset = assetRef(value);
    const reason = asset === undefined ? undefined : world.unresolvedAsset(card, asset);
    return reason ? [{ severity: "error", code: "asset-binding", ids: [card.id], message: `${field}: ${reason}` }] : [];
  }));
}

/** Packets a spent path reads that the plan does not supply. */
export function missingPackets(doc: StudioDoc, step: Step, world: World): PlanIssue[] {
  if (step.scope !== "arkade") return [];
  return step.inputs.flatMap((input, position) => (world.pathOf(step, input)?.packets ?? []).flatMap(({ type, input: slot }): PlanIssue[] => {
    const reader = `${pathName(doc, step, input)} on input ${position}`;
    const flag = (message: string): PlanIssue[] => [{ severity: "error", code: "missing-packet", message: `${stepTitle(doc, step)}: ${message}`, ids: [step.id] }];
    if (!slot) return step.packets.some((packet) => packet.type === type) ? [] : flag(`${reader} reads packet ${type} of this transaction, but the step carries none.`);
    const from = step.inputs[slotIndex(slot, position) ?? -1];
    const previous = from && world.coin(from)?.prevPackets;
    if (!from || previous?.has(type)) return [];
    return flag(`${reader} reads packet ${type} of the transaction that created input ${step.inputs.indexOf(from)}, but ${
      previous ? "that transaction carries none" : "nothing on the graph creates that input. Fund it from a funding input with the packet"}.`);
  }));
}

export function planChecks(doc: StudioDoc, step: Step, world: World): Check[] {
  const checks: Check[] = [];
  const add = (status: Check["status"], label: string, detail: string, slot: Pick<Check, "input" | "output"> = {}) => checks.push({ layer: "plan", status, label, detail, ...slot });
  step.inputs.forEach((input, position) => {
    const { from } = input;
    const funding = from.kind === "funding" ? doc.funding.find(({ id }) => id === from.id) : undefined;
    const card = from.kind === "card" ? cardOf(doc, from.id) : undefined;
    const coin = world.coin(input);
    if (!coin || (!funding && !card)) return add("fail", `Input ${position}: missing funding path`, "The spent item is no longer on the graph.", { input: position });
    for (const { ids, message } of card ? assetBindingIssues(doc, world) : []) {
      if (ids[0] === rootOf(doc, card!).id) add("fail", `Input ${position}: unresolved asset binding`, message, { input: position });
    }
    const expiry = expiryOf(doc, from);
    const swept = expiry && sweptOf(doc, expiry.batch);
    const sweep = swept && (swept.height === undefined ? "Its snapshot reports its batch as swept" : `The operator swept its batch at height ${swept.height}`);
    const observed = fundingOf(doc, from)?.state;
    // The order arkd checks an input in: spent, unrolled, then swept or expired.
    if (observed === "spent") {
      add("fail", `Input ${position}: spent`, "Its snapshot reports this output as already spent, so the operator rejects any spend of it.", { input: position });
    } else if (observed === "unrolled" && step.scope !== "exit") {
      add(step.scope === "arkade" ? "fail" : "warn", `Input ${position}: unrolled`, `Its snapshot reports this output as unrolled onto Bitcoin. ${step.scope === "arkade"
        ? "The operator rejects an offchain spend of it." : "The operator takes such an output into a batch as a boarding input, which Studio does not model."}`, { input: position });
    } else if (sweep && step.scope !== "batch") {
      add("fail", `Input ${position}: swept`, step.scope === "exit" ? `${sweep}, so the output can no longer exit.`
        : `${sweep}. The operator rejects an offchain spend of a swept virtual output; a renewal can still recover it.`, { input: position });
    } else if (expiry && step.scope === "arkade" && isExpired(expiry, doc.scenario.now)) {
      add("fail", `Input ${position}: expired`, `Its batch expired ${stamp(expiry.at)}. The operator rejects an offchain spend of an expired virtual output; a renewal can still recover it.`, { input: position });
    } else if (expiry && step.scope === "exit" && isExpired(expiry, doc.scenario.now)) {
      add("warn", `Input ${position}: expired`, `Its batch expired ${stamp(expiry.at)}. The operator can sweep the batch output at any time, which ends this exit.`, { input: position });
    }
    const reason = misplaced(doc, step, input);
    if (reason) return add("fail", `Input ${position}: cannot be spent here`, reason, { input: position });
    if (step.scope !== "arkade" && definesPath(doc, input)) return add("fail", `Input ${position}: defines a path`, definesNote, { input: position });
    const mined = fundingOf(doc, from)?.kind === "bitcoin" ? fundingOf(doc, from)!.confirmedAt ?? 0 : 0;
    if (mined > doc.scenario.height) add("fail", `Input ${position}: not mined yet`, `Its transaction is mined at height ${mined}, and the scenario is at height ${doc.scenario.height}.`, { input: position });
    const creator = card && producerOf(doc, card.id);
    if (creator && !doc.scenario.executed[creator.step.id]) {
      add("warn", `Input ${position}: not created yet`, `${stepTitle(doc, creator.step)} creates this input and has not run in the scenario. This run assumes it has.`, { input: position });
    }
    const twin = step.inputs.findIndex((other) => coinOf(doc, other.from) === coinOf(doc, from));
    if (twin < position) add("fail", `Input ${position}: spent twice`, `Input ${twin} of this step spends the same output. One output can be spent once.`, { input: position });
    const alternatives = spendersOf(doc, from).filter((consumer) => consumer.step.id !== step.id);
    const executed = alternatives.find((consumer) => doc.scenario.executed[consumer.step.id]);
    if (executed) add("fail", `Input ${position}: already spent`, `${stepTitle(doc, executed.step)} spent this output in the scenario.`, { input: position });
    else if (alternatives.length) add("warn", `Input ${position}: spent by an alternative`, `${alternatives.map(({ step: other }) => stepTitle(doc, other)).join(", ")} also spend${alternatives.length === 1 ? "s" : ""} this output. Only one can confirm.`, { input: position });
    add(coin.origin === "an assumed amount" ? "warn" : "pass", `Input ${position}: funding`, `${coin.value} sats from ${coin.origin}.`, { input: position });
  });
  const satsIn = step.inputs.reduce((total, input) => total + units(inputHolding(doc, input).sats), 0n);
  const satsOut = step.outputs.reduce((total, { sats }) => total + units(sats), 0n);
  const offchain = step.scope === "arkade" && !onchainStep(doc, step);
  if (satsOut > satsIn) add("fail", "Sats: insufficient funding", `Outputs need ${satsOut} sats but the inputs carry ${satsIn}.`);
  else if (offchain && satsIn !== satsOut) add("fail", "Sats: unassigned value", `${satsIn - satsOut} sats are in no output. Studio assumes an offchain step pays no fee.`);
  else add("pass", "Sats balance", offchain ? `${satsIn} in, ${satsOut} out.` : `${satsIn} in, ${satsOut} out, fee ${satsIn - satsOut}.`);
  if (batchFlows(doc, step).join() === "renewal" && step.outputs.length !== step.inputs.length) {
    add("warn", "Outputs: pairing", `A registration proof pairs output k with input k. This step has ${step.inputs.length} input(s) and ${step.outputs.length} output(s).`);
  }
  step.outputs.forEach(({ sats, target, onchain, assets }, index) => {
    if (units(sats) < 330n) add("fail", `Output ${index}: below dust`, "An output needs at least 330 sats.", { output: index });
    if (step.scope === "batch" && onchain && assets.length) add("fail", `Output ${index}: assets in a collaborative exit`, noAssetMove, { output: index });
    if (!target && world.build(step)?.notes.get(index) === "no recipient") add("fail", `Output ${index}: no recipient`, "Nothing fixes this output and the plan chose no recipient.", { output: index });
  });
  const issue = ({ severity, message }: PlanIssue) => add(severity === "error" ? "fail" : "warn", message.slice(message.indexOf(": ") + 2), "");
  checkAssets(doc, step).forEach(issue);
  checkPackets(step.id, stepTitle(doc, step), step.packets).forEach(issue);
  missingPackets(doc, step, world).forEach(issue);
  const held = step.outputs.some(({ assets }) => assets.length) || step.inputs.some((input) => inputHolding(doc, input).assets.length);
  if (held && step.scope === "exit") {
    add("warn", "Assets: untracked after the exit", "A unilateral exit stops the tracking of assets, for now. What this step spends is not tracked after it, whatever its outputs list.");
  } else if (held && step.scope === "arkade" && !offchain) {
    add("warn", "Assets: not checked onchain yet", "The operator cosigns an onchain transaction, but does not check its asset packet yet: asset support for onchain contracts is planned. "
      + "Until then a broken asset protocol rule is a warning here.");
  }
  return checks;
}

/** `unfinished`: what a step that defines a path still needs before that path is generated. */
export function simulateStep(source: StudioDoc, stepId: string, definitions: Definitions, unfinished?: string): SimulationReport | undefined {
  const doc = structuredClone(source);
  const world = new World(doc, definitions);
  const seeded = seedHashlocks(world);
  const step = doc.steps.find(({ id }) => id === stepId);
  const built = step && world.build(step);
  if (!step || !built) return undefined;
  const checks = planChecks(doc, step, world);
  const label = (asset: string) => doc.assets.find(({ id }) => id === asset)?.label ?? asset;

  if (built.flows.length && step.scope === "arkade") {
    // The operator checks the asset packet offchain only for now, so onchain a broken rule warns. Make it fail when the operator checks onchain transactions too.
    const onchain = onchainStep(doc, step);
    for (const { passed, label: name, detail } of validateAssets(built.flows, doc.assets)) {
      checks.push({ layer: "asset", status: passed ? "pass" : onchain ? "warn" : "fail", label: name,
        detail: passed || !onchain ? detail : `${detail}. The operator does not check this on an onchain transaction yet.` });
    }
  }

  step.inputs.forEach((input, position) => {
    const card = input.from.kind === "card" ? cardOf(doc, input.from.id) : undefined;
    if (!card) return;
    const definition = definitions(card);
    const path = world.pathOf(step, input);
    const resolver = world.resolver(card);
    const name = `Input ${position} · ${definition?.artifact.contractName ?? "contract"}.${pathName(doc, step, input) ?? "?"}`;
    if (!definition || !path || !resolver) {
      checks.push({
        layer: "contract", input: position, status: "unsupported", label: name,
        detail: !definition ? "The contract has not compiled."
          : definesPath(doc, input) ? `This step defines the path, and the path is not generated yet. ${unfinished ?? "Problems lists what the step still needs."}`
            : "The compiled contract has no such path.",
      });
      return;
    }
    const file = card.definition.kind === "source" ? card.definition.entry : undefined;
    let operatorSigns: boolean | undefined;
    if (path.enforcement === "operator") {
      let items: Item[] | undefined;
      try { items = path.asm.map((token) => resolver.item(token)); } catch (error) {
        checks.push({ layer: "contract", input: position, status: "unsupported", label: name, detail: error instanceof Error ? error.message : String(error) });
      }
      if (items) {
        // A generated path takes each issued group's packet position as a witness, in the order the step issues them.
        const positions = definesPath(doc, input) ? issuedGroups(built.flows) : [];
        const groupWitness = path.inputs.filter(({ type }) => type === "AssetGroup").flatMap(({ name: witness }, at) =>
          (positions[at] === undefined ? [] : [[witness, encodeNum(BigInt(positions[at]))] as const]));
        const witness = witnessScalars(path.inputs, definition.artifact, input.witness, { ...guardDefaults(world, input), ...Object.fromEntries(groupWitness) });
        const expiry = expiryOf(doc, input.from);
        const result = run(items, [...witness].reverse(), {
          tx: built.tx, inputIndex: position + inputOffset(step), now: BigInt(doc.scenario.now),
          ...(expiry ? { expiry: BigInt(expiry.at) } : {}),
          ...(step.scope === "batch" ? { intentMessage: proofMessage(doc, step) } : {}),
          checkSig: (signature) => equal(signature, signed), checkSigFromStack: (signature) => equal(signature, signed),
        }, true);
        checks.push(...statementChecks(path, result, items, position, name, file));
        operatorSigns = result.ok && doc.scenario.operatorAvailable;
        if (!doc.scenario.operatorAvailable) {
          checks.push({ layer: "contract", input: position, status: "fail", label: `${name}: operator`, detail: "The operator is unavailable in this scenario, so nothing evaluates or cosigns this path." });
        }
      }
    }
    const leaf = path.leaves.find(({ csv }) => path.enforcement === "bitcoin" || csv === undefined) ?? path.leaves[0];
    if (leaf) checks.push(leafCheck(world, step, position, input, leaf, resolver, operatorSigns, name));
  });

  const slot = (value: bigint, script: Script, assets: { label: string; amount: string }[], text: string, note?: string): SlotView =>
    ({ label: text, sats: String(value), assets, script: short(script), note });
  const state = step.state && {
    ...step.state,
    previous: built.coins[step.state.input]?.prevPackets?.get(step.state.type),
    proposed: built.tx.packets.get(step.state.type),
  };
  return {
    ok: !checks.some(({ status }) => status === "fail" || status === "unsupported"),
    checks,
    assumptions: [...world.assumptions(), ...seeded],
    txid: hex(reversed(built.tx.id)),
    inputs: step.inputs.map((input, position) => {
      const coin = built.coins[position];
      const card = input.from.kind === "card" ? cardOf(doc, input.from.id) : undefined;
      return slot(coin.value, coin.script, coin.assets.map(({ asset, amount }) => ({ label: label(asset), amount: String(amount) })),
        card ? definitions(card)?.artifact.contractName ?? "contract" : doc.funding.find(({ id }) => id === input.from.id)?.label ?? "funding", coin.origin);
    }),
    outputs: built.tx.outputs.map(({ value, script }, index) => {
      const output = step.outputs[index];
      const text = output ? `Output ${index}` : script === anchor ? `Output ${index} · P2A anchor` : `Output ${index} · extension`;
      return slot(value, script, (output?.assets ?? []).map(({ asset, amount }) => ({ label: label(asset), amount })), text, built.notes.get(index));
    }),
    packets: [...built.tx.packets].map(([type, data]): PacketView => {
      if (type === assetPacketType) return { type, kind: "asset", name: "Asset packet", hex: hex(data) };
      if (type === emulatorPacketType) return { type, kind: "emulator", name: "Arkade Script packet (mock placeholder)", hex: hex(data) };
      const format = formatOf(step.packets.find((packet) => packet.type === type)?.format ?? "raw");
      return { type, kind: "application", name: format.name, hex: hex(data), fields: format.fields.length ? decodePacket(format, data) : undefined };
    }),
    flows: built.flows.map((flow) => {
      const id = world.assetId(flow.asset) ?? (flow.fresh ? { txid: built.tx.id, gidx: built.flows.indexOf(flow) } : undefined);
      return { ...flow, id: id && `${hex(reversed(id.txid))}:${id.gidx}` };
    }),
    state: state && {
      ...state, previous: state.previous && hex(state.previous), proposed: state.proposed && hex(state.proposed),
      origin: built.coins[state.input]?.origin ?? "an unknown transaction",
    },
  };
}
