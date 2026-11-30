import { lowerGraphToArk, PubkeyDestinationSchema } from "@arkade-os/compiler-ir";
import type { AssetAllocation, GraphIR, TransitionEdge, Value } from "@arkade-os/compiler-ir";

type Literal = Extract<Value, { kind: "literal" }>["value"];
type Actor = GraphIR["actors"][number];
type Target = TransitionEdge["outputs"][number]["target"];

type MockScript =
  | { kind: "actor"; id: string; arguments: Literal[] }
  | { kind: "destination"; outputKey: string };

interface MockSlot {
  sats: string;
  assets: AssetAllocation[];
  script: MockScript;
}

interface MockInput extends MockSlot {
  activeIndex: string;
  witness: Record<string, string | boolean>;
}

export interface MockSpend {
  inputs: MockInput[];
  outputs: MockSlot[];
  now: string;
  anchor: boolean;
  extension: boolean;
  anchorSats: string;
  extensionSats: string;
  assetPacket: boolean;
  localAssetInputs: boolean;
  existingAssets: boolean;
}

export interface SimulationCheck {
  label: string;
  passed: boolean;
  detail: string;
}

export interface MockExit {
  elapsedSeconds: string;
  operatorDelaySeconds: string;
  signature: boolean;
}

const mockKey = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const mockPreimage = "61726b6164652d73747564696f";
const mockDigest = "aa5a3e8c8b685cd4f1e8db5e99aebee3440d28adfc4e3abb1cc625facccefec5";
const mockTime = 1_800_000_000;
const int = /^-?(?:0|[1-9][0-9]{0,18})(?![\s\S])/;
const hex = /^(?:[0-9a-f]{2})*(?![\s\S])/i;

function integer(value: unknown): bigint | undefined {
  if (typeof value !== "string" || !int.test(value)) return undefined;
  const n = BigInt(value);
  return n < -9223372036854775807n || n > 9223372036854775807n ? undefined : n;
}

function typeArray(type: string) {
  const match = /^(\w+)\[(\d+)\](.*)$/.exec(type);
  return match ? { length: Number(match[2]), element: match[1] + match[3] } : undefined;
}

function sampleValue(graph: GraphIR, type: string, depth = 0): Literal {
  if (depth > 20) return null;
  const array = typeArray(type);
  if (array) {
    return Array.from({ length: Math.min(array.length, 1000) },
      () => sampleValue(graph, array.element, depth + 1));
  }
  const struct = graph.structs?.find(({ name }) => name === type);
  if (struct) {
    return Object.fromEntries(struct.fields.map((field) =>
      [field.name, sampleValue(graph, field.type, depth + 1)]));
  }
  switch (type) {
    case "int": return "0";
    case "bool": return false;
    case "pubkey": return mockKey;
    case "bytes20": return "00".repeat(20);
    case "bytes32": return "00".repeat(32);
    default: return "";
  }
}

function typedValue(graph: GraphIR, type: string, value: unknown): Literal | undefined {
  const array = typeArray(type);
  if (array) {
    if (!Array.isArray(value) || value.length !== array.length) return undefined;
    const elements = value.map((item: unknown) => typedValue(graph, array.element, item));
    return elements.every((item) => item !== undefined) ? elements as Literal[] : undefined;
  }
  const struct = graph.structs?.find(({ name }) => name === type);
  if (struct) {
    if (!value || typeof value !== "object" || Array.isArray(value) ||
        Object.keys(value).length !== struct.fields.length) return undefined;
    const object = value as Record<string, unknown>;
    const fields = struct.fields.map(({ name, type }) => [name, typedValue(graph, type, object[name])] as const);
    return fields.every(([, item]) => item !== undefined)
      ? Object.fromEntries(fields) as Record<string, Literal> : undefined;
  }
  if (type === "bool") return typeof value === "boolean" ? value : undefined;
  if (type === "int") return integer(value)?.toString();
  if (typeof value !== "string" || !hex.test(value)) return undefined;
  if (type === "pubkey") return PubkeyDestinationSchema.shape.outputKey.safeParse(value).success ? value.toLowerCase() : undefined;
  const size = type === "bytes20" ? 40 : type === "bytes32" ? 64 : undefined;
  return size === undefined || value.length === size ? value.toLowerCase() : undefined;
}

function readState(graph: GraphIR, script: MockScript, name: string): Literal | undefined {
  if (script.kind !== "actor") return undefined;
  const actor = graph.actors.find(({ id }) => id === script.id);
  const field = actor?.state.findIndex((field) => field.name === name) ?? -1;
  if (!actor || field < 0) return undefined;
  return typedValue(graph, actor.state[field].type, script.arguments[field]);
}

function instantiate(graph: GraphIR, actor: Actor, values: Value[], source: MockScript): MockScript | undefined {
  const args = values.map((value, index) => {
    const resolved = value.kind === "literal" ? value.value : readState(graph, source, value.field);
    return typedValue(graph, actor.state[index]?.type ?? "", resolved);
  });
  if (args.some((argument) => argument === undefined)) return undefined;
  return { kind: "actor", id: actor.id, arguments: args as Literal[] };
}

function outputScript(graph: GraphIR, target: Target, edge: TransitionEdge, mock: MockSpend, verifier: MockInput) {
  if (target.kind === "destination") {
    const destination = graph.destinations.find(({ id }) => id === target.id);
    return destination && { kind: "destination" as const, outputKey: destination.outputKey.toLowerCase() };
  }
  if (target.kind === "preserve") {
    return mock.inputs[edge.inputs.findIndex(({ actor }) => actor === target.actor)]?.script;
  }
  const actor = graph.actors.find(({ id }) => id === target.id);
  return actor && instantiate(graph, actor, target.arguments, verifier.script);
}

function sameScript(graph: GraphIR, actual: MockScript | undefined, expected: MockScript | undefined): boolean {
  if (!actual || !expected) return false;
  if (actual.kind === "destination" && expected.kind === "destination") {
    return actual.outputKey.toLowerCase() === expected.outputKey.toLowerCase();
  }
  if (actual.kind !== "actor" || expected.kind !== "actor" || actual.id !== expected.id) return false;
  const actor = graph.actors.find(({ id }) => id === expected.id);
  return !!actor && actual.arguments.length === actor.state.length &&
    expected.arguments.length === actor.state.length && actor.state.every(({ type }, index) => {
      const left = typedValue(graph, type, actual.arguments[index]);
      const right = typedValue(graph, type, expected.arguments[index]);
      return left !== undefined && right !== undefined && JSON.stringify(left) === JSON.stringify(right);
    });
}

export function createMockSpend(graph: GraphIR, edge: TransitionEdge): MockSpend {
  const inputs = edge.inputs.map((slot, index): MockInput => {
    const actor = graph.actors.find(({ id }) => id === slot.actor);
    const state = actor?.state ?? [];
    const script: MockScript = {
      kind: "actor",
      id: slot.actor,
      arguments: state.map(({ type, name }) => {
        if (slot.hashlock?.digest === name) return mockDigest;
        if (typeof edge.notBefore === "object" && edge.notBefore.field === name) return String(mockTime);
        return sampleValue(graph, type);
      }),
    };
    const witness = Object.fromEntries(slot.witness.map(({ name, type }) => {
      if (name === slot.authorization.signature) return [name, true];
      if (name === slot.hashlock?.preimage) return [name, mockPreimage];
      const equals = slot.equals?.find((guard) => guard.witness === name);
      const value = equals ? readState(graph, script, equals.state) : sampleValue(graph, type);
      return [name, typeof value === "string" ? value : JSON.stringify(value ?? null)];
    }));
    return { sats: slot.sats, assets: structuredClone(slot.assets), script, activeIndex: String(index), witness };
  });

  const mock: MockSpend = {
    inputs,
    outputs: [],
    now: String(Math.max(mockTime, typeof edge.notBefore === "number" ? edge.notBefore : 0)),
    anchor: true,
    extension: true,
    anchorSats: "0",
    extensionSats: "0",
    assetPacket: edge.inputs.some(({ assets }) => assets.length > 0),
    localAssetInputs: true,
    existingAssets: true,
  };
  edge.inputs.forEach(({ actor, peer }, index) => {
    if (peer?.kind !== "contract" || inputs.length < 2) return;
    const template = graph.actors.find(({ id }) => id === actor);
    const verifier = inputs[index === 0 ? 1 : 0];
    const expected = template && instantiate(graph, template, peer.arguments, verifier.script);
    if (expected) inputs[index].script = expected;
  });
  mock.outputs = edge.outputs.map(({ target, sats, assets }) => ({
    sats,
    assets: structuredClone(assets),
    script: outputScript(graph, target, edge, mock, inputs[0]) ?? { kind: "destination", outputKey: "" },
  }));
  return mock;
}

function allocations(slots: { assets: AssetAllocation[] }[], asset: string) {
  return slots.flatMap((slot) => slot.assets.filter((allocation) => allocation.asset === asset));
}

function exactAmount(actual: unknown, expected: string) {
  const actualInt = integer(actual);
  return actualInt !== undefined && actualInt === integer(expected);
}

async function sha256(input: string) {
  if (!hex.test(input)) return undefined;
  const bytes = Uint8Array.from(input.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16));
  const output = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(output), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function simulateSpend(graph: GraphIR, transitionId: string, mock: MockSpend): Promise<SimulationCheck[]> {
  lowerGraphToArk(graph);
  const edge = graph.transitions.find(({ id }) => id === transitionId);
  if (!edge) throw new Error("Select an existing Arkade spend.");
  const checks: SimulationCheck[] = [];
  const check = (label: string, passed: boolean, detail: string) => checks.push({ label, passed, detail });
  const transfer = edge.inputs.some(({ assets }) => assets.length > 0);
  const outputCount = mock.outputs.length + Number(mock.anchor) + Number(mock.extension);

  check("Input count", edge.inputs.length === mock.inputs.length, `${edge.inputs.length} virtual inputs expected`);
  check("Output count", outputCount === edge.outputs.length + 2, `${edge.outputs.length} assigned outputs, plus anchor and extension`);
  check("Protocol outputs", mock.anchor && mock.extension && exactAmount(mock.anchorSats, "0") &&
    exactAmount(mock.extensionSats, "0"), "The P2A anchor and extension each carry 0 sats");
  check("Asset packet", mock.assetPacket === transfer, transfer ? "An asset packet is required" : "A BTC-only spend has no asset packet");

  const checkSlot = (label: string, actual: MockSlot | undefined, sats: string, assets: AssetAllocation[]) => {
    check(`${label} value`, exactAmount(actual?.sats, sats), `${sats} sats expected`);
    if (!transfer) return;
    const exact = mock.assetPacket && actual?.assets.length === assets.length &&
      assets.every(({ asset, amount }) =>
        actual.assets.filter((allocation) => allocation.asset === asset && exactAmount(allocation.amount, amount)).length === 1);
    check(`${label} assets`, exact, assets.map(({ asset, amount }) => `${amount} ${asset}`).join(", ") || "No asset allocations expected");
  };

  for (const [index, slot] of edge.inputs.entries()) {
    const actual = mock.inputs[index];
    const actor = graph.actors.find(({ id }) => id === slot.actor)!;
    const label = `Input ${index} · ${actor.name}`;
    checkSlot(label, actual, slot.sats, slot.assets);
    check(`${label} invocation`, actual?.script.kind === "actor" && actual.script.id === actor.id &&
      exactAmount(actual.activeIndex, String(index)), `Run ${edge.name} on input ${index}`);
    const key = actual && readState(graph, actual.script, slot.authorization.key);
    check(`${label} mock signature`, typeof key === "string" && actual?.witness[slot.authorization.signature] === true,
      `Authorize ${slot.authorization.key} with mock witness ${slot.authorization.signature}`);

    if (slot.hashlock) {
      const witness = actual?.witness[slot.hashlock.preimage];
      const expected = actual && readState(graph, actual.script, slot.hashlock.digest);
      const computed = typeof witness === "string" ? await sha256(witness) : undefined;
      check(`${label} SHA-256 hashlock`, computed !== undefined && computed === expected,
        `SHA-256 of ${slot.hashlock.preimage} must match ${slot.hashlock.digest}`);
    }

    for (const guard of slot.equals ?? []) {
      const field = actor.state.find(({ name }) => name === guard.state)!;
      let value: unknown = actual?.witness[guard.witness];
      if (typeof value === "string" && (field.type === "bool" || typeArray(field.type)
          || graph.structs?.some(({ name }) => name === field.type))) {
        try { value = JSON.parse(value); } catch { value = undefined; }
      }
      const witness = typedValue(graph, field.type, value);
      const expected = actual && readState(graph, actual.script, guard.state);
      check(`${label} state equality`, witness !== undefined && expected !== undefined &&
        JSON.stringify(witness) === JSON.stringify(expected), `${guard.witness} must equal ${guard.state}`);
    }

    if (edge.notBefore !== undefined) {
      const now = integer(mock.now);
      const expected = typeof edge.notBefore === "number" ? BigInt(edge.notBefore)
        : integer(actual && readState(graph, actual.script, edge.notBefore.field));
      check(`${label} operator clock`, now !== undefined && expected !== undefined && now >= expected,
        `Earliest spend ${expected ?? "requires constructor state"}`);
    }

    for (const [peerIndex, peer] of edge.inputs.entries()) {
      if (peerIndex === index || !actual || !peer.peer) continue;
      const peerSlot = mock.inputs[peerIndex];
      if (peer.peer.kind === "contract") {
        const template = graph.actors.find(({ id }) => id === peer.actor)!;
        const expected = instantiate(graph, template, peer.peer.arguments, actual.script);
        check(`${label} peer ${peerIndex}`, sameScript(graph, peerSlot?.script, expected), `Expected ${template.name} template and constructor state`);
      } else {
        const asset = peer.peer.asset;
        const expected = peer.assets.find((allocation) => allocation.asset === asset)!;
        const match = peerSlot?.assets.find((allocation) => allocation.asset === asset);
        check(`${label} peer ${peerIndex}`, mock.assetPacket && exactAmount(match?.amount, expected.amount),
          `Expected the ${asset} credential on input ${peerIndex}`);
      }
    }

    edge.outputs.forEach(({ target }, outputIndex) => {
      const expected = actual && outputScript(graph, target, edge, mock, actual);
      check(`${label} → output ${outputIndex}`, sameScript(graph, mock.outputs[outputIndex]?.script, expected),
        target.kind === "destination" ? `Pinned destination ${target.id}`
          : target.kind === "actor" ? `Successor ${target.id} with committed constructor state`
          : `Preserve the script for ${target.actor}`);
    });
  }
  edge.outputs.forEach(({ sats, assets }, index) => checkSlot(`Output ${index}`, mock.outputs[index], sats, assets));

  if (transfer) {
    const expectedAssets = new Set(edge.inputs.flatMap(({ assets }) => assets.map(({ asset }) => asset)));
    const actualAssets = new Set([...mock.inputs, ...mock.outputs].flatMap(({ assets }) => assets.map(({ asset }) => asset)));
    check("Asset group count", mock.assetPacket && actualAssets.size === expectedAssets.size,
      `${expectedAssets.size} existing asset groups expected`);
    for (const asset of expectedAssets) {
      const input = allocations(mock.inputs, asset);
      const output = allocations(mock.outputs, asset);
      const expectedInput = allocations(edge.inputs, asset);
      const expectedOutputRecords = allocations(edge.outputs, asset).length;
      const expectedTotal = expectedInput.reduce((sum, { amount }) => sum + BigInt(amount), 0n);
      const total = (items: AssetAllocation[]) => items.reduce((sum, { amount }) => sum + (integer(amount) ?? -1n), 0n);
      check(`Asset conservation · ${asset}`, mock.assetPacket && mock.localAssetInputs && mock.existingAssets &&
        input.length === expectedInput.length && output.length === expectedOutputRecords &&
        total(input) === expectedTotal && total(output) === expectedTotal,
        `${expectedTotal} units in and out using local inputs`);
    }
  }

  return checks;
}

export function simulateExit(graph: GraphIR, exitId: string, mock: MockExit): SimulationCheck[] {
  lowerGraphToArk(graph);
  const actor = graph.actors.find(({ exit }) => exit.id === exitId);
  if (!actor) throw new Error("Select an existing Bitcoin exit.");
  const elapsed = integer(mock.elapsedSeconds);
  const delay = actor.exit.delay.kind === "seconds" ? BigInt(actor.exit.delay.seconds) : integer(mock.operatorDelaySeconds);
  const validDelay = delay !== undefined && delay >= 512n && delay % 512n === 0n && delay <= 33_553_920n;
  return [
    {
      label: "Bitcoin relative timelock",
      passed: validDelay && elapsed !== undefined && elapsed >= delay,
      detail: validDelay ? `${delay} seconds required since confirmation` : "Enter a valid time-based CSV delay in 512-second units",
    },
    {
      label: "Mock owner signature",
      passed: mock.signature,
      detail: `Authorize the constructor key ${actor.exit.key}`,
    },
  ];
}
