import type { ContractActorNode, GraphIR, TransitionInput, Value } from "@arkade-os/compiler-ir";
import type { Primitive, Selection } from "./model";

export function unusedName(prefix: string, names: readonly string[]) {
  let index = 1;
  while (names.includes(`${prefix}${index}`)) index += 1;
  return `${prefix}${index}`;
}

export function newInput(actor: ContractActorNode): TransitionInput {
  const signature = actor.state.some(({ name }) => name === "ownerSig")
    ? unusedName("ownerSig", actor.state.map(({ name }) => name)) : "ownerSig";
  return {
    actor: actor.id,
    sats: "330",
    assets: [],
    witness: [{ name: signature, type: "signature" }],
    authorization: { signature, key: actor.exit.key },
  };
}

export function initialValue(type: string, sources: readonly ContractActorNode[]): Value {
  const shared = sources[0]?.state.find((field) =>
    field.type === type && sources.every((source) => source.state.some(
      (candidate) => candidate.name === field.name && candidate.type === type,
    )),
  );
  if (shared) return { kind: "state", field: shared.name };
  if (type === "pubkey" || type === "bytes") return { kind: "literal", value: "" };
  if (type === "int") return { kind: "literal", value: "0" };
  if (type === "bool") return { kind: "literal", value: false };
  if (type === "bytes20") return { kind: "literal", value: "00".repeat(20) };
  if (type === "bytes32") return { kind: "literal", value: "00".repeat(32) };
  return { kind: "state", field: "" };
}

export function applyPrimitive(graph: GraphIR, primitive: Primitive, selection: Selection | null):
  { graph: GraphIR; selection: Selection; addedId?: string } {
  const next = structuredClone(graph);
  const selectedEdge = selection?.kind === "transition" ? next.transitions.find(({ id }) => id === selection.id) : undefined;
  const selectedActor = next.actors.find(({ id, exit }) =>
    id === selection?.id || exit.id === selection?.id ||
    (selectedEdge?.inputs.length === 1 && selectedEdge.inputs[0].actor === id),
  );
  const actor = selectedActor ?? next.actors[0];
  const edge = selectedEdge
    ?? next.transitions.find(({ inputs }) => inputs.some(({ actor: id }) => id === actor?.id))
    ?? next.transitions[0];
  const ids = [
    ...next.actors.flatMap(({ id, exit }) => [id, exit.id]),
    ...next.destinations.map(({ id }) => id),
    ...next.transitions.map(({ id }) => id),
  ];
  if (primitive === "actor") {
    const id = unusedName("actor-", ids);
    const name = unusedName("Actor", next.actors.map(({ name }) => name));
    const exitId = unusedName(`${id}-exit-`, ids);
    next.actors.push({
      id, name, state: [{ name: "owner", type: "pubkey" }], assetBindings: [],
      exit: { id: exitId, key: "owner", delay: { kind: "operator" } },
    });
    return { graph: next, selection: { kind: "actor", id }, addedId: id };
  }
  if (primitive === "destination") {
    const id = unusedName("payout-", ids);
    next.destinations.push({ id, outputKey: "" });
    return { graph: next, selection: { kind: "destination", id }, addedId: id };
  }
  if (primitive === "transition") {
    if (!actor) throw new Error("Add a contract actor before creating a transition.");
    const id = unusedName("spend-", ids);
    const name = unusedName("spend", next.transitions.map(({ name }) => name));
    next.transitions.push({
      id, name, inputs: [newInput(actor)],
      outputs: [{ target: { kind: "preserve", actor: actor.id }, sats: "330", assets: [] }],
    });
    return { graph: next, selection: { kind: "transition", id }, addedId: id };
  }
  if (primitive === "exit") {
    if (!selectedActor) throw new Error("Select a contract actor to edit its exit.");
    const id = selectedActor.exit.id;
    return { graph, selection: { kind: "exit", id }, addedId: id };
  }
  if (primitive === "timelock") {
    if (!edge) throw new Error("Add a spend transition before setting its timelock.");
    edge.notBefore ??= 1_800_000_000;
    return { graph: next, selection: { kind: "transition", id: edge.id } };
  }
  if (!actor) throw new Error("Add a contract actor before binding an asset.");
  const id = unusedName("asset-", next.assets.map((entry) => entry.id));
  const genesisTxid = () => Array.from(crypto.getRandomValues(new Uint8Array(32)),
    (byte) => byte.toString(16).padStart(2, "0")).join("");
  let txid = genesisTxid();
  while (/^0+$/.test(txid) || next.assets.some((asset) => asset.txid === txid && asset.gidx === 0)) txid = genesisTxid();
  next.assets.push({ id, txid, gidx: 0 });
  if (selection?.kind === "transition" && edge) {
    const input = edge.inputs[0];
    const output = edge.outputs[0];
    const inputActor = next.actors.find(({ id }) => id === input?.actor);
    if (!input || !output || !inputActor) throw new Error("Add an actor input and output before routing an asset.");
    inputActor.assetBindings.push(id);
    input.assets.push({ asset: id, amount: "1" });
    output.assets.push({ asset: id, amount: "1" });
    const targetId = output.target.kind === "actor" ? output.target.id
      : output.target.kind === "preserve" ? output.target.actor : undefined;
    const targetActor = next.actors.find(({ id }) => id === targetId);
    if (targetActor && !targetActor.assetBindings.includes(id)) targetActor.assetBindings.push(id);
    return { graph: next, selection };
  }
  actor.assetBindings.push(id);
  return { graph: next, selection: { kind: "actor", id: actor.id } };
}
