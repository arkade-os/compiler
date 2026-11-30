import { GraphIRSchema } from "@arkade-os/compiler-ir";
import type { GraphIR, TransitionOutput } from "@arkade-os/compiler-ir";
import fixture from "../../../packages/compiler-ir/examples/escrow-orderbook.json";
import type { Selection } from "./model";
import { initialValue, newInput } from "./primitives";

const storageKey = "arkade-studio-v1";
export const sampleGraph = () => GraphIRSchema.parse(fixture);

export function loadGraph(): GraphIR {
  try {
    const content = localStorage.getItem(storageKey);
    if (content) return GraphIRSchema.parse(JSON.parse(content));
  } catch {
    return sampleGraph();
  }
  return sampleGraph();
}

export function saveGraph(graph: GraphIR) {
  if (!GraphIRSchema.safeParse(graph).success) return;
  try {
    localStorage.setItem(storageKey, JSON.stringify(graph));
  } catch {
    // The workspace stays editable when storage is disabled.
  }
}

export function itemLabel(graph: GraphIR, selection: Selection) {
  switch (selection.kind) {
    case "actor": return graph.actors.find(({ id }) => id === selection.id)?.name ?? selection.id;
    case "transition": return graph.transitions.find(({ id }) => id === selection.id)?.name ?? selection.id;
    case "exit": return graph.actors.find(({ exit }) => exit.id === selection.id)?.name ?? selection.id;
    case "destination": return selection.id;
  }
}

export function fileForSelection(graph: GraphIR, selection: Selection | null) {
  if (!selection) return undefined;
  const actor = selection.kind === "actor" ? graph.actors.find(({ id }) => id === selection.id)
    : selection.kind === "exit" ? graph.actors.find(({ exit }) => exit.id === selection.id)
    : selection.kind === "transition" ? graph.actors.find(({ id }) =>
      id === graph.transitions.find((edge) => edge.id === selection.id)?.inputs[0]?.actor)
    : undefined;
  return actor ? `${actor.name}.ark` : undefined;
}

export function selectionForId(graph: GraphIR, id: string): Selection | undefined {
  if (graph.actors.some((actor) => actor.id === id)) return { kind: "actor", id };
  if (graph.transitions.some((edge) => edge.id === id)) return { kind: "transition", id };
  if (graph.actors.some((actor) => actor.exit.id === id)) return { kind: "exit", id };
  if (graph.destinations.some((destination) => destination.id === id)) return { kind: "destination", id };
}

export function connectGraph(graph: GraphIR, source: string, target: string): { graph: GraphIR; selection: Selection } {
  const updated = structuredClone(graph);
  const sourceActor = updated.actors.find(({ id }) => id === source);
  const targetActor = updated.actors.find(({ id }) => id === target);
  const targetDestination = updated.destinations.find(({ id }) => id === target);
  const to = updated.transitions.find(({ id }) => id === target);
  const from = updated.transitions.find(({ id }) => id === source);
  if (sourceActor && to) {
    if (to.inputs.some((slot) => slot.actor === source)) throw Error("This actor already spends through the transition.");
    to.inputs.push(newInput(sourceActor));
    return { graph: updated, selection: { kind: "transition", id: to.id } };
  }
  if (from && (targetActor || targetDestination)) {
    if (from.outputs.some(({ target: slot }) => slot.kind === "preserve" ? slot.actor === target : slot.id === target)) {
      throw Error("This transition already routes an output to that node.");
    }
    let output: TransitionOutput["target"];
    if (targetDestination) {
      output = { kind: "destination", id: target };
    } else if (targetActor && from.inputs.some(({ actor }) => actor === target)) {
      output = { kind: "preserve", actor: target };
    } else {
      const participants = updated.actors.filter(({ id }) => from.inputs.some(({ actor }) => id === actor));
      output = {
        kind: "actor",
        id: target,
        arguments: targetActor!.state.map(({ type, name }) =>
          participants.every((actor) => actor.state.some((field) => field.name === name && field.type === type))
            ? { kind: "state", field: name }
            : initialValue(type, participants)),
      };
    }
    from.outputs.push({ target: output, sats: "330", assets: [] });
    return { graph: updated, selection: { kind: "transition", id: from.id } };
  }
  throw Error("Connect an actor to a transition, or a transition to an actor or destination.");
}
