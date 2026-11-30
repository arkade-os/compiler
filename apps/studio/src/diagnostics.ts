import type { Diagnostic } from "@arkade-os/compiler";
import type { ArkProject, GraphIR, GraphIssue, TransitionEdge } from "@arkade-os/compiler-ir";
import type { StudioIssue } from "./model";

function outputId(output: TransitionEdge["outputs"][number]): string {
  return output.target.kind === "preserve" ? output.target.actor : output.target.id;
}

function transitionIds(edge: TransitionEdge): string[] {
  return [edge.id, ...edge.inputs.map(({ actor }) => actor), ...edge.outputs.map(outputId)];
}

function affectedIds(graph: GraphIR, path: GraphIssue["path"]): readonly string[] {
  const [collection, index, part, slot] = path;
  if (collection === "actors" && typeof index === "number") {
    const actor = graph.actors[index];
    if (actor) return [actor.id, ...(part === "exit" && actor.exit ? [actor.exit.id] : [])];
  }
  if (collection === "destinations" && typeof index === "number") {
    const destination = graph.destinations[index];
    if (destination) return [destination.id];
  }
  if (collection === "transitions") {
    if (typeof index !== "number") return graph.transitions.flatMap(transitionIds);
    const edge = graph.transitions[index];
    if (!edge) return [];
    if (part === "inputs" && typeof slot === "number" && edge.inputs[slot]) {
      return [edge.id, edge.inputs[slot].actor];
    }
    if (part === "outputs" && typeof slot === "number" && edge.outputs[slot]) {
      return [edge.id, outputId(edge.outputs[slot])];
    }
    return transitionIds(edge);
  }
  if (collection === "assets" && typeof index === "number") {
    const asset = graph.assets[index];
    if (!asset) return [];
    return [
      ...graph.actors.filter(({ assetBindings }) => assetBindings.includes(asset.id)).map(({ id }) => id),
      ...graph.transitions
        .filter((edge) => [...edge.inputs, ...edge.outputs].some((entry) => entry.assets.some(({ asset: id }) => id === asset.id)))
        .map(({ id }) => id),
    ];
  }
  if (collection === "structs") return graph.actors.map(({ id }) => id);
  return [];
}

export function graphDiagnostic(graph: GraphIR, issue: GraphIssue): StudioIssue {
  return {
    severity: "error",
    code: issue.code,
    message: issue.message,
    path: issue.path,
    ids: [...new Set(affectedIds(graph, issue.path))],
  };
}

export function compilerDiagnostic(graph: GraphIR, project: ArkProject, issue: Diagnostic): StudioIssue {
  const file = issue.file.split(/[/\\]/).pop() ?? issue.file;
  const line = issue.start?.line;
  const ids = new Set<string>();
  const actor = graph.actors.find(({ name }) => `${name}.ark` === file);
  if (actor) ids.add(actor.id);
  const source = project.files[file];
  if (source && line !== undefined) {
    const lines = source.split("\n").slice(0, line);
    for (const text of lines.reverse()) {
      const match = /^\s*\/\/ Graph (?:actor|transition|exit): (\S+)/.exec(text);
      if (match) {
        ids.add(match[1]);
        break;
      }
    }
  }
  return {
    severity: issue.severity,
    code: issue.code ?? undefined,
    message: issue.message,
    file,
    line,
    ids: [...ids],
  };
}

export function uniqueDiagnostics(issues: readonly StudioIssue[]): StudioIssue[] {
  const distinct = new Map<string, StudioIssue>();
  for (const issue of issues) {
    const { code, severity, message, file, line, path } = issue;
    const key = JSON.stringify([code, severity, message, file, line, path]);
    const prior = distinct.get(key);
    distinct.set(key, prior ? { ...prior, ids: [...new Set([...prior.ids, ...issue.ids])] } : issue);
  }
  return [...distinct.values()];
}
