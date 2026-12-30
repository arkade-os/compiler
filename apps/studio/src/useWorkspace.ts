import { useEffect, useMemo, useState } from "react";
import type { CompilerArtifact, DebugInfo, Diagnostic } from "@arkade-os/compiler";
import { GraphLoweringError, lowerGraphToArk, type ArkProject, type GraphIR } from "@arkade-os/compiler-ir";
import { compilerDiagnostic, graphDiagnostic, uniqueDiagnostics } from "./diagnostics";
import { inspectArtifact, type PathInfo } from "./engine/inspect.ts";
import { definitionKey, deriveGraph, type StudioDoc } from "./engine/plan.ts";
import type { ExplorerSources, StudioCompilerSettings, StudioIssue } from "./model";

export interface Compiled {
  entry: string;
  files: Record<string, string>;
  artifact: CompilerArtifact | null;
  debug: DebugInfo | null;
  diagnostics: Diagnostic[];
  paths: PathInfo[];
  error?: string;
}

export interface Workspace {
  status: "compiling" | "ready" | "invalid" | "error";
  /** Compile results by definition key. */
  compiled: ReadonlyMap<string, Compiled>;
  /** Generated source for the graph-authored definitions. */
  project: ArkProject | null;
  graph: GraphIR | null;
  issues: StudioIssue[];
}

const cache = new Map<string, Promise<Compiled>>();
// The same generated sources keep one file set, so an edit that changes no source recompiles nothing.
const projects = new Map<string, ArkProject>();
const fileSets = new WeakMap<object, number>();
let nextFileSet = 0;

export function compileEntry(compiler: StudioCompilerSettings, entry: string, files: Record<string, string>): Promise<Compiled> {
  if (!fileSets.has(files)) fileSets.set(files, nextFileSet++);
  const key = JSON.stringify([compiler.url, compiler.optimize, entry, fileSets.get(files)]);
  let pending = cache.get(key);
  if (!pending) {
    pending = (async (): Promise<Compiled> => {
      try {
        const engine: typeof import("@arkade-os/compiler") = await import(/* @vite-ignore */ compiler.url);
        const { artifact, debug, diagnostics } = await engine.compile({ entry, files }, { debug: true, optimize: compiler.optimize });
        return { entry, files, artifact, debug, diagnostics, paths: artifact ? inspectArtifact(artifact, debug) : [] };
      } catch (error) {
        cache.delete(key);
        return { entry, files, artifact: null, debug: null, diagnostics: [], paths: [], error: error instanceof Error ? error.message : String(error) };
      }
    })();
    cache.set(key, pending);
    if (cache.size > 200) cache.delete(cache.keys().next().value!);
  }
  return pending;
}

export function useWorkspace(doc: StudioDoc, explorer: ExplorerSources, compiler: StudioCompilerSettings | null, compilerError?: string): Workspace {
  // What compiling reads. Positions, the scenario, labels, witnesses and packets change no source.
  const derived = useMemo(() => JSON.stringify([
    doc.structs, doc.definitions, doc.recipients, doc.assets, doc.funding.map(({ id, sats, assets }) => [id, sats, assets]),
    doc.cards.map(({ label: _label, ...card }) => card),
    doc.steps.map(({ packets: _packets, state: _state, inputs, ...step }) => [step, inputs.map(({ witness: _witness, ...input }) => input)]),
  ]), [doc]);
  const [result, setResult] = useState<{ key: unknown[]; workspace: Workspace }>();
  const key = [derived, explorer.files, compiler];

  useEffect(() => {
    if (!compiler) return;
    let cancelled = false;
    const timeout = window.setTimeout(async () => {
      const entries = [...new Set(doc.cards.flatMap(({ definition }) => (definition.kind === "source" ? [definition.entry] : [])))].sort();
      const cardsOf = (definition: string) => doc.cards.filter((card) => definitionKey(card.definition) === definition).map(({ id }) => id);
      const issues: StudioIssue[] = [];
      const compiled = new Map<string, Compiled>();
      // Explorer contracts compile first: a generated path that constructs one needs its constructor.
      await Promise.all(entries.map(async (entry) => {
        const definition = `source:${entry}`;
        if (!Object.hasOwn(explorer.files, entry)) {
          issues.push({ severity: "error", code: "missing-source", message: `${entry} is no longer in the Explorer.`, ids: cardsOf(definition) });
          return;
        }
        const output = await compileEntry(compiler, entry, explorer.files);
        compiled.set(definition, output);
        issues.push(...output.diagnostics.map(({ severity, code, message, file, start }): StudioIssue =>
          ({ severity, code: code ?? undefined, message, file, line: start?.line, ids: cardsOf(definition) })));
      }));
      if (cancelled) return;
      const { graph, issues: planIssues } = deriveGraph(doc, (entry) => {
        const artifact = compiled.get(`source:${entry}`)?.artifact;
        return artifact ? { name: artifact.contractName, parameters: artifact.constructorInputs } : undefined;
      });
      issues.push(...planIssues);
      let project: ArkProject | null = null;
      if (graph) {
        try {
          const lowered = lowerGraphToArk(graph);
          // An imported file comes with everything it imports, so the generated project compiles on its own.
          const supplied: Record<string, string> = {};
          for (const file of lowered.imports) Object.assign(supplied, compiled.get(`source:${file}`)?.artifact?.source?.files);
          const clash = Object.keys(lowered.files).find((name) => Object.hasOwn(supplied, name));
          if (clash) {
            issues.push({ severity: "error", code: "file-collision", ids: [], message: `The generated file ${clash} has the name of an Explorer file that a generated path imports. Rename the contract.` });
          }
          // A generated file would replace the Explorer file of the same name, so a clash publishes no project at all.
          if (!clash) {
            const files = { ...supplied, ...lowered.files };
            const known = JSON.stringify(files);
            project = projects.get(known) ?? { ...lowered, files };
            projects.set(known, project);
            if (projects.size > 20) projects.delete(projects.keys().next().value!);
          }
        } catch (error) {
          if (!(error instanceof GraphLoweringError)) throw error;
          issues.push(...error.issues.map((issue) => graphDiagnostic(graph, issue)));
        }
      }
      if (graph && project) {
        const generated = project;
        await Promise.all(graph.actors.map(async (actor) => {
          const output = await compileEntry(compiler, `${actor.name}.ark`, generated.files);
          compiled.set(`graph:${actor.id}`, output);
          issues.push(...output.diagnostics.map((issue) => compilerDiagnostic(graph, generated, issue)));
        }));
      }
      if (cancelled) return;
      const cards = doc.cards.map(({ id, definition }) => [id, definitionKey(definition)]);
      // Graph issues name definitions and steps; a definition stands for every card that uses it.
      const expanded = issues.map((issue) => ({ ...issue, ids: issue.ids.flatMap((id) => [id, ...cards.filter(([, key]) => key === `graph:${id}`).map(([card]) => card)]) }));
      const failures = [...compiled.values()].map(({ error }) => error).filter((error) => error !== undefined);
      for (const message of new Set(failures)) expanded.push({ severity: "error", code: "compiler-runtime", message, ids: [] });
      setResult({
        key,
        workspace: {
          status: failures.length ? "error" : expanded.some(({ severity }) => severity === "error") ? "invalid" : "ready",
          compiled, project, graph, issues: uniqueDiagnostics(expanded),
        },
      });
    }, 150);
    return () => { cancelled = true; window.clearTimeout(timeout); };
  }, key);

  return useMemo<Workspace>(() => {
    if (!compiler && compilerError) {
      return { status: "error", compiled: new Map(), project: null, graph: null, issues: [{ severity: "error", code: "compiler", message: compilerError, ids: [] }] };
    }
    const current = result && result.key.every((part, index) => part === key[index]);
    // Keep the last results on screen while a new revision compiles.
    return current ? result.workspace : { ...(result?.workspace ?? { compiled: new Map(), project: null, graph: null, issues: [] }), status: "compiling" };
  }, [result, compiler, compilerError, ...key]);
}
