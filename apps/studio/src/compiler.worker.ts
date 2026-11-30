import type { CompilerArtifact } from "@arkade-os/compiler";
import { GraphLoweringError, lowerGraphToArk, type ArkProject, type GraphIR } from "@arkade-os/compiler-ir";
import { compilerDiagnostic, graphDiagnostic, uniqueDiagnostics } from "./diagnostics";
import type { StudioCompilerSettings, StudioIssue } from "./model";

export interface CompileSnapshot {
  status: "compiling" | "ready" | "invalid" | "error";
  project: ArkProject | null;
  artifacts: Record<string, CompilerArtifact>;
  issues: StudioIssue[];
}

export interface CompileRequest {
  revision: number;
  graph: GraphIR;
  compiler?: StudioCompilerSettings;
}

export interface CompileResponse {
  revision: number;
  snapshot: CompileSnapshot;
}

let latestRevision = 0;

self.addEventListener("message", (event: MessageEvent<CompileRequest>) => {
  const { revision } = event.data;
  latestRevision = revision;
  void compileGraph(event.data);
});

async function compileGraph({ graph, revision, compiler }: CompileRequest) {
  let project: ArkProject | null = null;
  const artifacts: Record<string, CompilerArtifact> = {};
  const issues: StudioIssue[] = [];
  function publish(status: CompileSnapshot["status"]) {
    if (latestRevision !== revision) return;
    const message: CompileResponse = {
      revision,
      snapshot: { status, project, artifacts: status === "ready" ? artifacts : {}, issues: uniqueDiagnostics(issues) },
    };
    self.postMessage(message);
  }

  try {
    const lowered = lowerGraphToArk(graph);
    project = lowered;
    publish("compiling");
    const engine = compiler
      ? await import(/* @vite-ignore */ compiler.url) as typeof import("@arkade-os/compiler")
      : import.meta.env.MODE !== "playground" ? await import("@arkade-os/compiler") : undefined;
    if (!engine) throw Error("Select a compiler in the Playground.");
    for (const entry of lowered.entries) {
      if (latestRevision !== revision) return;
      const output = await engine.compile({ entry, files: lowered.files }, { debug: false, optimize: compiler?.optimize });
      if (latestRevision !== revision) return;
      issues.push(...output.diagnostics.map((issue) => compilerDiagnostic(graph, lowered, issue)));
      if (output.artifact) {
        artifacts[entry] = output.artifact;
      } else if (output.diagnostics.every(({ severity }) => severity !== "error")) {
        issues.push({
          severity: "error",
          code: "missing-artifact",
          message: `arkadec returned no artifact for ${entry}.`,
          file: entry,
          ids: graph.actors.filter(({ name }) => `${name}.ark` === entry).map(({ id }) => id),
        });
      }
    }
    publish(issues.some(({ severity }) => severity === "error") ? "invalid" : "ready");
  } catch (error) {
    if (error instanceof GraphLoweringError) {
      issues.push(...error.issues.map((issue) => graphDiagnostic(graph, issue)));
      publish("invalid");
    } else {
      issues.push({
        severity: "error",
        code: "compiler-runtime",
        message: error instanceof Error ? error.message : String(error),
        ids: [],
      });
      publish("error");
    }
  }
}
