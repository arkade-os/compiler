import { useEffect, useRef, useState } from "react";
import type { GraphIR } from "@arkade-os/compiler-ir";
import type { CompileRequest, CompileResponse, CompileSnapshot } from "./compiler.worker";
import type { StudioCompilerSettings } from "./model";

const pending: CompileSnapshot = { status: "compiling", project: null, artifacts: {}, issues: [] };

function workerFailure(message: string): CompileSnapshot {
  return {
    status: "error",
    project: null,
    artifacts: {},
    issues: [{ severity: "error", code: "compiler-worker", message, ids: [] }],
  };
}

export function useLiveCompiler(graph: GraphIR, compiler?: StudioCompilerSettings | null, compilerError?: string): CompileSnapshot {
  const worker = useRef<Worker | null>(null);
  const request = useRef<CompileRequest | null>(null);
  const sequence = useRef(0);
  const sentRevision = useRef(0);
  const [result, setResult] = useState<{
    graph: GraphIR;
    compiler?: StudioCompilerSettings;
    snapshot: CompileSnapshot;
  } | null>(null);

  useEffect(() => () => {
    worker.current?.terminate();
    worker.current = null;
  }, []);

  useEffect(() => {
    if (compiler === null) {
      request.current = null;
      return;
    }
    const current = { revision: ++sequence.current, graph, compiler };
    request.current = current;
    const timeout = window.setTimeout(() => {
      try {
        if (!worker.current) {
          const instance = new Worker(new URL("./compiler.worker.ts", import.meta.url), { type: "module" });
          worker.current = instance;
          instance.onmessage = ({ data }: MessageEvent<CompileResponse>) => {
            const active = request.current;
            if (worker.current === instance && active && data.revision === active.revision) {
              if (data.snapshot.status === "error") {
                instance.terminate();
                worker.current = null;
              }
              setResult({ graph: active.graph, compiler: active.compiler, snapshot: data.snapshot });
            }
          };
          instance.onerror = (error) => {
            error.preventDefault();
            if (worker.current !== instance) return;
            instance.terminate();
            worker.current = null;
            const active = request.current;
            if (active?.revision === sentRevision.current) {
              setResult({
                graph: active.graph,
                compiler: active.compiler,
                snapshot: workerFailure(error.message || "The compiler worker could not start."),
              });
            }
          };
        }
        sentRevision.current = current.revision;
        worker.current.postMessage(current);
      } catch (error) {
        setResult({
          graph,
          compiler,
          snapshot: workerFailure(error instanceof Error ? error.message : String(error)),
        });
      }
    }, 180);
    return () => window.clearTimeout(timeout);
  }, [graph, compiler]);

  if (compiler === null && compilerError) return workerFailure(compilerError);
  return result?.graph === graph && result.compiler === compiler ? result.snapshot : pending;
}
