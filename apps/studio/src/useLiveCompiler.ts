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

export function useLiveCompiler(graph: GraphIR, compiler: StudioCompilerSettings | null, compilerError?: string): CompileSnapshot {
  const worker = useRef<Worker | null>(null);
  const sequence = useRef(0);
  const [result, setResult] = useState<{
    graph: GraphIR;
    compiler: StudioCompilerSettings;
    snapshot: CompileSnapshot;
  } | null>(null);

  useEffect(() => () => {
    worker.current?.terminate();
    worker.current = null;
  }, []);

  useEffect(() => {
    if (!compiler) return;
    let cancelled = false;
    const report = (snapshot: CompileSnapshot) => {
      if (!cancelled) setResult({ graph, compiler, snapshot });
    };
    const timeout = window.setTimeout(() => {
      try {
        const instance = worker.current ??= new Worker(new URL("./compiler.worker.ts", import.meta.url), { type: "module" });
        const request: CompileRequest = { revision: ++sequence.current, graph, compiler };
        function stop() {
          instance.terminate();
          if (worker.current === instance) worker.current = null;
        }
        instance.onmessage = ({ data }: MessageEvent<CompileResponse>) => {
          if (data.revision !== request.revision || worker.current !== instance) return;
          if (data.snapshot.status === "error") stop();
          report(data.snapshot);
        };
        instance.onerror = (error) => {
          error.preventDefault();
          if (worker.current !== instance) return;
          stop();
          report(workerFailure(error.message || "The compiler worker could not start."));
        };
        instance.postMessage(request);
      } catch (error) {
        report(workerFailure(error instanceof Error ? error.message : String(error)));
      }
    }, 180);
    return () => { cancelled = true; window.clearTimeout(timeout); };
  }, [graph, compiler]);

  if (compiler === null && compilerError) return workerFailure(compilerError);
  return result?.graph === graph && result.compiler === compiler ? result.snapshot : pending;
}
