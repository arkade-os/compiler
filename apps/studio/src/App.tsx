import { useEffect, useMemo, useRef, useState } from "react";
import type { ChangeEvent } from "react";
import {
  ArrowDownToLine, Boxes, CircleDot, Clock3, Coins, FileCode2, FolderOpen, GitBranch, GripVertical,
  Play, RotateCcw, ShieldCheck, TriangleAlert, Upload, Wallet, X,
} from "lucide-react";
import { strToU8, zipSync } from "fflate";
import { GraphIRSchema } from "@arkade-os/compiler-ir";
import type { GraphIR } from "@arkade-os/compiler-ir";
import { CodePanel } from "./CodePanel";
import type { DrawerTab } from "./CodePanel";
import { Inspector } from "./Inspector";
import type { Primitive, Selection, StudioHost, StudioIssue } from "./model";
import { applyPrimitive } from "./primitives";
import { SimulationPanel } from "./SimulationPanel";
import { StudioCanvas } from "./StudioCanvas";
import { useLiveCompiler } from "./useLiveCompiler";
import { connectGraph, fileForSelection, loadGraph, sampleGraph, saveGraph, selectionForId } from "./workspace";

const primitives = [
  { kind: "actor", label: "Contract actor", description: "State & spending paths", icon: Boxes, color: "blue" },
  { kind: "transition", label: "Arkade transition", description: "Atomic transaction", icon: GitBranch, color: "cyan" },
  { kind: "exit", label: "Tapscript exit", description: "Bitcoin recovery path", icon: ShieldCheck, color: "amber" },
  { kind: "asset", label: "Asset transfer", description: "Bind a routed asset", icon: Coins, color: "violet" },
  { kind: "timelock", label: "Timelock guard", description: "Operator time constraint", icon: Clock3, color: "amber" },
  { kind: "destination", label: "Destination", description: "Pinned Taproot output", icon: Wallet, color: "green" },
] as const;

function defaultSelection(graph: GraphIR): Selection {
  return graph.transitions[0]
    ? { kind: "transition", id: graph.transitions[0].id }
    : { kind: "actor", id: graph.actors[0].id };
}

function download(name: string, blob: Blob) {
  const href = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = href;
  anchor.download = name;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(href), 1_000);
}

function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : String(error);
}

export function App({ host, compilerError, initialGraph }: {
  host: StudioHost; compilerError?: string; initialGraph?: GraphIR;
}) {
  const [{ graph: originalGraph, problem }] = useState(() => initialGraph ? { graph: initialGraph } : loadGraph());
  const [graph, setGraph] = useState(originalGraph);
  const [saveProblem, setSaveProblem] = useState(problem);
  const [selection, setSelection] = useState<Selection | null>(() => defaultSelection(graph));
  const [tab, setTab] = useState<DrawerTab>("source");
  const [drawerOpen, setDrawerOpen] = useState(true);
  const [manualFile, setManualFile] = useState<string>();
  const [placements, setPlacements] = useState<Record<string, { x: number; y: number }>>({});
  const [simulation, setSimulation] = useState<string>();
  const [canvasVersion, setCanvasVersion] = useState(0);
  const [notice, setNotice] = useState<{ text: string; error: boolean }>();
  const importFile = useRef<HTMLInputElement>(null);
  const importRevision = useRef(0);
  const protectedDraft = useRef(problem);
  const { status, project, artifacts, issues } = useLiveCompiler(graph, host.compiler, compilerError);
  const issueIds = useMemo(() => new Set(issues.filter((issue) => issue.severity === "error").flatMap(({ ids }) => ids)), [issues]);
  const warningIds = useMemo(() => new Set(issues.filter((issue) => issue.severity === "warning").flatMap(({ ids }) => ids)), [issues]);
  const selectedFile = manualFile ?? fileForSelection(graph, selection);
  const simulatedId = selection?.kind === "actor"
    ? graph.transitions.find(({ inputs }) => inputs.some(({ actor }) => actor === selection.id))?.id
    : selection?.kind === "destination" ? undefined : selection?.id;
  const errors = issues.filter(({ severity }) => severity === "error").length;
  const statusLabel = status === "ready" ? "Compiled" : status === "invalid" ? "Graph has errors" : status === "error" ? "Compiler unavailable" : "Compiling";

  useEffect(() => { setSaveProblem(protectedDraft.current ?? saveGraph(graph)); }, [graph]);
  useEffect(() => {
    if (!notice) return;
    const timer = setTimeout(() => setNotice(undefined), 5_000);
    return () => clearTimeout(timer);
  }, [notice]);

  function select(item: Selection | null) {
    setSelection(item);
    setManualFile(undefined);
    if (simulation && item && item.id !== simulation) setSimulation(undefined);
  }

  function replaceGraph(next: GraphIR) {
    importRevision.current += 1;
    protectedDraft.current = undefined;
    setGraph(next);
    select(defaultSelection(next));
    setSimulation(undefined);
    setPlacements({});
    setCanvasVersion((current) => current + 1);
    setTab("source");
  }

  function editGraph(next: GraphIR) {
    setGraph(next);
    setPlacements((previous) => {
      const entries = Object.entries(previous);
      const kept = entries.filter(([id]) => selectionForId(next, id));
      return kept.length === entries.length ? previous : Object.fromEntries(kept);
    });
  }

  function editCanvas(edit: () => ReturnType<typeof applyPrimitive>, position?: { x: number; y: number }) {
    try {
      const next = edit();
      setGraph(next.graph);
      select(next.selection);
      if (next.addedId && position) {
        const id = next.addedId;
        setPlacements((previous) => ({ ...previous, [id]: position }));
      }
    } catch (error) {
      setNotice({ text: errorMessage(error), error: true });
    }
  }

  function addPrimitive(primitive: Primitive, position?: { x: number; y: number }) {
    editCanvas(() => applyPrimitive(graph, primitive, selection), position);
  }

  function openSimulation(pathId: string) {
    const item = selectionForId(graph, pathId);
    if (!item || (item.kind !== "transition" && item.kind !== "exit")) return;
    select(item);
    setSimulation(pathId);
  }

  async function readGraph(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    const revision = ++importRevision.current;
    try {
      const text = await file.text();
      if (revision !== importRevision.current) return;
      const imported = GraphIRSchema.safeParse(JSON.parse(text));
      if (!imported.success) {
        const issue = imported.error.issues[0];
        throw Error([issue.path.join("."), issue.message].filter(Boolean).join(" — "));
      }
      replaceGraph(imported.data);
      setNotice({ text: "Graph imported", error: false });
    } catch (error) {
      if (revision === importRevision.current) {
        setNotice({ text: `Could not import graph. ${errorMessage(error)}`, error: true });
      }
    }
  }

  function showIssue(issue: StudioIssue) {
    const item = issue.ids.map((id) => selectionForId(graph, id)).find((item) => item !== undefined);
    if (item) select(item);
    if (issue.file && project?.files[issue.file]) {
      setManualFile(issue.file);
      setTab("source");
    }
  }

  function exportProject() {
    if (!project || status !== "ready") return;
    const entries: Record<string, Uint8Array> = { "graph.json": strToU8(JSON.stringify(graph, null, 2)) };
    for (const [name, source] of Object.entries(project.files)) entries[`source/${name}`] = strToU8(source);
    for (const [name, artifact] of Object.entries(artifacts)) {
      entries[`artifacts/${name.replace(/\.ark$/, ".json")}`] = strToU8(JSON.stringify(artifact, null, 2));
    }
    download("arkade-studio-project.zip", new Blob([new Uint8Array(zipSync(entries))], { type: "application/zip" }));
  }

  function openInEditor() {
    if (!project || status !== "ready") return;
    const entry = project.entries.includes(selectedFile ?? "") ? selectedFile! : project.entries[0];
    if (entry) host.openInEditor({ entry, files: project.files }, graph);
  }

  const outline = [
    ...graph.actors.map(({ id, name }) => ({ kind: "actor", id, name } as const)),
    ...graph.transitions.map(({ id, name }) => ({ kind: "transition", id, name } as const)),
    ...graph.destinations.map(({ id }) => ({ kind: "destination", id, name: id } as const)),
  ];

  return (
    <div className="studio">
      <input ref={importFile} type="file" accept=".json,application/json" hidden onChange={readGraph} />

      <main className="workspace">
        <aside className="palette" aria-label="Graph primitives and outline">
          <div className="palette-title"><h2>Primitives</h2><p>Drag onto the canvas or click to add.</p></div>
          <div className="palette-items">
            {primitives.map(({ kind, label, description, icon: Icon, color }) => (
              <button type="button" className="primitive" key={kind} aria-label={label} title={description} draggable
                onClick={() => addPrimitive(kind)}
                onDragStart={(event) => {
                  event.dataTransfer.setData("application/x-arkade-primitive", kind);
                  event.dataTransfer.effectAllowed = "copy";
                }}>
                <span className={`primitive-icon ${color}`}><Icon size={17} /></span>
                <span className="primitive-text"><strong>{label}</strong><small>{description}</small></span>
                <GripVertical size={13} className="grip" aria-hidden="true" />
              </button>
            ))}
          </div>
          <section className="outline">
            <div className="outline-title"><h2>Graph outline</h2><span>{outline.length}</span></div>
            {outline.map((item) => (
              <button type="button" key={item.id} className={`outline-item ${selection?.id === item.id ? "is-selected" : ""}`}
                aria-pressed={selection?.id === item.id} onClick={() => select(item)}>
                {item.kind === "transition" ? <GitBranch size={14} /> : item.kind === "destination" ? <CircleDot size={14} /> : <Boxes size={14} />}
                <span>{item.name || item.id}</span>
                {issueIds.has(item.id) ? <TriangleAlert className="error-icon" size={14} aria-label="Has errors" />
                  : warningIds.has(item.id) && <TriangleAlert className="warning-icon" size={14} aria-label="Has warnings" />}
              </button>
            ))}
          </section>
          <div className="palette-footer">
            <button type="button" className="button subtle" aria-label="Reset sample" title="Reset sample" onClick={() => {
              if (window.confirm("Replace the current graph with the Escrow + OrderBook sample?")) replaceGraph(sampleGraph());
            }}><RotateCcw size={15} /><span>Reset<span className="reset-detail"> sample</span></span></button>
          </div>
        </aside>

        <div className="editor">
          <section className="canvas-region" aria-label="Transaction graph">
            <div className="canvas-header">
              <div>
                <h1>Transaction graph</h1>
                <div className="graph-meta">
                  <span>{graph.actors.length} actors</span><span>{graph.transitions.length} {graph.transitions.length === 1 ? "transition" : "transitions"}</span>
                </div>
                {saveProblem && <p role="status" className="unsaved-status">Draft not saved. {saveProblem}</p>}
              </div>
              <div className="graph-actions">
                <span role="status" className={`compiler-status ${status}`}><i />{statusLabel}{errors > 0 && <span>{errors}</span>}</span>
                <button className="button run-button" type="button" disabled={!simulatedId || status !== "ready"}
                  onClick={() => simulatedId && openSimulation(simulatedId)}>
                  <Play size={16} /> {selection?.kind === "exit" ? "Simulate exit" : "Simulate path"}
                </button>
                <button className="button" type="button" onClick={host.openSource}><FolderOpen size={16} /> Open .ark project</button>
                <button className="button top-import" type="button" aria-label="Import graph" title="Import graph"
                  onClick={() => importFile.current?.click()}><Upload size={16} /> <span>Import graph</span></button>
                <button className="button primary" type="button" onClick={exportProject} disabled={status !== "ready"}>
                  <ArrowDownToLine size={16} /> Export project
                </button>
                <button className="button" type="button" onClick={openInEditor} disabled={status !== "ready"}>
                  <FileCode2 size={16} /> Open in source editor
                </button>
              </div>
            </div>
            <div className="canvas-body">
              <StudioCanvas key={canvasVersion} graph={graph} selection={selection} onSelect={select} issueIds={issueIds} warningIds={warningIds}
                activeTransition={simulation} onDropPrimitive={addPrimitive} placements={placements}
                onWire={(source, target) => editCanvas(() => connectGraph(graph, source, target))} />
              <div className="canvas-legend">
                <span><i />Operator-enforced</span><span><i />Bitcoin exit</span>
              </div>
            </div>
          </section>
          <CodePanel tab={tab} setTab={setTab} open={drawerOpen} onToggle={() => setDrawerOpen((open) => !open)}
            graph={graph} project={project} artifacts={artifacts} issues={issues} status={status} file={selectedFile} onFile={setManualFile}
            onIssue={showIssue} onCopy={(text) => {
              void Promise.resolve().then(() => navigator.clipboard.writeText(text)).then(
                () => setNotice({ text: "Copied to clipboard", error: false }),
                () => setNotice({ text: "Clipboard unavailable. Download the file to save a copy.", error: true }),
              );
            }} onDownload={(name, text) => download(name, new Blob([text], { type: "text/plain;charset=utf-8" }))} />
        </div>

        <aside className="properties" aria-label={simulation ? "Path simulator" : "Properties"}>
          {simulation ? (
            <SimulationPanel key={simulation} graph={graph} transitionId={simulation} onClose={() => setSimulation(undefined)} />
          ) : (
            <Inspector graph={graph} selection={selection} onChange={editGraph} onSelect={select} issues={issues}
              onSimulate={openSimulation} />
          )}
        </aside>
      </main>

      {notice && <div role={notice.error ? "alert" : "status"} className={`notice ${notice.error ? "error" : ""}`}>
        {notice.error ? <TriangleAlert size={17} /> : <ShieldCheck size={17} />}
        <span>{notice.text}</span>
        <button type="button" className="icon-button" aria-label="Dismiss notification" onClick={() => setNotice(undefined)}><X size={16} /></button>
      </div>}
    </div>
  );
}
