import { useEffect, useMemo, useRef, useState } from "react";
import type { ChangeEvent } from "react";
import {
  ArrowDownToLine, BookOpen, Boxes, ChevronDown, CircleDot, Clock3, Coins, FileCode2, FolderOpen, GitBranch, GripVertical,
  Plus, RotateCcw, ShieldCheck, TriangleAlert, Upload, Wallet, X,
} from "lucide-react";
import { strToU8, zipSync } from "fflate";
import { GraphIRSchema } from "@arkade-os/compiler-ir";
import type { GraphIR } from "@arkade-os/compiler-ir";
import { ActorPicker } from "./ActorPicker";
import { ChainWalkthrough } from "./ChainWalkthrough";
import { CodePanel } from "./CodePanel";
import type { DrawerTab } from "./CodePanel";
import { Inspector } from "./Inspector";
import { sourceActorNodeId } from "./model";
import type { Primitive, Selection, SourceActor, SourceActorRoute, SourceOutputRoute, StudioHost, StudioIssue } from "./model";
import { applyPrimitive } from "./primitives";
import { SimulationPanel } from "./SimulationPanel";
import { SourceActorInspector } from "./SourceActorInspector";
import { StudioCanvas, type CanvasAction } from "./StudioCanvas";
import { useLiveCompiler } from "./useLiveCompiler";
import { connectGraph, fileForSelection, loadGraph, newGraph, sampleGraph, saveGraph, selectionForId } from "./workspace";

const primitives = [
  { kind: "actor", label: "Contract actor", description: "State & spending paths", icon: Boxes, color: "blue" },
  { kind: "transition", label: "Arkade transition", description: "Atomic transaction", icon: GitBranch, color: "cyan" },
  { kind: "exit", label: "Edit Bitcoin exit", description: "For the selected contract", icon: ShieldCheck, color: "amber" },
  { kind: "asset", label: "Asset transfer", description: "Bind a routed asset", icon: Coins, color: "violet" },
  { kind: "timelock", label: "Timelock guard", description: "Operator time constraint", icon: Clock3, color: "amber" },
  { kind: "destination", label: "Destination", description: "Pinned Taproot output", icon: Wallet, color: "green" },
] as const;
const sourceSpendField = 'select[aria-label="Source spend path"]';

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

export type WalkthroughStage = "intro" | "active" | undefined;

export function App({ host, compilerError, draft, walkthrough, setWalkthrough }: {
  host: StudioHost; compilerError?: string; draft: ReturnType<typeof loadGraph>;
  walkthrough: WalkthroughStage; setWalkthrough(stage: WalkthroughStage): void;
}) {
  const [graph, setGraph] = useState(draft.graph);
  const { problem } = draft;
  const [saveProblem, setSaveProblem] = useState(problem);
  const [selection, setSelection] = useState<Selection | null>(() => draft.firstRun ? null : defaultSelection(graph));
  const [tab, setTab] = useState<DrawerTab>("source");
  const [drawerOpen, setDrawerOpen] = useState(walkthrough !== "active");
  const [manualFile, setManualFile] = useState<string>();
  const [placements, setPlacements] = useState<Record<string, { x: number; y: number }>>({});
  const [simulation, setSimulation] = useState<string>();
  const [actorPicker, setActorPicker] = useState<{ position?: { x: number; y: number }; actor?: SourceActor }>();
  const [placedActorIds, setPlacedActorIds] = useState<string[]>([]);
  const [sourceRoutes, setSourceRoutes] = useState<SourceActorRoute[]>([]);
  const [canvasVersion, setCanvasVersion] = useState(0);
  const [notice, setNotice] = useState<{ text: string; error: boolean }>();
  const importFile = useRef<HTMLInputElement>(null);
  const properties = useRef<HTMLElement>(null);
  const projectButton = useRef<HTMLElement>(null);
  const importRevision = useRef(0);
  const protectedDraft = useRef(problem);
  const { status, project, artifacts, issues } = useLiveCompiler(graph, host.compiler, compilerError);
  const sourceActors = useMemo(() => host.sourceActors.filter(({ id }) => placedActorIds.includes(id)), [host.sourceActors, placedActorIds]);
  const contractCount = graph.actors.length + sourceActors.length;
  const activeSourceActor = selection?.kind === "sourceActor" ? sourceActors.find(({ id }) => sourceActorNodeId(id) === selection.id) : undefined;
  const issueIds = useMemo(() => new Set(issues.filter((issue) => issue.severity === "error").flatMap(({ ids }) => ids)), [issues]);
  const warningIds = useMemo(() => new Set(issues.filter((issue) => issue.severity === "warning").flatMap(({ ids }) => ids)), [issues]);
  const selectedFile = manualFile ?? fileForSelection(graph, selection);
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

  function replaceGraph(next: GraphIR, stage?: "active") {
    importRevision.current += 1;
    protectedDraft.current = undefined;
    setGraph(next);
    select(stage ? null : defaultSelection(next));
    setSimulation(undefined);
    setActorPicker(undefined);
    setPlacedActorIds([]);
    setSourceRoutes([]);
    setPlacements({});
    setCanvasVersion((current) => current + 1);
    setTab("source");
    setWalkthrough(stage);
  }

  function editGraph(next: GraphIR) {
    setGraph(next);
    setPlacements((previous) => {
      const entries = Object.entries(previous);
      const kept = entries.filter(([id]) => id.startsWith("source:") || selectionForId(next, id));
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

  function addPrimitive(primitive: Primitive, position?: { x: number; y: number }, from = selection) {
    if (from?.kind === "sourceActor") {
      if (primitive === "transition") focusProperties(sourceSpendField);
      if (primitive !== "actor" && primitive !== "destination") return;
    }
    editCanvas(() => applyPrimitive(graph, primitive, from), position);
  }

  function choosePrimitive(primitive: Primitive, position?: { x: number; y: number }) {
    if (primitive === "actor") setActorPicker({ position });
    else addPrimitive(primitive, position);
  }

  function placeSourceActor(actor: SourceActor) {
    const id = sourceActorNodeId(actor.id);
    const position = actorPicker?.position;
    host.addSourceActor(actor);
    setPlacedActorIds((ids) => ids.includes(actor.id) ? ids : [...ids, actor.id]);
    if (position) setPlacements((previous) => ({ ...previous, [id]: position }));
    select({ kind: "sourceActor", id });
    setActorPicker(undefined);
  }

  function removeSourceActor(actor: SourceActor) {
    setPlacedActorIds((ids) => ids.filter((id) => id !== actor.id));
    setSourceRoutes((routes) => routes.filter(({ sourceId, route }) => sourceId !== actor.id && route.actorId !== actor.id));
    setPlacements(({ [sourceActorNodeId(actor.id)]: _, ...remaining }) => remaining);
    select(null);
  }

  function setSourceRoute(sourceId: string, spend: string, route: SourceOutputRoute | undefined) {
    setSourceRoutes((current) => {
      const remaining = current.filter((link) => link.sourceId !== sourceId || link.spend !== spend);
      return route?.actorId ? [...remaining, { sourceId, spend, route }] : remaining;
    });
  }

  function focusProperties(field?: string) {
    requestAnimationFrame(() => {
      const panel = properties.current;
      (field ? panel?.querySelector<HTMLElement>(field) ?? panel : panel)?.focus();
    });
  }

  function inspect(item: Selection, field?: string) {
    select(item);
    setSimulation(undefined);
    focusProperties(field);
  }

  function inspectOutput(item: Selection) {
    inspect(item, 'select[aria-label="Output 0 routing"]');
  }

  function openSimulation(pathId: string) {
    const item = selectionForId(graph, pathId);
    if (!item || (item.kind !== "transition" && item.kind !== "exit")) return;
    select(item);
    setSimulation(pathId);
    focusProperties();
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
    if (activeSourceActor) {
      host.revealSource(activeSourceActor.entry);
      return;
    }
    if (!project || status !== "ready") return;
    const entry = project.entries.includes(selectedFile ?? "") ? selectedFile! : project.entries[0];
    if (!entry) return;
    try {
      host.openInEditor({ entry, files: project.files }, graph);
    } catch (error) {
      setNotice({ text: `Could not open source. ${errorMessage(error)}`, error: true });
    }
  }

  const outline = [
    ...graph.actors.map(({ id, name }) => ({ kind: "actor", id, name } as const)),
    ...sourceActors.map(({ id, contract }) => ({ kind: "sourceActor", id: sourceActorNodeId(id), name: contract } as const)),
    ...graph.transitions.map(({ id, name }) => ({ kind: "transition", id, name } as const)),
    ...graph.destinations.map(({ id }) => ({ kind: "destination", id, name: id } as const)),
  ];
  const actions: CanvasAction[] = [];
  if (selection) {
    const item = selection;
    actions.push({ label: activeSourceActor ? "Spend paths" : "Inspect", shortcut: "I",
      run: () => inspect(item, activeSourceActor ? sourceSpendField : undefined) });
    if (item.kind === "actor") {
      actions.push(
        { label: "Add spend", shortcut: "A", run: () => addPrimitive("transition", undefined, item) },
        { label: "Edit Bitcoin exit", shortcut: "E", run: () => { addPrimitive("exit", undefined, item); focusProperties(); } },
      );
    }
    if (activeSourceActor) actions.push({ label: "Edit actor setup", shortcut: "E", run: () => setActorPicker({ actor: activeSourceActor }) });
    if (item.kind === "transition") actions.push({ label: "Route output", shortcut: "R", run: () => inspectOutput(item) });
    if (item.kind === "transition" || item.kind === "exit") actions.push({
      label: item.kind === "exit" ? "Simulate exit" : "Simulate spend", shortcut: "S", disabled: status !== "ready",
      run: () => openSimulation(item.id),
    });
  }

  return (
    <div className="studio">
      <input ref={importFile} type="file" accept=".json,application/json" hidden onChange={readGraph} />

      <main className="workspace">
        <aside className="palette" aria-label="Graph primitives and outline">
          <div className="palette-title"><h2>Primitives</h2><p>Drag onto the canvas or click to add.</p></div>
          <div className="palette-items">
            {primitives.map(({ kind, label, description, icon: Icon, color }) => {
              const inspectSpends = activeSourceActor && kind === "transition";
              const name = inspectSpends ? "Inspect source spends" : label;
              const detail = inspectSpends ? "Paths defined in the source file" : description;
              const disabled = kind === "exit" ? selection?.kind !== "actor"
                : Boolean(activeSourceActor) && (kind === "asset" || kind === "timelock");
              const draggable = !disabled && kind !== "exit" && !inspectSpends;
              return <button type="button" className="primitive" key={kind} aria-label={name} title={detail}
                draggable={draggable} disabled={disabled}
                onClick={() => choosePrimitive(kind)}
                onDragStart={(event) => {
                  event.dataTransfer.setData("application/x-arkade-primitive", kind);
                  event.dataTransfer.effectAllowed = "copy";
                }}>
                <span className={`primitive-icon ${color}`}><Icon size={17} /></span>
                <span className="primitive-text"><strong>{name}</strong><small>{detail}</small></span>
                {draggable && <GripVertical size={13} className="grip" aria-hidden="true" />}
              </button>;
            })}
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
        </aside>

        <div className="editor">
          <section className="canvas-region" aria-label="Transaction graph">
            <div className="canvas-header">
              <div>
                <h1>Transaction graph</h1>
                <div className="graph-meta">
                  <span>{contractCount} {contractCount === 1 ? "contract" : "contracts"}</span><span>{graph.transitions.length} {graph.transitions.length === 1 ? "transition" : "transitions"}</span>
                </div>
                {saveProblem && <p role="status" className="unsaved-status">Draft not saved. {saveProblem}</p>}
              </div>
              <div className="graph-actions">
                <span role="status" className={`compiler-status ${status}`}><i />{statusLabel}{errors > 0 && <span>{errors}</span>}</span>
                <details className="project-menu" onClick={(event) => {
                  if (!(event.target instanceof Element) || !event.target.closest("button")) return;
                  event.currentTarget.open = false;
                  projectButton.current?.focus();
                }} onBlur={(event) => {
                  if (!event.currentTarget.contains(event.relatedTarget)) event.currentTarget.open = false;
                }} onKeyDown={(event) => {
                  if (event.key !== "Escape" || !event.currentTarget.open) return;
                  event.preventDefault();
                  event.currentTarget.open = false;
                  projectButton.current?.focus();
                }}>
                  <summary ref={projectButton} className="button"><FolderOpen size={15} /> Project <ChevronDown size={13} /></summary>
                  <div className="project-menu-items" aria-label="Project actions" role="group">
                    <button className="button" type="button" onClick={() => {
                      if (window.confirm("Replace the saved graph with a new one?")) replaceGraph(newGraph());
                    }}><Plus size={15} /> New graph</button>
                    <button className="button" type="button" onClick={host.openSource}><FolderOpen size={15} /> Open .ark project</button>
                    <button className="button" type="button" onClick={host.openExplorer}><FileCode2 size={15} /> Browse Explorer files</button>
                    <button className="button" type="button" onClick={() => importFile.current?.click()}><Upload size={15} /> Import graph</button>
                    <button className="button" type="button" onClick={exportProject} disabled={status !== "ready"}>
                      <ArrowDownToLine size={15} /> Export project
                    </button>
                    <button className="button" type="button" onClick={openInEditor} disabled={!activeSourceActor && status !== "ready"}>
                      <FileCode2 size={15} /> Open in source editor
                    </button>
                    <button className="button" type="button" onClick={() => {
                      if (window.confirm("Replace the current graph with the Escrow + OrderBook sample?")) replaceGraph(sampleGraph());
                    }}><RotateCcw size={15} /> Load sample</button>
                    {!walkthrough && <button className="button" type="button" onClick={() => setWalkthrough("intro")}>
                      <BookOpen size={15} /> Walkthrough
                    </button>}
                  </div>
                </details>
              </div>
              {!walkthrough && graph.transitions.length === 0 && <div className="first-spend-guide">
                {selection?.kind === "actor" ? <>
                  <span>Use the inspector to edit the contract’s state and Bitcoin exit.</span>
                  <button className="button primary" type="button" onClick={() => addPrimitive("transition")}><Plus size={16} /> Add first spend</button>
                </> : <span>Select a contract to add its first spend.</span>}
              </div>}
            </div>
            {walkthrough && <ChainWalkthrough stage={walkthrough} graph={graph} ready={status === "ready"}
              onStart={() => {
                replaceGraph(newGraph(), "active");
                setDrawerOpen(false);
              }} onClose={() => { setWalkthrough(undefined); projectButton.current?.focus(); }}
              onAdd={(kind, actorId) => addPrimitive(kind, undefined, actorId ? { kind: "actor", id: actorId } : selection)}
              onSelect={inspectOutput} onSimulate={openSimulation} />}
            <div className="canvas-body">
              <StudioCanvas key={canvasVersion} graph={graph} selection={selection} onSelect={select} issueIds={issueIds} warningIds={warningIds}
                actions={actions} activeTransition={simulation} onDropPrimitive={choosePrimitive} placements={placements}
                sourceActors={sourceActors} sourceRoutes={sourceRoutes}
                fitOnGrowth={selection?.kind === "sourceActor" ? !placements[selection.id] : walkthrough === "active"}
                onWire={(source, target) => editCanvas(() => connectGraph(graph, source, target))} />
              <div className="canvas-legend">
                <span><i />Operator-enforced</span><span><i />Bitcoin exit</span>
              </div>
              {actorPicker && <ActorPicker project={host.explorer} compiler={host.compiler}
                initialEntry={host.explorer.entry} value={actorPicker.actor} onClose={() => setActorPicker(undefined)}
                onNew={actorPicker.actor ? undefined : () => { addPrimitive("actor", actorPicker.position); setActorPicker(undefined); }}
                onAdd={placeSourceActor} />}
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

        <aside ref={properties} tabIndex={-1} className="properties" aria-label={simulation ? "Path simulator" : "Properties"}>
          {simulation ? (
            <SimulationPanel key={simulation} graph={graph} transitionId={simulation} onClose={() => setSimulation(undefined)} />
          ) : activeSourceActor ? (
            <SourceActorInspector key={activeSourceActor.id} actor={activeSourceActor} actors={sourceActors}
              project={host.explorer} compiler={host.compiler} routes={sourceRoutes}
              onRoute={(spend, route) => setSourceRoute(activeSourceActor.id, spend, route)}
              onEdit={() => setActorPicker({ actor: activeSourceActor })}
              onEditSource={() => host.revealSource(activeSourceActor.entry)} onRemove={() => removeSourceActor(activeSourceActor)} />
          ) : (
            <Inspector graph={graph} selection={selection} onChange={editGraph} onSelect={select} issues={issues} />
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
