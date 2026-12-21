import { useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode, RefObject } from "react";
import counterSource from "../../../tests/e2e/contracts/counter.ark?raw";
import counterRulesSource from "../../../tests/e2e/contracts/counter_rules.ark?raw";
import renewableVaultSource from "../examples/renewable_vault.ark?raw";
import atomicFixture from "../../../packages/compiler-ir/examples/escrow-orderbook.json";
import type { ChangeEvent } from "react";
import {
  ArrowDownToLine, Binary, Boxes, Braces, ChevronDown, CircleAlert, CircleDot, Clock3, Coins, CodeXml, FileCode2, FolderOpen, GitBranch, GripVertical,
  ListChecks, LogOut, Network, Plus, RefreshCw, Save, ShieldCheck, Sparkles, TriangleAlert, Upload, Wallet, X,
} from "lucide-react";
import { strToU8, zipSync } from "fflate";
import { exitName, GraphIRSchema } from "@arkade-os/compiler-ir";
import { AddContract } from "./AddContract";
import { primitiveMime, StudioCanvas, type CanvasAction, type ConnectionRequest, type Primitive } from "./Canvas";
import { Drawer, IssueList, type DrawerTabSpec } from "./Drawer";
import { checkAssets } from "./engine/assets.ts";
import type { Value } from "./engine/instantiate.ts";
import { examples, type Example } from "./engine/examples.ts";
import { checkPackets } from "./engine/packets.ts";
import {
  addFunding, addGraphContract, addRecipient, addSourceContract, addStep, addSuccessor, addWalletBatch, cardOf, definesNote, emptyDoc, fundingIssues, isOnchain, misplaced, producerOf, removeItem,
  fromGraph, parseDoc, defaultGuard, stepTitle, StudioDocSchema, type ContractCard, type Point, type StudioDoc,
} from "./engine/plan.ts";
import { constrainedOutputs, routeOf } from "./engine/routes.ts";
import { assetBindingIssues, missingPackets, missingPaths, simulateStep, World, type SimulationReport } from "./engine/simulate.ts";
import { timelineOf } from "./engine/timeline.ts";
import { Guide } from "./Guide";
import { Inspector } from "./inspector/Inspector";
import type { InspectorContext } from "./inspector/common";
import type { Selection, StudioHost, StudioIssue } from "./model";
import { CheckRows, Outcome, SimulationPanel, stopping } from "./Simulation";
import { Timeline } from "./Timeline";
import { useWorkspace } from "./useWorkspace";
import { cardTitle, compiledOf, definitionsOf, graphDefinition, pathLookup, pathsOf, pinPositions } from "./view";

const storageKey = "arkade-studio-v2";
const guideKey = "arkade-studio-guide";
const exampleFiles: Record<string, string> = { "counter.ark": counterSource, "counter_rules.ark": counterRulesSource, "renewable_vault.ark": renewableVaultSource };
const allExamples: Example[] = [
  { id: "atomic", title: "Escrow + OrderBook", summary: "Two graph-authored contracts spent together in one transaction.", build: () => fromGraph(GraphIRSchema.parse(atomicFixture)) },
  ...examples,
];

export interface Draft { doc: StudioDoc; selection: Selection | null; firstRun?: boolean; problem?: string }

/** Reads storage, which a browser may block. */
function stored(key: string): string | null {
  try { return localStorage.getItem(key); } catch { return null; }
}

export function loadDraft(): Draft {
  try {
    const content = localStorage.getItem(storageKey);
    if (content === null) return { doc: emptyDoc(), selection: null, firstRun: true };
    const saved = JSON.parse(content) as { doc: unknown; selection?: Selection | null };
    return { doc: parseDoc(saved.doc), selection: saved.selection ?? null };
  } catch {
    return { doc: emptyDoc(), selection: null, problem: "The saved draft could not be read. It stays in storage until you change the graph." };
  }
}

function saveDraft(doc: StudioDoc, selection: Selection | null) {
  try {
    localStorage.setItem(storageKey, JSON.stringify({ doc, selection }));
  } catch {
    return "The browser could not write to local storage.";
  }
}

function download(name: string, blob: Blob) {
  const href = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = href;
  anchor.download = name;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(href), 1_000);
}

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error));

interface Menu { x: number; y: number; title: string; items: { label: string; detail?: string; run(): void }[]; empty?: string }

/** The focused element, looking inside the shadow root Studio renders in. */
function focused(from: Element | null): HTMLElement | null {
  const scope = from?.getRootNode();
  return (scope instanceof ShadowRoot ? scope.activeElement : document.activeElement) as HTMLElement | null;
}

function Dropdown({ label, group, icon, summary, children }: {
  label: string; group: string; icon: ReactNode; summary?: RefObject<HTMLElement | null>; children: ReactNode;
}) {
  const own = useRef<HTMLElement>(null);
  const button = summary ?? own;
  return <details className="project-menu" onClick={(event) => {
    if (event.target instanceof Element && event.target.closest("button")) event.currentTarget.open = false;
  }} onBlur={(event) => {
    if (!event.currentTarget.contains(event.relatedTarget)) event.currentTarget.open = false;
  }} onKeyDown={(event) => {
    if (event.key !== "Escape" || !event.currentTarget.open) return;
    event.preventDefault();
    event.currentTarget.open = false;
    button.current?.focus();
  }}>
    <summary ref={button} className="button">{icon} {label} <ChevronDown size={13} /></summary>
    <div className="project-menu-items" aria-label={group} role="group">{children}</div>
  </details>;
}

function ExportDialog({ items, onExport, onClose }: { items: { name: string; detail: string }[]; onExport(): void; onClose(): void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  // A modal dialog keeps focus inside and makes the rest of the page inert.
  useEffect(() => { dialog.current?.showModal(); }, []);
  return <dialog ref={dialog} className="dialog" aria-label="Export project" onClose={onClose}>
    <div className="inspector-section-title"><h2>Export project</h2>
      <button className="icon-button" type="button" aria-label="Close export" onClick={onClose}><X size={16} aria-hidden /></button></div>
    <p className="muted">One archive. Nothing in it is signed, and nothing is broadcast.</p>
    <ul className="export-list">{items.map(({ name, detail }) => <li key={name}><code>{name}</code><span>{detail}</span></li>)}</ul>
    <div className="next-actions"><button className="button primary" type="button" autoFocus onClick={onExport}>Download archive</button></div>
  </dialog>;
}

function QuickMenu({ menu, onClose }: { menu: Menu; onClose(): void }) {
  const list = useRef<HTMLDivElement>(null);
  const opener = useRef<HTMLElement | null>(null);
  useEffect(() => {
    opener.current ??= focused(list.current);
    (list.current?.querySelector("button") ?? list.current)?.focus();
  }, [menu.title, menu.items.length]);
  return <div ref={list} className="quick-menu" role="menu" tabIndex={-1} aria-label={menu.title}
    style={{ left: Math.max(8, Math.min(menu.x, window.innerWidth - 330)), top: Math.max(8, Math.min(menu.y, window.innerHeight - 240)) }}
    onKeyDown={(event) => {
      if (event.key === "Escape") { event.preventDefault(); event.stopPropagation(); onClose(); opener.current?.focus(); }
      if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
      event.preventDefault();
      const buttons = [...list.current!.querySelectorAll("button")];
      const index = buttons.indexOf(list.current!.getRootNode() instanceof ShadowRoot
        ? (list.current!.getRootNode() as ShadowRoot).activeElement as HTMLButtonElement : document.activeElement as HTMLButtonElement);
      buttons[(index + (event.key === "ArrowDown" ? 1 : buttons.length - 1)) % buttons.length]?.focus();
    }}
    onBlur={(event) => { if (!event.currentTarget.contains(event.relatedTarget)) onClose(); }}>
    <p className="quick-menu__title" aria-hidden="true">{menu.title}</p>
    {menu.items.map(({ label, detail, run }) => (
      <button type="button" role="menuitem" tabIndex={-1} key={label} onClick={() => { onClose(); run(); }}>
        <strong>{label}</strong>{detail && <small>{detail}</small>}
      </button>
    ))}
    {!menu.items.length && <p className="muted">{menu.empty ?? "Nothing can connect here."}</p>}
  </div>;
}

export function App({ host, compilerError, draft, request }: {
  host: StudioHost; compilerError?: string; draft: Draft; request?: { entry: string; revision: number };
}) {
  const [doc, setDoc] = useState(draft.doc);
  const [selection, setSelection] = useState<Selection | null>(draft.selection);
  const [saveProblem, setSaveProblem] = useState(draft.problem);
  const [tab, setTab] = useState("source");
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [file, setFile] = useState<string>();
  const [picker, setPicker] = useState<{ position?: Point; entry?: string; route?: { step: string; index: number; outputs: number }; request?: number }>();
  // An index names another output once its step gains or loses one, so a route remembers the count and the picker closes when it changes.
  const routeFor = (step: string, index: number) => ({ step, index, outputs: doc.steps.find(({ id }) => id === step)?.outputs.length ?? 0 });
  const routedOutputs = picker?.route && doc.steps.find(({ id }) => id === picker.route!.step)?.outputs.length;
  useEffect(() => {
    if (!picker?.route || routedOutputs === picker.route.outputs) return;
    setPicker(undefined);
    setNotice({ text: routedOutputs === undefined ? "Its step was removed, so the contract picker closed." : "The step's outputs changed, so the contract picker closed. Choose the output again.", error: false });
  }, [routedOutputs]);
  const [menu, setMenu] = useState<Menu | { x: number; y: number; spend: string }>();
  const [notice, setNotice] = useState<{ text: string; error: boolean }>();
  const [fitVersion, setFitVersion] = useState(0);
  const [exportOpen, setExportOpen] = useState(false);
  const [simulation, setSimulation] = useState<string>();
  const [report, setReport] = useState<SimulationReport>();
  const [guide, setGuide] = useState(() => Boolean(draft.firstRun) && stored(guideKey) === null);
  const [said, setSaid] = useState("");
  const importFile = useRef<HTMLInputElement>(null);
  const sourceFiles = useRef<HTMLInputElement>(null);
  const properties = useRef<HTMLElement>(null);
  const projectButton = useRef<HTMLElement>(null);
  const protectedDraft = useRef(Boolean(draft.problem));
  const lastRequest = useRef(0);
  const opened = useRef(0);
  const latest = useRef(doc);
  // Where a handler would like a new item; it is nudged clear of what is already placed.
  const hints = useRef<Record<string, Point | undefined>>({});
  latest.current = doc;
  const workspace = useWorkspace(doc, host.explorer, host.compiler, compilerError);
  const { status } = workspace;
  const definitions = useMemo(() => definitionsOf(workspace), [workspace]);
  const world = useMemo(() => new World(doc, definitions), [doc, definitions]);
  const events = useMemo(() => timelineOf(doc, world, (card) => cardTitle(doc, workspace, card)), [doc, world, workspace]);
  const issues = useMemo<StudioIssue[]>(() => [
    ...workspace.issues,
    ...assetBindingIssues(doc, world),
    ...fundingIssues(doc),
    ...doc.steps.flatMap((step) => [
      ...missingPaths(doc, step, world), ...checkAssets(doc, step), ...checkPackets(step.id, stepTitle(doc, step), step.packets), ...missingPackets(doc, step, world),
    ]),
  ], [workspace.issues, doc, world]);
  const issueIds = useMemo(() => new Set(issues.filter(({ severity }) => severity === "error").flatMap(({ ids }) => ids)), [issues]);
  const warningIds = useMemo(() => new Set(issues.filter(({ severity }) => severity !== "error").flatMap(({ ids }) => ids)), [issues]);
  const errors = issues.filter(({ severity }) => severity === "error").length;
  const todos = issues.filter(({ severity }) => severity === "info").length;
  const statusLabel = status === "ready" ? (errors ? "Plan has errors" : todos ? "Compiled · steps to finish" : "Compiled") : status === "invalid" ? "Graph has errors"
    : status === "error" ? "Compiler unavailable" : "Compiling";

  useEffect(() => {
    if (protectedDraft.current) return;
    // A field can hold a value the file format refuses while it is typed. Saved, it would leave a draft that cannot be read back.
    const field = StudioDocSchema.safeParse(doc).error?.issues[0];
    let refused = field && `A field holds a value a graph file cannot store (${field.path.join(".")}).`;
    // What is saved has to open again, so it passes the checks an opened file does.
    if (!refused) try { parseDoc(doc); } catch (error) { refused = errorMessage(error); }
    setSaveProblem(refused ? `${refused} The last valid draft stays saved.` : saveDraft(doc, selection));
  }, [doc, selection]);
  // One region that is always mounted says each result: a message mounted already filled is often not announced.
  // A result within a second of another joins it instead of replacing it, and the same text said again still changes the region.
  const spoken = useRef({ text: "", at: 0 });
  function say(text: string) {
    const { text: last, at } = spoken.current;
    const next = Date.now() - at < 1_000 && last ? (last.includes(text) ? last : `${last} ${text}`) : text === last ? `${text}\u00a0` : text;
    spoken.current = { text: next, at: Date.now() };
    setSaid(next);
  }
  useEffect(() => {
    if (!notice) return;
    // An error stays until it is dismissed or the graph changes: a reader may need longer than any timer.
    if (notice.error) return;
    say(notice.text);
    const timer = setTimeout(() => setNotice(undefined), 6_000);
    return () => clearTimeout(timer);
  }, [notice]);
  // Said once the result has settled, so each recompile while typing does not interrupt.
  useEffect(() => {
    if (status === "compiling") return;
    const timer = setTimeout(() => say(`${statusLabel}${errors ? `, ${errors} error${errors === 1 ? "" : "s"}` : ""}.`), 1_200);
    return () => clearTimeout(timer);
  }, [status, statusLabel, errors]);
  useEffect(() => { if (saveProblem) say(`Draft not saved. ${saveProblem}`); }, [saveProblem]);
  useEffect(() => {
    if (!report) return;
    const failing = report.checks.filter(stopping).length;
    say(report.ok ? "Simulation passed." : `Simulation failed: ${failing} failing check${failing === 1 ? "" : "s"}.`);
  }, [report]);
  // A new selection starts at the top of its inspector, where it says what the item is.
  useEffect(() => { properties.current?.scrollTo({ top: 0 }); }, [selection?.kind, selection?.id, selection?.kind === "path" ? selection.path : undefined, simulation]);
  useEffect(() => {
    if (!request || request.revision === lastRequest.current) return;
    lastRequest.current = request.revision;
    setPicker({ entry: request.entry, request: request.revision });
  }, [request]);

  // Applied at once, so a handler can read what it just created.
  function update(change: (draft: StudioDoc) => void) {
    protectedDraft.current = false;
    const next = structuredClone(latest.current);
    change(next);
    // A contract a transaction creates holds what that transaction pays it, so a funding input assigned to it lets go.
    const released = next.cards.filter((card) => card.funding !== undefined && producerOf(next, card.id));
    for (const card of released) delete card.funding;
    pinPositions(next, workspace, hints.current);
    hints.current = {};
    latest.current = next;
    setDoc(next);
    setNotice((current) => (released.length
      ? { text: `${released.map((card) => cardTitle(next, workspace, card)).join(", ")} is now created by a transaction, so its funding input no longer funds it.`, error: false }
      : current?.error ? undefined : current));
  }
  // Work a replacement would discard, read when the replacement is ready and not when it was asked for.
  const hasWork = () => { const { cards, steps, funding, recipients } = latest.current; return cards.length + steps.length + funding.length + recipients.length > 0; };
  function select(next: Selection | null) {
    setSelection(next);
    setFile(undefined);
    if (simulation && next?.id !== simulation) closeSimulation();
  }
  function closeSimulation() {
    setSimulation(undefined);
    setReport(undefined);
  }
  function simulate(stepId: string) {
    setSelection({ kind: "step", id: stepId });
    setSimulation(stepId);
    setReport(undefined);
    focusProperties();
  }
  function closeGuide() {
    setGuide(false);
    // Focus moves at once: a delayed move would pull focus from whatever the user does next.
    properties.current?.focus();
    try { localStorage.setItem(guideKey, "done"); } catch { /* The guide then shows again next time. */ }
  }
  function loadExample(example: Example) {
    if (hasWork() && !window.confirm(`Replace the current graph with “${example.title}”?`)) return;
    const folder = example.files ? host.addSources("Studio examples", Object.fromEntries(example.files.map((name) => [name, exampleFiles[name]]))) : "";
    const built = example.build(folder);
    replace(built);
    // An example opens on its first step, so the inspector already answers what to do next.
    if (built.steps[0]) setSelection({ kind: "step", id: built.steps[0].id });
    setGuide(false);
    properties.current?.focus();
    setNotice({ text: `Loaded “${example.title}”`, error: false });
  }
  function replace(next: StudioDoc) {
    opened.current += 1;
    protectedDraft.current = false;
    pinPositions(next, workspace);
    latest.current = next;
    setDoc(next);
    select(null);
    setPicker(undefined);
    setMenu(undefined);
    closeSimulation();
    setFitVersion((version) => version + 1);
  }
  function focusProperties(selector?: string) {
    requestAnimationFrame(() => requestAnimationFrame(() => {
      const panel = properties.current;
      const target = (selector ? panel?.querySelector<HTMLElement>(selector) : undefined) ?? panel;
      target?.scrollIntoView({ block: "nearest" });
      target?.focus();
    }));
  }
  // Keyboard users continue from the item an action just created.
  function focusNode(id: string) {
    requestAnimationFrame(() => requestAnimationFrame(() => {
      const scope = properties.current?.getRootNode() as ShadowRoot | Document | undefined;
      scope?.querySelector<HTMLElement>(`.react-flow__node[data-id="${id}"]`)?.focus({ preventScroll: true });
    }));
  }
  const near = (id: string, dx: number, dy = 0): Point | undefined => {
    const origin = doc.positions[id];
    return origin ? { x: origin.x + dx, y: origin.y + dy } : undefined;
  };

  function place(entry: string | undefined, bindings: Record<string, Value>) {
    const { position, route } = picker ?? {};
    let created = "";
    update((next) => {
      created = entry === undefined ? addGraphContract(next, position) : addSourceContract(next, entry, bindings, position);
      const output = route && next.steps.find(({ id }) => id === route.step)?.outputs[route.index];
      if (!output) return;
      // Arguments spelled out for the last target do not fit this one.
      delete output.arguments;
      output.target = { kind: "card", id: created };
    });
    setPicker(undefined);
    select({ kind: "card", id: created });
    focusNode(created);
    if (!position) setFitVersion((version) => version + 1);
  }

  function usePath(cardId: string, path: string | undefined, position?: Point, as?: "batch" | "offboard") {
    const card = cardOf(doc, cardId);
    if (!card) return;
    const info = path === undefined ? undefined : pathsOf(doc, workspace, card).find(({ name }) => name === path)?.info;
    let created = "";
    update((next) => {
      const count = info ? Math.max(1, constrainedOutputs(info, 0)) : 1;
      const scope = info?.exit || path === exitName ? "exit" : info?.proof || as ? "batch" : "arkade";
      created = addStep(next, cardId, path, scope, Array.from({ length: count }, () => ({})));
      if (position) next.positions[created] = position;
      else hints.current[created] = near(cardId, 350);
      // A renewal continues its contract, so the output it pairs with starts as that contract's successor. A collaborative exit pays an onchain output instead.
      const first = next.steps.at(-1)!.outputs[0];
      if (as === "offboard") Object.assign(first, { onchain: true, assets: [] });
      else if (scope === "batch") first.target = { kind: "card", id: addSuccessor(next, cardId) };
    });
    const routing = path === undefined || as === "offboard";
    select(routing ? { kind: "output", id: created, index: 0 } : { kind: "step", id: created });
    if (!position) setFitVersion((version) => version + 1);
    if (routing) focusProperties('select[aria-label="Output 0 recipient"]');
    else focusNode(created);
  }

  // Its first operator-enforced path that is no renewal path. A graph-authored contract's other paths belong to the steps that define them.
  const signedPath = (card: ContractCard) => (graphDefinition(doc, card) ? undefined
    : pathsOf(doc, workspace, card).find((entry) => entry.info && !entry.info.proof && !entry.exit && entry.enforcement === "operator"));

  function offboard(card: ContractCard) {
    if (isOnchain(doc, { kind: "card", id: card.id })) return setNotice({ text: "This output is already onchain. A collaborative exit takes a virtual output onchain.", error: true });
    const path = signedPath(card);
    if (path) return usePath(card.id, path.name, undefined, "offboard");
    setNotice({ text: graphDefinition(doc, card) ? "A graph-authored contract has no path a collaborative exit can use. Pay it to a recipient key or an Explorer contract first."
      : "This contract declares no operator-enforced path a collaborative exit could use.", error: true });
  }

  function routeToNew(stepId: string, index: number, kind: "graph" | "successor" | "recipient", position?: Point, of?: string) {
    update((next) => {
      const step = next.steps.find(({ id }) => id === stepId)!;
      const first = step.inputs.find(({ from }) => from.kind === "card");
      const id = kind === "graph" ? addGraphContract(next, position) : kind === "recipient" ? addRecipient(next, position) : addSuccessor(next, of ?? first!.from.id, position);
      if (!position && next.positions[stepId]) hints.current[id] = { x: next.positions[stepId].x + 490, y: next.positions[stepId].y + index * 60 };
      delete step.outputs[index].arguments;
      step.outputs[index].target = { kind: kind === "recipient" ? "recipient" : "card", id };
    });
    if (!position) setFitVersion((version) => version + 1);
  }

  /** Why a step cannot take an output as a further input, said to the user; nothing when it can. */
  function refused(stepId: string, kind: "card" | "funding", id: string, defines: boolean): boolean {
    const step = doc.steps.find((entry) => entry.id === stepId);
    const input = { from: { kind, id }, witness: {} };
    const card = kind === "card" ? cardOf(doc, id) : undefined;
    const name = card ? cardTitle(doc, workspace, card) : doc.funding.find((entry) => entry.id === id)?.label;
    const misfit = step && name !== undefined && misplaced(doc, { ...step, inputs: [...step.inputs, input] }, input);
    const reason = !step ? "The step is gone." : name === undefined ? "That output is gone." : step.inputs.some(({ from }) => from.kind === kind && from.id === id) ? "That output is already an input of this transaction. One output is spent once."
      : producerOf(doc, id)?.step.id === stepId ? "A transaction cannot spend an output it creates." : defines && step.scope !== "arkade" ? definesNote
        : misfit && `${name} cannot be an input of ${stepTitle(doc, step)}. ${misfit}`;
    if (reason) setNotice({ text: reason, error: true });
    return Boolean(reason);
  }

  function addInput(stepId: string, ref: string): boolean {
    const [kind, id] = ref.split(":") as ["card" | "funding", string];
    const card = kind === "card" ? cardOf(doc, id) : undefined;
    const definition = card && graphDefinition(doc, card);
    if (refused(stepId, kind, id, Boolean(definition))) return false;
    const first = card && !definition ? pathsOf(doc, workspace, card).find(({ exit }) => !exit)?.name : undefined;
    update((next) => {
      next.steps.find((step) => step.id === stepId)!.inputs.push({
        from: { kind, id }, witness: {}, ...(definition ? { guard: defaultGuard(definition) } : first ? { path: first } : {}),
      });
    });
    return true;
  }

  /** The batch step of a wallet's own output: opened when it has one, else added. A Bitcoin UTXO boards, a virtual output exits. */
  function board(fundingId: string, position?: Point) {
    const boarded = doc.steps.find((step) => step.scope === "batch" && step.inputs.some(({ from }) => from.kind === "funding" && from.id === fundingId));
    if (boarded) return select({ kind: "step", id: boarded.id });
    let created = "";
    update((next) => {
      created = addWalletBatch(next, fundingId);
      const at = next.positions[fundingId];
      if (position) next.positions[created] = position;
      else if (at) hints.current[created] = { x: at.x + 320, y: at.y };
    });
    select({ kind: "output", id: created, index: 0 });
    if (!position) setFitVersion((version) => version + 1);
  }

  // A funding input that funds no contract and that no step spends is still the wallet's to board or to exit.
  const freeFunding = (fundingId: string) => !doc.cards.some((card) => card.funding === fundingId) && !doc.steps.some((step) => step.inputs.some(({ from }) => from.id === fundingId));

  function remove(id: string) {
    select(null);
    update((next) => removeItem(next, id));
    properties.current?.focus();
  }

  function connect({ source, sourceHandle, target }: ConnectionRequest) {
    if (!target) return;
    if (sourceHandle.startsWith("path:")) {
      const path = sourceHandle.slice(5);
      const card = cardOf(doc, source);
      if (!card) return void refused(target, "card", source, false);
      // A renewal path, like an exit, is used as it is: only a spend defines a new path.
      const defined = graphDefinition(doc, card) && path !== exitName && !pathsOf(doc, workspace, card).find(({ name }) => name === path)?.info?.proof;
      if (refused(target, "card", source, Boolean(defined))) return;
      update((next) => {
        const step = next.steps.find(({ id }) => id === target)!;
        step.inputs.push({ from: { kind: "card", id: source }, witness: {}, ...(defined ? { guard: defaultGuard(graphDefinition(next, cardOf(next, source)!)!) } : { path }) });
      });
      return select({ kind: "step", id: target });
    }
    if (sourceHandle.startsWith("out:")) {
      const index = Number(sourceHandle.slice(4));
      const step = doc.steps.find(({ id }) => id === source)!;
      if (step.inputs.some(({ from }) => from.id === target)) return setNotice({ text: "An output cannot return to the output it spends. Choose “Same contract” to create its successor.", error: true });
      const taken = producerOf(doc, target);
      if (taken && !(taken.step.id === source && taken.index === index)) {
        return setNotice({ text: `${cardTitle(doc, workspace, cardOf(doc, target)!)} is already created by ${stepTitle(doc, taken.step)}. One card is one output.`, error: true });
      }
      update((next) => {
        const output = next.steps.find(({ id }) => id === source)!.outputs[index];
        delete output.arguments;
        output.target = { kind: next.recipients.some(({ id }) => id === target) ? "recipient" : "card", id: target };
      });
      return select({ kind: "output", id: source, index });
    }
    const funding = doc.funding.find(({ id }) => id === source);
    if (!funding) return;
    if (cardOf(doc, target)) {
      if (producerOf(doc, target)) return setNotice({ text: "A transaction step already creates this output, so it cannot also come from a funding input.", error: true });
      update((next) => { cardOf(next, target)!.funding = source; });
      return select({ kind: "card", id: target });
    }
    if (addInput(target, `funding:${source}`)) select({ kind: "step", id: target });
  }

  function looseWire(request: ConnectionRequest, reason?: string) {
    if (reason) return setNotice({ text: `Cannot connect. ${reason}`, error: true });
    const { source, sourceHandle, client, flow } = request;
    const items: Menu["items"] = [];
    let title = "Connect to";
    if (sourceHandle.startsWith("path:")) {
      const path = sourceHandle.slice(5);
      const card = cardOf(doc, source)!;
      const row = pathsOf(doc, workspace, card).find(({ name }) => name === path);
      const define = graphDefinition(doc, card) && !row?.exit && !row?.info?.proof;
      // An exit, a renewal path and a path still to define each start one kind of step. A path its owner signs can also join a batch.
      if (define || graphDefinition(doc, card) || !row?.info || row.exit || row.info.proof || row.enforcement !== "operator") return usePath(source, define ? undefined : path, flow);
      const onchain = isOnchain(doc, { kind: "card", id: source });
      return setMenu({ x: client.x, y: client.y, title: `Spend ${cardTitle(doc, workspace, card)} through ${path} in`, items: [
        { label: "Arkade transaction", detail: onchain ? "Onchain: Bitcoin confirms it" : "Offchain: it runs once the operator cosigns", run: () => usePath(source, path, flow) },
        ...(onchain ? [{ label: "Batch: boarding", detail: "The commitment transaction spends it for a virtual output", run: () => usePath(source, path, flow, "batch") }] : [
          { label: "Batch: renewal", detail: "A virtual output in a new batch", run: () => usePath(source, path, flow, "batch") },
          { label: "Batch: collaborative exit", detail: "An onchain output that the commitment transaction pays", run: () => usePath(source, path, flow, "offboard") },
        ]),
      ] });
    }
    if (sourceHandle.startsWith("out:")) {
      const index = Number(sourceHandle.slice(4));
      const step = doc.steps.find(({ id }) => id === source)!;
      title = `Recipient of ${stepTitle(doc, step)} output ${index}`;
      const route = routeOf(doc, step, index, pathLookup(doc, workspace, step));
      if (route.generated) items.push({ label: "New contract", detail: "A graph-authored successor", run: () => routeToNew(source, index, "graph", flow) });
      if (step.inputs.some(({ from }) => from.kind === "card")) items.push({ label: "Same contract", detail: "Keep the spent contract's script", run: () => routeToNew(source, index, "successor", flow) });
      items.push(
        { label: "Contract from the Explorer…", detail: "Pick an .ark file", run: () => setPicker({ position: flow, route: routeFor(source, index) }) },
        { label: "New recipient key", detail: "An external Taproot output", run: () => routeToNew(source, index, "recipient", flow) },
      );
    } else {
      title = "Fund";
      items.push({ label: "Contract from the Explorer…", detail: "Then assign this funding input to it", run: () => setPicker({ position: flow }) });
      const funding = doc.funding.find(({ id }) => id === source);
      if (funding && freeFunding(funding.id)) {
        items.push(funding.kind === "bitcoin" ? { label: "Batch: boarding", detail: "The commitment transaction spends it for a virtual output", run: () => board(source, flow) }
          : { label: "Batch: collaborative exit", detail: "An onchain output that the commitment transaction pays", run: () => board(source, flow) });
      }
    }
    setMenu({ x: client.x, y: client.y, title, items });
  }

  function dropPrimitive(primitive: Primitive, position?: Point) {
    if (primitive === "contract") return setPicker({ position });
    let created = "";
    update((next) => { created = primitive === "funding" ? addFunding(next, "arkade", position) : addRecipient(next, position); });
    select({ kind: primitive, id: created });
    if (!position) setFitVersion((version) => version + 1);
  }

  function spendMenu(cardId: string, anchor?: Element | null) {
    const box = (anchor ?? properties.current)?.getBoundingClientRect();
    setMenu({ x: box ? box.left : 80, y: box ? box.bottom + 6 : 80, spend: cardId });
  }
  function spendItems(at: { x: number; y: number }, cardId: string): Menu | undefined {
    const card = cardOf(doc, cardId);
    if (!card) return undefined;
    const graph = Boolean(graphDefinition(doc, card));
    const paths = pathsOf(doc, workspace, card);
    return {
      ...at, title: `Spend ${cardTitle(doc, workspace, card)} through`, empty: "Compiling this contract's paths…",
      items: [
        ...paths.filter(({ exit, info }) => !graph || exit || info?.proof).map((path) => ({
          label: path.name,
          detail: path.exit ? "Bitcoin exit, without the operator" : path.info?.proof ? "Renewal: runs in a registration proof for a new batch"
            : path.enforcement === "operator" ? "Operator-enforced, declared in source" : "Bitcoin tapscript",
          run: () => usePath(cardId, path.name),
        })),
        ...(graph ? [{ label: "Define new path", detail: "A new transaction step defines it", run: () => usePath(cardId, undefined) }] : []),
        { label: "Collaborative exit", detail: "Offboarding: a batch pays an onchain output, with the operator", run: () => offboard(card) },
      ],
    };
  }

  function openSource(card = selection && cardOf(doc, selection.id), line?: number) {
    if (card?.definition.kind === "source") {
      if (!host.revealSource(card.definition.entry, line)) setNotice({ text: `${card.definition.entry} is not in the Explorer.`, error: true });
      return;
    }
    const project = workspace.project;
    if (!project) return setNotice({ text: "Fix the graph problems to generate source.", error: true });
    const definition = card && graphDefinition(doc, card);
    const entry = definition ? `${definition.name}.ark` : project.entries[0];
    try { host.openInEditor({ entry, files: project.files }); } catch (error) {
      setNotice({ text: `Could not open source. ${errorMessage(error)}`, error: true });
    }
  }

  async function readDocument(event: ChangeEvent<HTMLInputElement>) {
    const picked = event.target.files?.[0];
    event.target.value = "";
    if (!picked) return;
    const revision = ++opened.current;
    try {
      const text = await picked.text();
      // A slower read must not replace a graph opened after it.
      if (revision !== opened.current) return;
      const json: unknown = JSON.parse(text);
      // A version 1 file is Graph IR alone, as earlier builds exported it.
      // A graph whose items share an ID opens into a plan that could not be saved, so the plan passes the same checks as a saved one.
      const parsed = parseDoc((json as { version?: unknown } | null)?.version === 1 ? fromGraph(GraphIRSchema.parse(json)) : json);
      if (hasWork() && !window.confirm("Replace the current graph with this file?")) return;
      replace(parsed);
      setNotice({ text: "Graph opened", error: false });
    } catch (error) {
      setNotice({ text: `Could not open that file. ${errorMessage(error)}`, error: true });
    }
  }

  async function importSources(event: ChangeEvent<HTMLInputElement>) {
    const picked = [...(event.target.files ?? [])].filter(({ name }) => name.endsWith(".ark"));
    event.target.value = "";
    try {
      if (!picked.length || picked.reduce((size, source) => size + source.size, 0) > 4 * 1024 * 1024) throw Error("Choose .ark sources totaling up to 4 MiB.");
      const sources = await Promise.all(picked.map(async (source) => [source.name, await source.text()] as const));
      host.openInEditor({ entry: sources[0][0], files: Object.fromEntries(sources) });
    } catch (error) {
      setNotice({ text: `Could not import. ${errorMessage(error)}`, error: true });
    }
  }

  const usedEntries = [...new Set(doc.cards.flatMap(({ definition }) => (definition.kind === "source" ? [definition.entry] : [])))];
  const exportItems = [
    { name: "studio.json", detail: "Editable graph: contracts, bindings, steps, planned routes, positions, scenario" },
    { name: "graph-ir.json", detail: workspace.graph ? "Derived Graph IR for the graph-authored paths" : "Not included: no graph-authored contract" },
    { name: "source/", detail: workspace.project ? `Generated .ark, with any Explorer file it imports: ${Object.keys(workspace.project.files).join(", ")}` : "Not included: nothing generated" },
    { name: "imported/", detail: usedEntries.length ? `Explorer files the graph uses: ${usedEntries.join(", ")}` : "Not included: no imported contract" },
    { name: "artifacts/", detail: `${[...workspace.compiled.values()].filter(({ artifact }) => artifact).length} compiled artifact(s) from arkadec` },
    { name: "fixtures.json", detail: `${doc.funding.length} funding input(s), witness and packet fixtures, scenario clock` },
  ];
  function exportProject() {
    const entries: Record<string, Uint8Array> = { "studio.json": strToU8(JSON.stringify(doc, null, 2)) };
    if (workspace.graph) entries["graph-ir.json"] = strToU8(JSON.stringify(workspace.graph, null, 2));
    for (const [name, source] of Object.entries(workspace.project?.files ?? {})) entries[`source/${name}`] = strToU8(source);
    for (const [key, { entry, files, artifact }] of workspace.compiled) {
      if (!artifact) continue;
      entries[`artifacts/${entry.replace(/\.ark$/, ".json")}`] = strToU8(JSON.stringify(artifact, null, 2));
      if (key.startsWith("source:")) {
        // The bundle lists the entry and all it imports, under their Explorer paths.
        for (const [path, text] of Object.entries(artifact.source?.files ?? { [entry]: files[entry] ?? "" })) entries[`imported/${path}`] = strToU8(text);
      }
    }
    entries["fixtures.json"] = strToU8(JSON.stringify({
      funding: doc.funding, scenario: doc.scenario,
      steps: doc.steps.map(({ id, name, inputs, packets }) => ({ id, name, witness: inputs.map(({ witness }) => witness), packets })),
    }, null, 2));
    download("arkade-studio-project.zip", new Blob([new Uint8Array(zipSync(entries))], { type: "application/zip" }));
    setExportOpen(false);
  }

  const selectedCard = selection && (selection.kind === "card" || selection.kind === "path") ? cardOf(doc, selection.id) : undefined;
  const selectedStep = selection && (selection.kind === "step" || selection.kind === "output") ? doc.steps.find(({ id }) => id === selection.id) : undefined;
  const toolbarAnchor = () => (properties.current?.getRootNode() as ShadowRoot | Document).querySelector(".graph-item-actions");
  const nodeElement = (id: string) => (properties.current?.getRootNode() as ShadowRoot | Document).querySelector(`.react-flow__node[data-id="${id}"]`);
  const stalePath = selection?.kind === "path" && Boolean(selectedCard) && status !== "compiling" &&
    !pathsOf(doc, workspace, selectedCard!).some(({ name }) => name === selection.path);
  // A path its contract no longer has cannot stay selected; the contract can.
  useEffect(() => { if (stalePath && selection) setSelection({ kind: "card", id: selection.id }); }, [stalePath]);
  const actions: CanvasAction[] = [];
  if (!selection) {
    actions.push(
      { label: "Add contract", shortcut: "C", primary: true, run: () => setPicker({}) },
      { label: "Add funding input", shortcut: "F", run: () => dropPrimitive("funding") },
    );
  } else if (selectedCard && selection.kind === "card") {
    const source = selectedCard.definition.kind === "source";
    actions.push(
      { label: "Spend…", shortcut: "S", primary: true, run: () => spendMenu(selectedCard.id, toolbarAnchor()) },
      source ? { label: "Edit source", shortcut: "E", run: () => openSource(selectedCard) }
        : { label: "Edit fields", shortcut: "E", run: () => focusProperties('input[aria-label^="Field 1 name"], .inspector-slot summary') },
      { label: "Set values", shortcut: "V", run: () => focusProperties(".values-form input, .values-form textarea") },
    );
    if (!producerOf(doc, selectedCard.id) && !selectedCard.funding) {
      actions.push({ label: "Add funding", shortcut: "F", run: () => {
        update((next) => {
          const at = next.positions[selectedCard.id];
          const id = addFunding(next, "arkade");
          cardOf(next, selectedCard.id)!.funding = id;
          if (at) hints.current[id] = { x: at.x - 320, y: at.y };
        });
        setFitVersion((version) => version + 1);
      } });
    }
  } else if (selectedCard && selection.kind === "path") {
    const row = pathsOf(doc, workspace, selectedCard).find(({ name }) => name === selection.path);
    const graph = Boolean(graphDefinition(doc, selectedCard));
    const defining = doc.steps.find((step) => step.name === selection.path && step.inputs.some(({ from, path }) => from.id === selectedCard.id && path === undefined));
    if (row && !row.missing && (!graph || row.exit || row.info?.proof)) actions.push({ label: "Use in a transaction", shortcut: "U", primary: true, run: () => usePath(selectedCard.id, selection.path) });
    if (defining) actions.push({ label: "Open its transaction step", shortcut: "O", primary: true, run: () => select({ kind: "step", id: defining.id }) });
    actions.push({ label: graph ? "Open generated source" : "Go to source", shortcut: "G", run: () => openSource(selectedCard, row?.info?.statements[0]?.line) });
  } else if (selectedStep) {
    const lookup = pathLookup(doc, workspace, selectedStep);
    const focus = selection.kind === "output" ? selection.index : selectedStep.outputs.findIndex(({ target }) => !target);
    const index = focus >= 0 ? focus : 0;
    const route = selectedStep.outputs[index] && routeOf(doc, selectedStep, index, lookup);
    const fixedBySource = route?.status === "enforced" && !route.generated;
    actions.push({
      label: fixedBySource ? "Review output" : selectedStep.outputs[index]?.target ? "Change recipient" : "Choose recipient", shortcut: "R",
      primary: !selectedStep.outputs[index]?.target,
      run: () => { select({ kind: "output", id: selectedStep.id, index }); focusProperties(`select[aria-label="Output ${index} recipient"]`); },
    });
    const rule = route?.rules[0];
    const ruleCard = rule && selectedStep.inputs[rule.input].from.kind === "card" ? cardOf(doc, selectedStep.inputs[rule.input].from.id) : undefined;
    if (selection.kind === "output" && rule && ruleCard?.definition.kind === "source") {
      actions.push({ label: "Go to rule", shortcut: "G", run: () => openSource(ruleCard, rule.statement.line) });
    }
    const target = selection.kind === "output" ? selectedStep.outputs[selection.index]?.target : undefined;
    if (target?.kind === "card") actions.push({ label: "Spend this output next", shortcut: "N", run: () => { select({ kind: "card", id: target.id }); spendMenu(target.id, nodeElement(target.id)); } });
    const complete = selectedStep.outputs.every(({ target }, at) => target || routeOf(doc, selectedStep, at, lookup).status === "enforced");
    // Simulating leads once every output has somewhere to go; until then the output comes first.
    actions.splice(complete ? 0 : 1, 0, { label: selectedStep.scope === "exit" ? "Simulate exit" : "Simulate", shortcut: "S", primary: complete, disabled: status === "compiling", run: () => simulate(selectedStep.id) });
    if (selection.kind === "step") actions.push({ label: "Add input", shortcut: "A", run: () => focusProperties('select[aria-label="Input to add"]') });
  } else if (selection.kind === "funding") {
    const funding = doc.funding.find(({ id }) => id === selection.id);
    const boarded = funding && doc.steps.some((step) => step.scope === "batch" && step.inputs.some(({ from }) => from.id === funding.id));
    actions.push({ label: "Assign to…", shortcut: "A", primary: true, run: () => focusProperties('select[aria-label="Assign to contract"]') });
    const free = funding && freeFunding(funding.id);
    if (funding?.kind === "bitcoin" && (boarded || free)) actions.push({ label: boarded ? "Open boarding step" : "Add boarding step", shortcut: "B", run: () => board(funding.id) });
    if (funding?.kind === "arkade" && free) actions.push({ label: "Collaborative exit", shortcut: "X", run: () => board(funding.id) });
  }

  const shownMenu = menu && ("spend" in menu ? spendItems(menu, menu.spend) : menu);
  const context: InspectorContext = {
    doc, workspace, definitions, update, select, usePath, remove, routeToNew, addInput, board, announce: say, events,
    routeToPicked: (step, index) => setPicker({ route: routeFor(step, index) }),
    routeToSame: (step, index, card) => routeToNew(step, index, "successor", undefined, card),
    revealSource: (path, line) => { if (!host.revealSource(path, line)) setNotice({ text: `${path} is not in the Explorer.`, error: true }); },
  };

  const focusCard = selectedCard ?? (selectedStep?.inputs[0]?.from.kind === "card" ? cardOf(doc, selectedStep.inputs[0].from.id) : undefined);
  const focusCompiled = focusCard && compiledOf(workspace, focusCard);
  const focusFile = focusCompiled?.entry;
  const marked = new Set<number>();
  if (focusCard && selection?.kind === "path") {
    for (const { line } of pathsOf(doc, workspace, focusCard).find(({ name }) => name === selection.path)?.info?.statements ?? []) marked.add(line);
  }
  const sources = [...new Map([...workspace.compiled.values()].map(({ entry, files }) => [entry, files[entry] ?? ""])).entries()];
  const artifacts = [...workspace.compiled.values()].flatMap(({ entry, artifact }) =>
    (artifact ? [{ name: entry.replace(/\.ark$/, ".json"), text: JSON.stringify(artifact, null, 2) }] : []));
  const active = simulation ? new Set([simulation, ...(doc.steps.find(({ id }) => id === simulation)?.inputs.map(({ from }) => from.id) ?? []),
    ...(doc.steps.find(({ id }) => id === simulation)?.outputs.flatMap(({ target }) => (target ? [target.id] : [])) ?? [])]) : undefined;
  // Arkade Script and tapscript leaves stay separate, each Arkade Script line beside its source statement.
  const assembly = [...workspace.compiled.values()].flatMap(({ artifact, paths }) => paths.map((path) => ({
    name: `${artifact?.contractName}.${path.name}`,
    text: [
      path.enforcement === "operator" ? `// Arkade Script (operator-enforced), witness: ${path.inputs.map(({ type, name }) => `${type} ${name}`).join(", ") || "none"}` : "// No Arkade Script: this path is Bitcoin-enforced only",
      ...(path.statements.length
        ? path.statements.flatMap(({ line, text, asm }) => [`// line ${line}: ${text}`, path.asm.slice(asm[0], asm[1]).join(" ")])
        : path.asm.length ? [path.asm.join(" ")] : []),
      ...path.leaves.flatMap((leaf) => ["", `// Tapscript leaf ${leaf.name} (Bitcoin Script), witness: ${leaf.witness.map(({ type, name, injected }) => `${type} ${name}${injected ? " (operator)" : ""}`).join(", ") || "none"}`, leaf.asm.join(" ")]),
    ].join("\n"),
  })));
  const tabs: DrawerTabSpec[] = [
    { key: "timeline", label: "Timeline", icon: Clock3,
      body: <Timeline doc={doc} events={events} update={update} select={select} selected={selection?.id}
        refusal={(stepId) => {
          // A witness is given to a simulation and is not part of the plan, so contract and Bitcoin Script results cannot gate a run.
          const cause = simulateStep(doc, stepId, definitions)?.checks.find((check) => (check.layer === "plan" || check.layer === "asset") && stopping(check));
          return cause && `${cause.label}${cause.detail ? ` (${cause.detail})` : ""}`;
        }} onRefuse={(text) => setNotice({ text, error: true })} /> },
    { key: "checks", label: "Checks", icon: ListChecks, countLabel: "failing", count: report?.checks.filter(stopping).length,
      body: report ? <div className="drawer-checks"><Outcome report={report} /><CheckRows checks={report.checks} onReveal={context.revealSource} /></div>
        : <p className="drawer-empty">Select a transaction step and choose Simulate to see every check here.</p> },
    { key: "source", label: "Arkade source", icon: CodeXml, files: sources.map(([name, text]) => ({ name, text, highlight: name === focusFile ? marked : undefined })) },
    { key: "artifact", label: "Artifact JSON", icon: Braces, files: artifacts },
    { key: "assembly", label: "Assembly", icon: Binary, files: assembly },
    { key: "graph", label: "Graph IR", icon: Network, files: workspace.graph ? [{ name: "graph-ir.json", text: JSON.stringify(workspace.graph, null, 2) }] : [] },
    { key: "issues", label: "Problems", icon: CircleAlert, countLabel: "open", count: issues.length,
      body: <IssueList issues={issues} empty={status === "compiling" ? "Checking this graph…" : "No problems in this revision."} onIssue={(issue: StudioIssue) => {
        // A problem can also name a definition or an exit, which are not items on the canvas.
        const id = issue.ids.find((entry) => cardOf(doc, entry) || doc.steps.some((step) => step.id === entry) || doc.funding.some((item) => item.id === entry) || doc.recipients.some((item) => item.id === entry));
        if (!id) return;
        const kind = cardOf(doc, id) ? "card" : doc.steps.some((step) => step.id === id) ? "step" : doc.funding.some((item) => item.id === id) ? "funding" : "recipient";
        select({ kind, id });
      }} /> },
  ];
  const focusPath = selection?.kind === "path" ? selection.path
    : selectedStep?.inputs[0] && focusCard ? selectedStep.inputs[0].path ?? selectedStep.name : undefined;
  const drawerFile = file ?? (tab === "artifact" ? focusFile?.replace(/\.ark$/, ".json")
    : tab === "assembly" && focusCompiled ? `${focusCompiled.artifact?.contractName}.${focusPath ?? focusCompiled.paths[0]?.name}` : focusFile);
  const outline = [
    ...doc.funding.map(({ id, label }) => ({ kind: "funding" as const, id, name: label })),
    ...doc.cards.map((card) => ({ kind: "card" as const, id: card.id, name: cardTitle(doc, workspace, card) })),
    ...doc.steps.map((step) => ({ kind: "step" as const, id: step.id, name: stepTitle(doc, step) })),
    ...doc.recipients.map(({ id, label }) => ({ kind: "recipient" as const, id, name: label })),
  ];
  const primitives = [
    { kind: "contract", label: "Contract", description: "From the Explorer, or new", icon: Boxes },
    { kind: "funding", label: "Funding input", description: "External sats and assets", icon: Coins },
    { kind: "recipient", label: "Recipient", description: "A Taproot output key", icon: Wallet },
  ] as const;
  const boarding = Boolean(selectedCard && isOnchain(doc, { kind: "card", id: selectedCard.id }));
  const applied = [
    { label: "Spend", description: selectedCard ? "Paths of the selected contract" : "Select a contract first", icon: GitBranch, disabled: !selectedCard,
      run: () => selectedCard && spendMenu(selectedCard.id, toolbarAnchor()) },
    { label: "Timelock", description: selectedStep ? "On the selected step's path" : "Select a transaction step", icon: Clock3, disabled: !selectedStep,
      run: () => { if (selectedStep) { select({ kind: "step", id: selectedStep.id }); focusProperties('select[aria-label="Timelock"]'); } } },
    { label: boarding ? "Boarding" : "Renewal", description: selectedCard ? "Move the selected contract into a new batch" : "Select a contract first", icon: RefreshCw, disabled: !selectedCard,
      run: () => {
        // An onchain output has no batch expiry for a renewal path to read, so it boards through a path its owner signs.
        if (selectedCard && boarding) {
          const signed = signedPath(selectedCard);
          return signed ? usePath(selectedCard.id, signed.name, undefined, "batch") : setNotice({ text: "This contract has no operator-enforced path that boarding could use.", error: true });
        }
        // Its renewal path when it declares one, else a path its owner signs: a registration proof can use either.
        const paths = selectedCard ? pathsOf(doc, workspace, selectedCard).filter((path) => path.info && !path.exit && path.enforcement === "operator") : [];
        const path = paths.find(({ info }) => info!.proof) ?? (selectedCard && graphDefinition(doc, selectedCard) ? undefined : paths[0]);
        if (selectedCard && path) return usePath(selectedCard.id, path.name, undefined, "batch");
        if (!selectedCard || !graphDefinition(doc, selectedCard)) return setNotice({ text: "This contract declares no operator-enforced path a renewal could use.", error: true });
        setNotice({ text: "This contract has no renewal path. Set its Renewal path to “Anyone, near expiry”, then choose Renewal again.", error: true });
        select({ kind: "card", id: selectedCard.id });
        focusProperties('select[aria-label="Renewal path"]');
      } },
    { label: "Collaborative exit", description: selectedCard ? "Leave through a batch, with the operator" : "Select a contract first", icon: LogOut, disabled: !selectedCard,
      run: () => selectedCard && offboard(selectedCard) },
    { label: "Bitcoin exit", description: selectedCard ? "Unilateral: without the operator" : "Select a contract first", icon: ShieldCheck, disabled: !selectedCard,
      run: () => {
        const exit = selectedCard && pathsOf(doc, workspace, selectedCard).find((path) => path.exit);
        if (selectedCard && exit) select({ kind: "path", id: selectedCard.id, path: exit.name });
        else setNotice({ text: "This contract declares no Bitcoin exit: no tapscript path with a relative delay and without the operator.", error: true });
      } },
  ];

  return (
    <div className="studio">
      <input ref={importFile} type="file" accept=".json,application/json" hidden onChange={readDocument} />
      <input ref={sourceFiles} type="file" accept=".ark" aria-label="Arkade files" multiple hidden onChange={importSources} />
      <main className="workspace">
        <aside className="palette" aria-label="Add and apply">
          <div className="palette-title"><h2>Add</h2><p>Click, or drag onto the canvas.</p></div>
          <div className="palette-items">
            {primitives.map(({ kind, label, description, icon: Icon }) => (
              <button type="button" className="primitive" key={kind} aria-label={`Add ${label.toLowerCase()}`} title={description} draggable
                onClick={() => dropPrimitive(kind)}
                onDragStart={(event) => { event.dataTransfer.setData(primitiveMime, kind); event.dataTransfer.effectAllowed = "copy"; }}>
                <span className="primitive-icon"><Icon size={17} /></span>
                <span className="primitive-text"><strong>{label}</strong><small>{description}</small></span>
                <GripVertical size={13} className="grip" aria-hidden="true" />
              </button>
            ))}
          </div>
          <div className="palette-title"><h2>Apply to selection</h2></div>
          <div className="palette-items">
            {applied.map(({ label, description, icon: Icon, disabled, run }) => (
              <button type="button" className="primitive" key={label} aria-label={label} title={description} disabled={disabled} onClick={run}>
                <span className="primitive-icon amber"><Icon size={17} /></span>
                <span className="primitive-text"><strong>{label}</strong><small>{description}</small></span>
              </button>
            ))}
          </div>
          <section className="outline">
            <div className="outline-title"><h2>Outline</h2><span>{outline.length}</span></div>
            {outline.map((item) => (
              <button type="button" key={item.id} className={`outline-item ${selection?.id === item.id ? "is-selected" : ""}`}
                aria-pressed={selection?.id === item.id} onClick={() => select({ kind: item.kind, id: item.id })}>
                {item.kind === "step" ? <GitBranch size={14} /> : item.kind === "recipient" ? <CircleDot size={14} /> : item.kind === "funding" ? <Coins size={14} /> : <Boxes size={14} />}
                <span>{item.name || item.id}</span>
                {issueIds.has(item.id) ? <CircleAlert className="error-icon" size={14} aria-label="Has errors" />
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
                  <span>{doc.cards.length} {doc.cards.length === 1 ? "contract" : "contracts"}</span>
                  <span>{doc.steps.length} {doc.steps.length === 1 ? "transaction step" : "transaction steps"}</span>
                  <span>{saveProblem ? "Not saved" : "Saved in this browser"}</span>
                </div>
                {saveProblem && <p className="unsaved-status">Draft not saved. {saveProblem}</p>}
              </div>
              <div className="graph-actions">
                <span className={`compiler-status ${status}${status === "ready" && errors ? " has-errors" : ""}`}><i />{statusLabel}{errors > 0 && <span>{errors}</span>}</span>
                <button className="button primary" type="button" onClick={() => setPicker({})}><Plus size={15} /> Add contract</button>
                <Dropdown label="Examples" group="Examples" icon={<Sparkles size={15} />}>
                    {allExamples.map((example) => <button className="button example" type="button" key={example.id} onClick={() => loadExample(example)}>
                      <strong>{example.title}</strong><small>{example.summary}</small></button>)}
                    <button className="button" type="button" onClick={() => setGuide(true)}>Show the first-chain guide</button>
                </Dropdown>
                <Dropdown label="Project" group="Project actions" icon={<FolderOpen size={15} />} summary={projectButton}>
                    <button className="button" type="button" onClick={() => {
                      if (!hasWork() || window.confirm("Replace the current graph with an empty one?")) replace(emptyDoc());
                    }}><Plus size={15} /> New graph</button>
                    <button className="button" type="button" onClick={() => download("studio.json", new Blob([JSON.stringify(doc, null, 2)], { type: "application/json" }))}>
                      <Save size={15} /> Save graph file</button>
                    <button className="button" type="button" onClick={() => importFile.current?.click()}><Upload size={15} /> Open graph file</button>
                    {/* While a revision compiles, the source and artifacts on hand belong to the one before it. */}
                    <button className="button" type="button" disabled={status === "compiling"} onClick={() => setExportOpen(true)}><ArrowDownToLine size={15} /> Export project…</button>
                    <button className="button" type="button" onClick={() => openSource(undefined)} disabled={!workspace.project}>
                      <FileCode2 size={15} /> Open generated source in editor</button>
                    <button className="button" type="button" onClick={() => sourceFiles.current?.click()}><Upload size={15} /> Import .ark files into the Explorer</button>
                </Dropdown>
              </div>
            </div>
            {guide && <Guide doc={doc} ready={status !== "compiling"} onClose={closeGuide} onSimulate={simulate}
              onAddContract={() => place(undefined, {})} onSpend={(id) => { const card = cardOf(doc, id); if (card) (graphDefinition(doc, card) ? usePath(id, undefined) : spendMenu(id)); }}
              onRoute={(id, at, graph) => (graph ? routeToNew(id, at, "graph") : setPicker({ route: routeFor(id, at) }))} />}
            <div className="canvas-body">
              <StudioCanvas doc={doc} workspace={workspace} selection={selection} onSelect={select} issueIds={issueIds} warningIds={warningIds}
                actions={simulation ? [] : actions} active={active} fitVersion={fitVersion} onDrop={dropPrimitive} onConnect={connect} onLooseWire={looseWire}
                onMove={(id, position) => update((next) => { next.positions[id] = position; })} />
              {!outline.length && !picker && !guide && <div className="canvas-empty">
                <h2>Start with a contract</h2>
                <p>Place a contract from the Explorer, or author one on the graph. Then choose how it is spent and where each output goes.</p>
                <button className="button primary" type="button" onClick={() => setPicker({})}><Plus size={15} /> Add contract</button>
              </div>}
              <div className="canvas-legend" role="note" aria-label="Legend">
                <span><i className="legend-line legend-line--spend" />Operator-enforced spend</span>
                <span><i className="legend-line legend-line--exit" />Bitcoin exit</span>
                <span><i className="legend-line legend-line--enforced" />Enforced output</span>
                <span><i className="legend-line legend-line--planned" />Planned output</span>
                <span><i className="legend-line legend-line--unresolved" />Unresolved output</span>
                <span><i className="legend-line legend-line--funds" />Funding</span>
              </div>
              {notice && <div role={notice.error ? "alert" : undefined} className={`notice ${notice.error ? "error" : ""}`}>
                {notice.error ? <TriangleAlert size={17} /> : <ShieldCheck size={17} />}
                <span>{notice.text}</span>
                <button type="button" className="icon-button" aria-label="Dismiss notification" onClick={() => setNotice(undefined)}><X size={16} /></button>
              </div>}
              {picker && <AddContract key={`${picker.entry ?? ""}:${picker.request ?? 0}`} explorer={host.explorer} compiler={host.compiler} initialEntry={picker.entry} assets={doc.assets} announce={say}
                onClose={() => setPicker(undefined)} onNew={() => place(undefined, {})} onPlace={place} />}
            </div>
          </section>
          <Drawer tabs={tabs} tab={tab} setTab={(next) => { setTab(next); setFile(undefined); }} open={drawerOpen} onToggle={() => setDrawerOpen((open) => !open)}
            file={drawerFile} onFile={setFile} empty={status === "compiling" ? "Compiling…" : "Nothing to show yet. Add a contract."}
            action={focusCard && tab === "source" ? <button type="button" className="button inspector-add" onClick={() => openSource(focusCard)}>Edit source</button> : undefined}
            onCopy={(text) => {
              void Promise.resolve().then(() => navigator.clipboard.writeText(text)).then(
                () => setNotice({ text: "Copied to clipboard", error: false }),
                () => setNotice({ text: "Clipboard unavailable. Download the file to save a copy.", error: true }),
              );
            }} onDownload={(name, text) => download(name, new Blob([text], { type: "text/plain;charset=utf-8" }))} />
        </div>

        <aside ref={properties} tabIndex={-1} className="properties" aria-label={simulation ? "Simulation" : "Properties"}>
          {simulation
            ? <SimulationPanel key={simulation} doc={doc} workspace={workspace} definitions={definitions} stepId={simulation} onClose={closeSimulation}
                onReport={setReport} onReveal={context.revealSource} />
            : <Inspector context={context} selection={selection} actions={actions} issues={issues} />}
        </aside>
      </main>

      <div className="sr-only" role="status">{said}</div>
      {shownMenu && <QuickMenu menu={shownMenu} onClose={() => setMenu(undefined)} />}
      {exportOpen && <ExportDialog items={exportItems} onExport={exportProject} onClose={() => { setExportOpen(false); projectButton.current?.focus(); }} />}
    </div>
  );
}
