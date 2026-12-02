import { createContext, useContext, useEffect, useLayoutEffect, useMemo, useRef } from "react";
import {
  BaseEdge, EdgeLabelRenderer, Handle, MarkerType, NodeToolbar, Panel, Position, ReactFlow, ReactFlowProvider,
  getBezierPath, useInternalNode, useNodesInitialized, useReactFlow, useUpdateNodeInternals, useViewport, useViewportStore,
  type Edge, type EdgeProps, type Node, type NodeProps, type OnConnectEnd, type XYPosition,
} from "@xyflow/react";
import { ArrowRightLeft, Box, CircleAlert, Coins, Crosshair, Maximize, Minus, Plus, ShieldCheck, TriangleAlert, Wallet } from "lucide-react";
import { unhex } from "./engine/bytes.ts";
import { decodePacket, formatOf } from "./engine/packets.ts";
import { cardOf, fundingLabel, holdingOf, isOnchain, onchainStep, producerOf, stepTitle, type StudioDoc } from "./engine/plan.ts";
import { carriesPackets, pathName, routeOf, type RouteInfo } from "./engine/routes.ts";
import type { Selection } from "./model";
import type { Workspace } from "./useWorkspace";
import { sats } from "./values";
import {
  bindingCount, cardHolding, cardTitle, confirmsOnBitcoin, definitionName, holdingSourceText, holdingText, inputLabel, itemSizes, layout, pathLookup, pathsOf, stepKind, targetLabel,
  type PathRow,
} from "./view";

export interface CanvasAction {
  label: string;
  shortcut: string;
  run(): void;
  disabled?: boolean;
  primary?: boolean;
}

export type Primitive = "contract" | "funding" | "recipient";
export interface ConnectionRequest { source: string; sourceHandle: string; target?: string; client: XYPosition; flow: XYPosition }

interface CanvasProps {
  doc: StudioDoc;
  workspace: Workspace;
  selection: Selection | null;
  actions: readonly CanvasAction[];
  issueIds: ReadonlySet<string>;
  warningIds: ReadonlySet<string>;
  active?: ReadonlySet<string>;
  fitVersion: number;
  onSelect(selection: Selection | null): void;
  onMove(id: string, position: XYPosition): void;
  onDrop(primitive: Primitive, position: XYPosition): void;
  onConnect(request: ConnectionRequest): void;
  /** A wire released over nothing, or over something it cannot connect to. */
  onLooseWire(request: ConnectionRequest, reason?: string): void;
}

type Flags = { issue: boolean; warning: boolean; active: boolean; dimmed: boolean };
type CardData = Flags & {
  kind: "card"; title: string; origin: string; values: string; holding: string; state?: string; paths: (PathRow & { selected: boolean })[];
};
type StepData = Flags & {
  kind: "step"; title: string; scope: string; bitcoin: boolean; exit: boolean; balance: string;
  inputs: { label: string; path: string; exit: boolean }[];
  outputs: { label: string; amount: string; route: RouteInfo["status"]; selected: boolean; onchain: boolean }[];
  protocol: string[];
};
type EndData = Flags & { kind: "funding" | "recipient"; title: string; role: string; detail: string };
type FlowNode = Node<CardData, "card"> | Node<StepData, "step"> | Node<EndData, "end">;
type Line = "spend" | "exit" | "funds" | "enforced" | "planned" | "unresolved";
type FlowEdge = Edge<{ line: Line; dimmed: boolean }, "wire">;

const mime = "application/x-arkade-primitive";
const routeText = { enforced: "enforced", planned: "planned", unresolved: "unresolved" } as const;
const stroke: Record<Line, string> = { spend: "#9987E5", exit: "#FF8A70", funds: "#8B8794", enforced: "#D9D2FF", planned: "#A3D5B7", unresolved: "#F2777A" };
const dash: Record<Line, string | undefined> = { spend: undefined, exit: "7 5", funds: "1 5", enforced: undefined, planned: "2 5", unresolved: "6 4" };
const SelectContext = createContext<(selection: Selection) => void>(() => {});

function classes(base: string, { issue, warning, active, dimmed }: Flags, selected: boolean) {
  return [base, selected && "is-selected", issue && "has-issue", warning && !issue && "has-warning", active && "is-active", dimmed && "is-dimmed"]
    .filter(Boolean).join(" ");
}

/** Errors and warnings differ by shape as well as color. */
function Alert({ issue, warning }: Flags) {
  if (issue) return <CircleAlert size={14} className="error-icon" aria-label="Has errors" />;
  return warning ? <TriangleAlert size={14} className="warning-icon" aria-label="Has warnings" /> : null;
}

function CardNode({ id, data, selected }: NodeProps<Node<CardData, "card">>) {
  const select = useContext(SelectContext);
  return (
    <article className={classes("flow-card flow-card--card", data, selected)} data-node-kind="card">
      <Handle id="in" type="target" position={Position.Left} className="flow-port" />
      {/* With one of its rows selected the node's ID is already the selection, so the canvas reports no change: the heading selects the item itself. */}
      <header className="flow-card__heading" onPointerDown={() => { if (!selected) select({ kind: "card", id }); }}>
        <span className="flow-card__icon"><Box size={16} aria-hidden /></span>
        <div className="flow-card__heading-text">
          <strong className="flow-card__title">{data.title}</strong>
          <span className="flow-card__role" title={data.origin}>{data.origin}</span>
        </div>
        <Alert {...data} />
      </header>
      <div className="flow-card__meta">{data.values}</div>
      <div className="flow-card__meta">{data.holding}</div>
      {data.state && <div className="flow-card__meta flow-card__state">{data.state}</div>}
      <ul className="flow-rows" aria-label={`Spend paths of ${data.title}`}>
        {data.paths.map((path) => (
          <li key={path.name} className={`flow-row flow-row--${path.exit ? "exit" : path.enforcement} ${path.selected ? "is-selected" : ""}`}>
            <button type="button" className="flow-row__button nodrag" aria-pressed={path.selected}
              aria-label={`Spend path ${path.name} of ${data.title}, ${path.missing ? "not in source" : path.exit ? "Bitcoin exit" : path.enforcement === "operator" ? "operator-enforced" : "Bitcoin tapscript"}`}
              onClick={(event) => { event.stopPropagation(); select({ kind: "path", id, path: path.name }); }}>
              <span className="flow-row__name">{path.name}</span>
              <span className="flow-row__tag">{path.missing ? "not in source" : path.exit ? "Bitcoin exit" : path.enforcement === "operator" ? "operator" : "tapscript"}</span>
            </button>
            <Handle id={`path:${path.name}`} type="source" position={Position.Right}
              className={`flow-port ${path.enforcement === "bitcoin" ? "flow-port--exit" : ""}`} />
          </li>
        ))}
        {!data.paths.length && <li className="flow-row flow-row--empty">Compiling paths…</li>}
      </ul>
    </article>
  );
}

function StepNode({ id, data, selected }: NodeProps<Node<StepData, "step">>) {
  const select = useContext(SelectContext);
  return (
    <article className={classes(`flow-card flow-card--step ${data.bitcoin ? "flow-card--bitcoin" : ""}`, data, selected)} data-node-kind="step">
      <header className="flow-card__heading" onPointerDown={() => { if (!selected) select({ kind: "step", id }); }}>
        <span className="flow-card__icon">{data.exit ? <ShieldCheck size={16} aria-hidden /> : <ArrowRightLeft size={16} aria-hidden />}</span>
        <div className="flow-card__heading-text">
          <strong className="flow-card__title">{data.title}</strong>
          <span className="flow-card__role">{data.scope} · {data.balance}</span>
        </div>
        <Alert {...data} />
      </header>
      <div className="flow-slots">
        <ul className="flow-rows" aria-label={`Inputs of ${data.title}`}>
          {data.inputs.map((input, index) => (
            <li key={index} className={`flow-row flow-row--${input.exit ? "exit" : "operator"}`}>
              <Handle id={`in:${index}`} type="target" position={Position.Left} className={`flow-port ${input.exit ? "flow-port--exit" : ""}`} />
              <span className="flow-row__index">in {index}</span>
              <span className="flow-row__name" title={`${input.label} · ${input.path}`}>{input.label}{input.path && <small> · {input.path}</small>}</span>
              {input.exit && <span className="flow-row__tag">Bitcoin</span>}
            </li>
          ))}
          <li className="flow-row flow-row--add">
            <Handle id="in:new" type="target" position={Position.Left} className="flow-port flow-port--add" />
            <span className="flow-row__index">+ input</span>
          </li>
        </ul>
        <ul className="flow-rows" aria-label={`Outputs of ${data.title}`}>
          {data.outputs.map((output, index) => (
            <li key={index} className={`flow-row flow-row--${output.route} ${output.selected ? "is-selected" : ""}`}>
              <button type="button" className="flow-row__button nodrag" aria-pressed={output.selected}
                aria-label={`Output ${index} of ${data.title}: ${output.label}, ${output.amount}, ${output.onchain ? "onchain, " : ""}${routeText[output.route]}`}
                onClick={(event) => { event.stopPropagation(); select({ kind: "output", id, index }); }}>
                <span className="flow-row__index">out {index}</span>
                <span className="flow-row__name" title={output.label}>{output.label}</span>
                {output.onchain && <span className="flow-row__tag">onchain</span>}
                <span className="flow-row__tag">{routeText[output.route]}</span>
              </button>
              <Handle id={`out:${index}`} type="source" position={Position.Right} className={`flow-port flow-port--${output.route}`} />
            </li>
          ))}
          {data.protocol.map((label, index) => (
            <li key={label} className="flow-row flow-row--protocol">
              <span className="flow-row__index">out {data.outputs.length + index}</span>
              <span className="flow-row__name">{label}</span>
            </li>
          ))}
        </ul>
      </div>
    </article>
  );
}

function EndNode({ data, selected }: NodeProps<Node<EndData, "end">>) {
  const Icon = data.kind === "funding" ? Coins : Wallet;
  return (
    <article className={classes(`flow-card flow-card--${data.kind}`, data, selected)} data-node-kind={data.kind}>
      {data.kind === "recipient" && <Handle id="in" type="target" position={Position.Left} className="flow-port" />}
      {data.kind === "funding" && <Handle id="out" type="source" position={Position.Right} className="flow-port flow-port--funds" />}
      <header className="flow-card__heading">
        <span className="flow-card__icon"><Icon size={16} aria-hidden /></span>
        <div className="flow-card__heading-text">
          <strong className="flow-card__title">{data.title}</strong>
          <span className="flow-card__role">{data.role}</span>
        </div>
      </header>
      <div className="flow-card__meta">{data.detail}</div>
    </article>
  );
}

function Wire({ id, data, label, markerEnd, style, selected, ...path }: EdgeProps<FlowEdge>) {
  const [d, labelX, labelY] = getBezierPath(path);
  return <>
    <BaseEdge id={id} path={d} markerEnd={markerEnd} style={style} interactionWidth={18} />
    {label && <EdgeLabelRenderer>
      <span className={`flow-edge-label flow-edge-label--${data?.line} ${selected ? "is-selected" : ""}`} style={{
        position: "absolute", opacity: data?.dimmed ? 0.6 : undefined, pointerEvents: "none",
        transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY - 10}px)`,
      }}>{label}</span>
    </EdgeLabelRenderer>}
  </>;
}

const nodeTypes = { card: CardNode, step: StepNode, end: EndNode };
const edgeTypes = { wire: Wire };

/** The packet state an output was created with, when its creating transaction declares one. */
function stateText(doc: StudioDoc, cardId: string): string | undefined {
  const produced = producerOf(doc, cardId);
  const type = produced?.step.state?.output === produced?.index ? produced?.step.state?.type : undefined;
  const funding = doc.funding.find(({ id }) => id === cardOf(doc, cardId)?.funding);
  const packet = produced ? produced.step.packets.find((entry) => entry.type === type) : funding?.packets[0];
  if (!packet) return undefined;
  const decoded = decodePacket(formatOf(packet.format), unhex(packet.hex));
  return `State · packet ${packet.type}: ${Array.isArray(decoded) && decoded.length ? decoded.map(({ name, value }) => `${name} = ${value}`).join(", ") : `0x${packet.hex}`}`;
}

function getFlow({ doc, workspace, selection, issueIds, warningIds, active }: CanvasProps) {
  const nodes: FlowNode[] = [];
  const edges: FlowEdge[] = [];
  const flags = (id: string): Flags => ({
    issue: issueIds.has(id), warning: warningIds.has(id), active: Boolean(active?.has(id)), dimmed: Boolean(active) && !active!.has(id),
  });
  const sizes = itemSizes(doc, workspace);
  const add = (node: Omit<FlowNode, "position" | "style">) => {
    nodes.push({ ...node, style: { width: sizes.get(node.id)?.width }, position: { x: 0, y: 0 } } as FlowNode);
  };
  const wire = (id: string, line: Line, source: string, sourceHandle: string, target: string, targetHandle: string, label: string | undefined, aria: string) => {
    const dimmed = Boolean(active) && !(active!.has(source) && active!.has(target));
    edges.push({
      id, source, sourceHandle, target, targetHandle, type: "wire", label, ariaLabel: aria, selectable: false, focusable: false,
      style: { stroke: stroke[line], strokeWidth: line === "funds" ? 1.5 : 2, strokeDasharray: dash[line], opacity: dimmed ? 0.5 : 1 },
      markerEnd: { type: MarkerType.ArrowClosed, color: stroke[line], width: 14, height: 14 },
      data: { line, dimmed },
    });
  };

  for (const funding of doc.funding) {
    add({
      id: funding.id, type: "end", selected: selection?.id === funding.id, ariaLabel: `Funding input ${funding.label}`,
      data: {
        kind: "funding", title: funding.label, ...flags(funding.id),
        role: `${fundingLabel(funding.kind)} · ${funding.origin}`,
        detail: holdingText(doc, funding),
      },
    });
  }
  for (const card of doc.cards) {
    const title = cardTitle(doc, workspace, card);
    const { set, total } = bindingCount(doc, workspace, card);
    const holding = cardHolding(doc, card);
    const paths = pathsOf(doc, workspace, card);
    add({
      id: card.id, type: "card", selected: selection?.kind === "card" && selection.id === card.id,
      ariaLabel: `Contract ${title}`,
      data: {
        kind: "card", title, ...flags(card.id),
        origin: `${card.label ? `${definitionName(doc, workspace, card)} · ` : ""}${card.definition.kind === "source" ? `Source · ${card.definition.entry}` : "Graph-authored"}`,
        values: total === 0 ? "No constructor values" : set === total ? `${total} of ${total} values set` : `${set} of ${total} values set · ${total - set} pending`,
        holding: `Holds ${holding.text} · ${holdingSourceText[holding.source]}${isOnchain(doc, { kind: "card", id: card.id }) ? " · onchain" : ""}`,
        state: stateText(doc, card.id),
        paths: paths.map((path) => ({ ...path, selected: selection?.kind === "path" && selection.id === card.id && selection.path === path.name })),
      },
    });
    if (card.funding && doc.funding.some(({ id }) => id === card.funding)) {
      wire(`funds:${card.id}`, "funds", card.funding, "out", card.id, "in", "funds", `Funding for ${title}`);
    }
  }
  for (const recipient of doc.recipients) {
    add({
      id: recipient.id, type: "end", selected: selection?.id === recipient.id, ariaLabel: `Recipient ${recipient.label}`,
      data: {
        kind: "recipient", title: recipient.label, role: "Recipient · Taproot key", ...flags(recipient.id),
        detail: recipient.outputKey ? `${recipient.outputKey.slice(0, 10)}…${recipient.outputKey.slice(-6)}` : "Key pending",
      },
    });
  }
  for (const step of doc.steps) {
    const lookup = pathLookup(doc, workspace, step);
    const title = stepTitle(doc, step);
    const routes = step.outputs.map((_, index) => routeOf(doc, step, index, lookup));
    const satsIn = step.inputs.reduce((total, input) => total + BigInt(input.from.kind === "card"
      ? (cardOf(doc, input.from.id) ? holdingOf(doc, cardOf(doc, input.from.id)!).sats : "0")
      : doc.funding.find(({ id }) => id === input.from.id)?.sats ?? "0"), 0n);
    add({
      id: step.id, type: "step", selected: selection?.kind === "step" && selection.id === step.id,
      ariaLabel: `Transaction step ${title}`,
      data: {
        kind: "step", title, scope: stepKind(doc, step), bitcoin: confirmsOnBitcoin(doc, step), exit: step.scope === "exit", ...flags(step.id),
        balance: `${step.inputs.length} in / ${step.outputs.length} out · ${sats(String(satsIn))} sats`,
        inputs: step.inputs.map((input) => ({
          label: inputLabel(doc, workspace, input),
          path: input.from.kind === "funding" ? "wallet input" : pathName(doc, step, input) ?? "",
          exit: Boolean(lookup(input)?.enforcement === "bitcoin"),
        })),
        outputs: step.outputs.map((output, index) => ({
          label: targetLabel(doc, workspace, output.target), amount: holdingText(doc, output), route: routes[index].status,
          selected: selection?.kind === "output" && selection.id === step.id && selection.index === index, onchain: step.scope === "batch" && Boolean(output.onchain),
        })),
        protocol: step.scope !== "arkade" ? [] : [...(carriesPackets(doc, step, lookup) ? ["extension · packets"] : []), ...(onchainStep(doc, step) ? [] : ["anchor · P2A"])],
      },
    });
    step.inputs.forEach((input, index) => {
      const path = input.from.kind === "card" ? pathName(doc, step, input) : undefined;
      const exit = lookup(input)?.enforcement === "bitcoin";
      const label = inputLabel(doc, workspace, input);
      if (input.from.kind === "funding") wire(`in:${step.id}:${index}`, "funds", input.from.id, "out", step.id, `in:${index}`, "wallet input", `Wallet input ${label} into ${title}`);
      else if (path && cardOf(doc, input.from.id)) {
        wire(`in:${step.id}:${index}`, exit ? "exit" : "spend", input.from.id, `path:${path}`, step.id, `in:${index}`, path,
          `${exit ? "Bitcoin-enforced" : "Operator-enforced"} spend of ${label} through ${path}`);
      }
    });
    step.outputs.forEach(({ target }, index) => {
      if (!target || routes[index].status === "unresolved" && !target) return;
      const line = routes[index].status;
      wire(`out:${step.id}:${index}`, line, step.id, `out:${index}`, target.id, "in", `out ${index} · ${line}`,
        `Output ${index} of ${title} to ${targetLabel(doc, workspace, target)}, ${line}`);
    });
  }
  const auto = layout(doc, sizes);
  for (const node of nodes) node.position = doc.positions[node.id] ?? auto.get(node.id) ?? { x: 0, y: 0 };
  return { nodes, edges };
}

function FlowControls({ around }: { around: readonly string[] }) {
  const { zoomIn, zoomOut, fitView } = useReactFlow();
  const { zoom } = useViewport();
  return (
    <Panel position="bottom-right" className="flow-controls">
      <button type="button" className="flow-control" title="Zoom out" aria-label="Zoom out" onClick={() => void zoomOut({ duration: reducedMotion() ? 0 : 130 })}><Minus size={15} /></button>
      <span className="flow-zoom">{Math.round(zoom * 100)}%</span>
      <button type="button" className="flow-control" title="Zoom in" aria-label="Zoom in" onClick={() => void zoomIn({ duration: reducedMotion() ? 0 : 130 })}><Plus size={15} /></button>
      <button type="button" className="flow-control" title="Fit graph" aria-label="Fit graph" onClick={() => void fitView({ duration: reducedMotion() ? 0 : 150, padding: "8%" })}><Maximize size={15} /></button>
      <button type="button" className="flow-control" title="Zoom to selection" aria-label="Zoom to selection" disabled={!around.length}
        onClick={() => void fitView({ nodes: around.map((id) => ({ id })), duration: reducedMotion() ? 0 : 150, padding: "10%", maxZoom: 1 })}><Crosshair size={15} /></button>
    </Panel>
  );
}

function ItemActions({ id, actions }: { id: string; actions: readonly CanvasAction[] }) {
  const node = useInternalNode(id);
  const { x, y, zoom } = useViewport();
  const width = useViewportStore((viewport) => viewport.width);
  if (!node) return null;
  const top = y + node.internals.positionAbsolute.y * zoom;
  const maxWidth = Math.min(420, Math.max(160, width - 24));
  // Keep the bar inside the canvas when its node sits at an edge.
  const center = x + (node.internals.positionAbsolute.x + (node.measured.width ?? 0) / 2) * zoom;
  const align = center < maxWidth / 2 + 8 ? "start" : center > width - maxWidth / 2 - 8 ? "end" : "center";
  return <NodeToolbar nodeId={id} isVisible offset={8} align={align} position={top < 70 ? Position.Bottom : Position.Top}
    style={{ maxWidth }} className="graph-item-actions nodrag nopan" role="group" aria-label="Selected item actions">
    {actions.map(({ label, shortcut, run, disabled, primary }) =>
      <button key={shortcut} type="button" className={`button ${primary ? "primary" : ""}`} aria-keyshortcuts={shortcut} disabled={disabled} onClick={run}>
        {label}<kbd aria-hidden="true">{shortcut}</kbd>
      </button>)}
  </NodeToolbar>;
}

const kindOf = (node: FlowNode | undefined) => node?.data.kind;
const nodeHelp = "Press Enter or Space to select. Use the arrow keys to move the selected node, Tab to reach its spend paths or outputs, or Escape to clear the selection. Shortcut keys are shown in Selected item actions.";
const reducedMotion = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;

function reasonFor(sourceHandle: string, target: FlowNode["data"]["kind"] | undefined): string {
  if (sourceHandle.startsWith("path:")) return "A spend path connects to a transaction step.";
  if (sourceHandle.startsWith("out:")) return target === "funding" ? "An output cannot pay a funding input." : "An output connects to a contract or a recipient.";
  return "A funding input connects to a contract or a transaction step.";
}

// An automatic fit never shrinks the graph below this: smaller, its rows cannot be read or hit (WCAG 2.5.8).
const readable = 0.5;

function Canvas(props: CanvasProps) {
  const { fitView, getInternalNode, getNodesBounds, getViewport, screenToFlowPosition, setNodes } = useReactFlow<FlowNode, FlowEdge>();
  const { doc, workspace, selection, actions, issueIds, warningIds, active, fitVersion, onSelect, onMove, onDrop, onConnect, onLooseWire } = props;
  const { nodes, edges } = useMemo(() => getFlow(props), [doc, workspace, selection, issueIds, warningIds, active]);
  // The selected item with what feeds it and what it creates: a large graph fits only at a zoom too small to read.
  const around = selection ? [selection.id, ...edges.flatMap(({ source, target }) => (source === selection.id ? [target] : target === selection.id ? [source] : []))] : [];
  const latest = useRef({ around, ids: nodes.map(({ id }) => id) });
  latest.current = { around, ids: nodes.map(({ id }) => id) };
  // The whole graph when it stays readable; else the selection with what it touches, or where the graph starts.
  const fit = (duration: number) => {
    const { around: focus, ids } = latest.current;
    const box = wrapper.current?.getBoundingClientRect();
    const bounds = getNodesBounds(ids);
    const whole = !box || !bounds.width || Math.min(box.width / (bounds.width * 1.2), box.height / (bounds.height * 1.2)) >= readable;
    void fitView({ padding: "10%", maxZoom: 1.05, minZoom: readable, duration, nodes: whole ? undefined : (focus.length ? focus : ids.slice(0, 1)).map((id) => ({ id })) });
  };
  const previous = useRef({ nodes, fitVersion: -1 });
  const fitPending = useRef(false);
  const count = useRef(0);
  count.current = nodes.length;
  const measured = useNodesInitialized();
  const wrapper = useRef<HTMLDivElement>(null);
  const updateNodeInternals = useUpdateNodeInternals();
  const ports = useRef(new Map<string, string>());
  // A selection made on the canvas is already where the user is looking; only one made elsewhere moves the view.
  const picked = useRef<string>(undefined);
  const pick = (next: Selection | null) => { picked.current = next?.id; onSelect(next); };

  // React Flow measures a node's handles when its size changes. A row added beside a longer column changes no size,
  // so its handle would stay unmeasured and the edge to it undrawn.
  useEffect(() => {
    const now = new Map(nodes.map((node) => [node.id, node.data.kind === "step" ? `${node.data.inputs.length}/${node.data.outputs.length}`
      : node.data.kind === "card" ? node.data.paths.map(({ name }) => name).join() : ""]));
    const changed = [...now].filter(([id, rows]) => ports.current.has(id) && ports.current.get(id) !== rows).map(([id]) => id);
    ports.current = now;
    if (changed.length) requestAnimationFrame(() => updateNodeInternals(changed));
  }, [nodes]);

  // Opening the drawer or resizing the window can leave the graph outside the smaller canvas.
  useEffect(() => {
    const element = wrapper.current;
    if (!element) return;
    let last = element.clientHeight;
    const observer = new ResizeObserver(() => {
      // Hidden while the source editor shows: keep the view for the return.
      if (!element.clientHeight) return;
      // React Flow queues a fit requested on an empty canvas and runs it on the first node, so do not ask.
      // The header wrapping to a second row takes about 42px, which is no reason to move the view.
      if (Math.abs(element.clientHeight - last) > 80 && count.current) fit(0);
      last = element.clientHeight;
    });
    observer.observe(element);
    return () => observer.disconnect();
  }, [fitView]);

  useLayoutEffect(() => {
    if (previous.current.nodes !== nodes) {
      // Keep React Flow's gesture state and measured sizes when the content refreshes.
      setNodes((current) => {
        const byId = new Map(current.map((node) => [node.id, node]));
        return nodes.map((node) => ({ ...byId.get(node.id), ...node }) as FlowNode);
      });
    }
    // An empty canvas has nothing to fit at mount; its first item goes where the user puts it.
    if (previous.current.fitVersion !== fitVersion) fitPending.current = previous.current.fitVersion !== -1 || nodes.length > 0;
    previous.current = { nodes, fitVersion };
  }, [nodes, fitVersion, setNodes]);

  // Fit only on request and once the new nodes are measured, so an item dropped at a point stays under the pointer.
  useEffect(() => {
    if (!measured || !fitPending.current) return;
    fitPending.current = false;
    fit(reducedMotion() ? 0 : 150);
  }, [measured, fitVersion, nodes, fitView]);

  // An item selected from the outline, the timeline or a link is brought wholly into view, at a zoom that can be read.
  useEffect(() => {
    const node = selection ? getInternalNode(selection.id) : undefined;
    const box = wrapper.current?.getBoundingClientRect();
    const here = picked.current === selection?.id;
    picked.current = undefined;
    if (!node || !box?.height || here) return;
    const { x, y, zoom } = getViewport();
    const [left, top] = [x + node.internals.positionAbsolute.x * zoom, y + node.internals.positionAbsolute.y * zoom];
    const [right, bottom] = [left + (node.measured.width ?? 0) * zoom, top + (node.measured.height ?? 0) * zoom];
    if (left >= 0 && top >= 0 && right <= box.width && bottom <= box.height) return;
    // The zoom stays unless the item is larger than the canvas at it; it never drops below the readable floor.
    void fitView({ nodes: [{ id: node.id }], minZoom: readable, maxZoom: Math.max(zoom, readable), padding: "12%", duration: reducedMotion() ? 0 : 150 });
  }, [selection?.id]);

  const valid = (sourceHandle: string | null | undefined, target: FlowNode | undefined, targetHandle?: string | null) => {
    const kind = kindOf(target);
    if (!sourceHandle || !kind) return false;
    if (sourceHandle.startsWith("path:")) return kind === "step" && targetHandle === "in:new";
    if (sourceHandle.startsWith("out:")) return kind === "card" || kind === "recipient";
    return kind === "card" || (kind === "step" && targetHandle === "in:new");
  };
  const connectEnd: OnConnectEnd = (event, state) => {
    if (state.isValid || !state.fromNode || !state.fromHandle?.id || state.fromHandle.type !== "source") return;
    const pointer = "changedTouches" in event ? event.changedTouches[0] : event;
    const client = { x: pointer.clientX, y: pointer.clientY };
    const request = { source: state.fromNode.id, sourceHandle: state.fromHandle.id, client, flow: screenToFlowPosition(client) };
    // A wire dropped anywhere on a card counts, not only within reach of its port.
    const under = (wrapper.current?.getRootNode() as Document | ShadowRoot | undefined)?.elementFromPoint(client.x, client.y)?.closest(".react-flow__node");
    const target = nodes.find(({ id }) => id === (under?.getAttribute("data-id") ?? state.toNode?.id));
    if (!target || target.id === request.source) return onLooseWire(request);
    if (valid(request.sourceHandle, target, kindOf(target) === "step" ? "in:new" : "in")) onConnect({ ...request, target: target.id });
    else onLooseWire({ ...request, target: target.id }, reasonFor(request.sourceHandle, kindOf(target)));
  };

  return (
    <SelectContext.Provider value={pick}>
      <div ref={wrapper} className="studio-flow" data-theme="dark"
        onKeyDownCapture={(event) => {
          const target = event.target;
          if (event.defaultPrevented || event.repeat || event.nativeEvent.isComposing || event.altKey || event.ctrlKey ||
              event.metaKey || !(target instanceof Element) || target.closest("input, select, textarea, [contenteditable]") ||
              !target.closest(".react-flow__node, .graph-item-actions")) return;
          const action = actions.find(({ disabled, shortcut }) => !disabled && shortcut.toLowerCase() === event.key.toLowerCase());
          if (!action && event.key !== "Escape") return;
          event.preventDefault();
          event.stopPropagation();
          if (action) action.run();
          else onSelect(null);
        }}
        onDragOver={(event) => {
          if (event.dataTransfer.types.includes(mime)) { event.preventDefault(); event.dataTransfer.dropEffect = "copy"; }
        }}
        onDrop={(event) => {
          const kind = event.dataTransfer.getData(mime) as Primitive;
          if (!kind) return;
          event.preventDefault();
          onDrop(kind, screenToFlowPosition({ x: event.clientX, y: event.clientY }));
        }}>
        <ReactFlow
          defaultNodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          edgeTypes={edgeTypes}
          onNodesChange={(changes) => {
            for (const change of changes) {
              // Moving a node with the arrow keys ends no drag, so its position is kept from here.
              if (change.type === "position" && change.position && !change.dragging) onMove(change.id, change.position);
              if (change.type !== "select" || !change.selected) continue;
              const node = nodes.find(({ id }) => id === change.id);
              if (node && selection?.id !== node.id) pick({ kind: node.data.kind, id: node.id });
            }
          }}
          onNodeClick={(_, node) => pick({ kind: node.data.kind, id: node.id })}
          onNodeDragStop={(_, node) => {
            const before = nodes.find(({ id }) => id === node.id)?.position;
            if (!before || Math.abs(before.x - node.position.x) > 0.5 || Math.abs(before.y - node.position.y) > 0.5) onMove(node.id, node.position);
          }}
          onPaneClick={() => onSelect(null)}
          onConnect={({ source, sourceHandle, target }) => {
            if (sourceHandle) onConnect({ source, sourceHandle, target, client: { x: 0, y: 0 }, flow: { x: 0, y: 0 } });
          }}
          onConnectEnd={connectEnd}
          isValidConnection={({ sourceHandle, target, targetHandle }) => valid(sourceHandle, nodes.find(({ id }) => id === target), targetHandle)}
          // Select on pointer down: inside a shadow root the drag handler swallows the click that would select.
          nodeDragThreshold={0}
          connectOnClick={false}
          minZoom={0.2}
          maxZoom={2}
          deleteKeyCode={null}
          elevateEdgesOnSelect={false}
          ariaLabelConfig={{ "node.a11yDescription.default": nodeHelp, "node.a11yDescription.keyboardDisabled": nodeHelp }}
          proOptions={{ hideAttribution: true }}>
          {selection && actions.length > 0 && <ItemActions id={selection.id} actions={actions} />}
          <FlowControls around={around} />
        </ReactFlow>
      </div>
    </SelectContext.Provider>
  );
}

export function StudioCanvas(props: CanvasProps) {
  return <ReactFlowProvider><Canvas {...props} /></ReactFlowProvider>;
}

export const primitiveMime = mime;
