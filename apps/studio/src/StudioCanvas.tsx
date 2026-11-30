import { useLayoutEffect, useMemo, useRef } from "react";
import {
  BaseEdge,
  EdgeLabelRenderer,
  Handle,
  MarkerType,
  NodeToolbar,
  Panel,
  Position,
  ReactFlow,
  ReactFlowProvider,
  getBezierPath,
  useInternalNode,
  useReactFlow,
  useViewport,
  useViewportStore,
  type Edge,
  type EdgeProps,
  type Node,
  type NodeProps,
  type OnNodesChange,
  type XYPosition,
} from "@xyflow/react";
import { Box, GitMerge, Maximize, Minus, Plus, ShieldAlert, ShieldCheck, Wallet } from "lucide-react";
import { UnilateralExitNodeSchema, type ContractActorNode, type GraphIR } from "@arkade-os/compiler-ir";
import { sourceActorNodeId, type Primitive, type Selection, type SourceActor, type SourceActorRoute } from "./model";

export interface CanvasAction {
  label: string;
  shortcut: string;
  run(): void;
  disabled?: boolean;
}

interface CanvasProps {
  graph: GraphIR;
  sourceActors: readonly SourceActor[];
  sourceRoutes: readonly SourceActorRoute[];
  selection: Selection | null;
  actions: readonly CanvasAction[];
  onSelect: (selection: Selection | null) => void;
  fitOnGrowth?: boolean;
  issueIds: ReadonlySet<string>;
  warningIds: ReadonlySet<string>;
  activeTransition?: string;
  onDropPrimitive: (primitive: Primitive, position?: XYPosition) => void;
  placements: Readonly<Record<string, XYPosition>>;
  onWire: (source: string, target: string) => void;
}

type CardData = {
  kind: Selection["kind"];
  role: string;
  title: string;
  detail?: string;
  fields?: ContractActorNode["state"];
  assets?: string[];
  safeExit?: boolean;
  issue: boolean;
  warning: boolean;
  active: boolean;
  dimmed: boolean;
};

type FlowNode = Node<CardData, "card">;
type PathKind = "transition" | "exit" | "sourceActor";
type FlowEdge = Edge<{
  kind: PathKind;
  selectionId: string;
  dimmed: boolean;
  issue: boolean;
  warning: boolean;
  spread: number;
}, "studioPath">;

const mime = "application/x-arkade-primitive";
const primitives = new Set<Primitive>(["actor", "transition", "exit", "asset", "timelock", "destination"]);
const icons = { actor: Box, sourceActor: Box, transition: GitMerge, exit: ShieldCheck, destination: Wallet };
const sats = new Intl.NumberFormat("en-US", { maximumFractionDigits: 0 });

function words(id: string) {
  return id.replace(/[._-]+/g, " ").replace(/^./, (letter) => letter.toUpperCase());
}

function amount(value: string) {
  return /^\d+$/.test(value) ? sats.format(BigInt(value)) : value || "?";
}

function hasExit(actor: ContractActorNode) {
  return UnilateralExitNodeSchema.safeParse(actor.exit).success &&
    actor.state.some(({ name, type }) => name === actor.exit.key && type === "pubkey");
}

function FlowCard({ data, selected }: NodeProps<FlowNode>) {
  const { kind, role, title, detail, fields, assets, safeExit, issue, warning, active, dimmed } = data;
  const Icon = kind === "exit" && !safeExit ? ShieldAlert : icons[kind];
  const classes = [
    "flow-card", `flow-card--${kind}`, selected && "is-selected", issue && "has-issue", warning && "has-warning",
    active && "is-active", dimmed && "is-dimmed",
  ].filter(Boolean).join(" ");
  return (
    <article className={classes} data-node-kind={kind}>
      {kind !== "exit" && <Handle id="in" type="target" position={Position.Left} className="flow-port" isConnectable={kind !== "sourceActor"} />}
      {(kind === "actor" || kind === "transition" || kind === "sourceActor") &&
        <Handle id="out" type="source" position={Position.Right} className="flow-port" isConnectable={kind !== "sourceActor"} />}
      {kind === "actor" && <Handle id="exit" type="source" position={Position.Bottom} className="flow-port flow-port--exit" isConnectable={false} />}
      {kind === "exit" && <Handle id="exit" type="target" position={Position.Top} className="flow-port flow-port--exit" isConnectable={false} />}
      <header className="flow-card__heading">
        <span className="flow-card__icon"><Icon size={16} aria-hidden /></span>
        <div className="flow-card__heading-text">
          <strong className="flow-card__title">{title}</strong>
          <span className="flow-card__role">{role}</span>
        </div>
        {kind === "actor" && (
          <span className={`flow-card__badge ${safeExit ? "is-safe" : "is-unsafe"}`} title={safeExit ? "Valid CSV exit shape" : "Exit needs attention"}>
            {safeExit ? <ShieldCheck size={13} aria-label="CSV exit configured" /> : <ShieldAlert size={13} aria-label="Exit needs attention" />}
          </span>
        )}
      </header>
      {detail && <div className="flow-card__detail" title={kind === "sourceActor" ? detail : undefined}>{detail}</div>}
      {Boolean(fields?.length) && <div className="flow-card__fields">
        {fields!.slice(0, 3).map(({ name, type }, index) =>
          <span key={`${name}-${index}`} className="flow-card__field" title={`${type} ${name}`}>{name}</span>)}
        {fields!.length > 3 && <span className="flow-card__field">+{fields!.length - 3}</span>}
      </div>}
      {Boolean(assets?.length) && <div className="flow-card__assets">
        {assets!.slice(0, 2).map((asset, index) => <span key={`${asset}-${index}`} className="flow-card__asset">{asset}</span>)}
        {assets!.length > 2 && <span className="flow-card__asset">+{assets!.length - 2}</span>}
      </div>}
    </article>
  );
}

function parallelOutputPath({ sourceX, sourceY, targetX, targetY }: Parameters<typeof getBezierPath>[0], spread: number) {
  const dx = targetX - sourceX;
  const dy = targetY - sourceY;
  const length = Math.hypot(dx, dy);
  const offsetX = length ? -dy / length * spread : 0;
  const offsetY = length ? dx / length * spread : spread;
  // Shifting both controls by 4/3 of the offset places the curve midpoint on its lane.
  const controlX = offsetX * 4 / 3;
  const controlY = offsetY * 4 / 3;
  const bend = Math.max(36, Math.abs(dx) / 2, Math.abs(controlX) + 16);
  const path = `M${sourceX},${sourceY} C${sourceX + bend + controlX},${sourceY + controlY} ${targetX - bend + controlX},${targetY + controlY} ${targetX},${targetY}`;
  return [path, (sourceX + targetX) / 2 + offsetX, (sourceY + targetY) / 2 + offsetY] as const;
}

function StudioPath({ id, data, label, markerEnd, style, selected, ...pathProps }: EdgeProps<FlowEdge>) {
  const [path, labelX, labelY] = data?.spread ? parallelOutputPath(pathProps, data.spread) : getBezierPath(pathProps);
  const isExit = data?.kind === "exit";
  const classes = [
    "flow-edge-label", isExit && "flow-edge-label--exit", data?.kind === "sourceActor" && "flow-edge-label--planned",
    selected && "is-selected", data?.issue && "has-issue",
    data?.warning && "has-warning",
  ].filter(Boolean).join(" ");
  return (
    <>
      <BaseEdge id={id} path={path} markerEnd={markerEnd} style={style} interactionWidth={22} />
      {label && <EdgeLabelRenderer>
        <span className={classes} style={{
          position: "absolute",
          opacity: data?.dimmed ? 0.3 : undefined,
          transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY - (isExit ? 0 : 11)}px)`,
          pointerEvents: "none",
        }}>{label}</span>
      </EdgeLabelRenderer>}
    </>
  );
}

const nodeTypes = { card: FlowCard };
const edgeTypes = { studioPath: StudioPath };

function getFlow({ graph, sourceActors, sourceRoutes, selection, issueIds, warningIds, activeTransition, placements }: CanvasProps) {
  const nodes: FlowNode[] = [];
  const edges: FlowEdge[] = [];
  const sourceIds = new Set(graph.transitions.flatMap(({ inputs }) => inputs.map(({ actor }) => actor)));
  const activeIds = new Set<string>();
  for (const actor of graph.actors) {
    if (activeTransition && actor.exit?.id === activeTransition) {
      activeIds.add(actor.id);
      activeIds.add(actor.exit.id);
    }
  }
  const sinkIds = new Set<string>();
  const actorSlots = new Map<string, { sats: string; assets: { asset: string; amount: string }[] }>();
  const destinationSlots = new Map<string, { sats: string; assets: { asset: string; amount: string }[] }>();
  const focused = activeTransition ?? (selection?.kind === "transition" ? selection.id : undefined);
  for (const edge of graph.transitions) {
    const isActive = activeTransition === edge.id;
    if (isActive) activeIds.add(edge.id);
    for (const input of edge.inputs) {
      if (isActive) activeIds.add(input.actor);
      if (edge.id === focused || !actorSlots.has(input.actor)) actorSlots.set(input.actor, input);
    }
    for (const output of edge.outputs) {
      const { target } = output;
      const id = target.kind === "preserve" ? target.actor : target.id;
      if (isActive) activeIds.add(id);
      if (target.kind === "destination") {
        if (edge.id === focused || !destinationSlots.has(id)) destinationSlots.set(id, output);
      } else {
        sinkIds.add(id);
        if (!actorSlots.has(id) || (edge.id === focused && !edge.inputs.some(({ actor }) => actor === id))) {
          actorSlots.set(id, output);
        }
      }
    }
  }

  function addNode(
    kind: Selection["kind"], id: string, fallback: XYPosition,
    data: Omit<CardData, "kind" | "issue" | "warning" | "active" | "dimmed">,
    parentId?: string,
  ) {
    const position = parentId ? fallback : placements[id] ?? fallback;
    const active = activeIds.has(id);
    nodes.push({
      id,
      type: "card",
      position,
      parentId,
      selected: selection?.kind === kind && selection.id === id,
      ariaLabel: `Graph ${kind === "sourceActor" ? "source actor" : kind} ${data.title}`,
      style: { width: kind === "transition" || kind === "exit" ? 156 : 220 },
      data: {
        ...data, kind, issue: issueIds.has(id), warning: warningIds.has(id) && !issueIds.has(id),
        active, dimmed: Boolean(activeTransition) && !active,
      },
    });
  }

  function addEdge(kind: PathKind, id: string, source: string, target: string, slot: string, option?: string, spread = 0) {
    const selected = selection?.kind === kind && selection.id === id;
    const issue = issueIds.has(id);
    const warning = warningIds.has(id) && !issue;
    const active = activeTransition === id;
    const dimmed = Boolean(activeTransition) && !active;
    const planned = kind === "sourceActor";
    const stroke = planned ? "#A3D5B7" : issue ? "#EB583C" : kind === "exit" || warning ? "#FF8A70" : active || selected ? "#D9D2FF" : "#9987E5";
    edges.push({
      id: `${kind}:${id}:${slot}`,
      source,
      target,
      sourceHandle: kind === "exit" ? "exit" : "out",
      targetHandle: kind === "exit" ? "exit" : "in",
      type: "studioPath",
      label: option,
      selected,
      ariaLabel: planned ? `Planned output ${option}` : kind === "exit" ? `Bitcoin exit ${words(id)}` : `Arkade path ${words(id)} ${option ?? ""}`,
      style: {
        stroke,
        strokeWidth: selected || active ? 2 : 1.5,
        strokeDasharray: planned ? "2 4" : kind === "exit" ? "4 5" : undefined,
        opacity: dimmed ? 0.27 : 1,
      },
      markerEnd: { type: MarkerType.ArrowClosed, color: stroke, width: 15, height: 15 },
      data: { kind, selectionId: id, dimmed, issue, warning, spread },
    });
  }

  let inputCount = 0;
  let outputCount = 0;
  for (const actor of graph.actors) {
    const sink = sinkIds.has(actor.id) && !sourceIds.has(actor.id);
    const row = sink ? outputCount++ : inputCount++;
    const slot = actorSlots.get(actor.id);
    const safeExit = hasExit(actor);
    addNode("actor", actor.id, { x: sink ? 586 : 0, y: row * 218 }, {
      title: actor.name || actor.id,
      role: sink ? "Successor actor" : sourceIds.has(actor.id) ? "Input actor" : "Contract actor",
      detail: slot ? `${amount(slot.sats)} sats` : undefined,
      fields: actor.state,
      assets: actor.assetBindings.map((asset) => {
        const allocation = slot?.assets.find((entry) => entry.asset === asset);
        return `${allocation ? `${amount(allocation.amount)} ` : ""}${words(asset)}`;
      }),
      safeExit,
    });
    if (!actor.exit) continue;
    const { delay } = actor.exit;
    addNode("exit", actor.exit.id, { x: 32, y: 144 }, {
      title: words(actor.exit.id),
      role: "Bitcoin exit",
      detail: delay.kind === "operator" ? "Operator CSV delay" : `${amount(String(delay.seconds))} s CSV`,
      safeExit,
    }, actor.id);
    addEdge("exit", actor.exit.id, actor.id, actor.exit.id, "csv");
  }

  for (const [index, dest] of graph.destinations.entries()) {
    const slot = destinationSlots.get(dest.id);
    addNode("destination", dest.id, { x: 586, y: (outputCount + index) * 218 }, {
      title: words(dest.id),
      role: "Taproot destination",
      detail: slot ? `${amount(slot.sats)} sats` : undefined,
      assets: slot?.assets.map(({ asset, amount: units }) => `${amount(units)} ${words(asset)}`),
    });
  }

  const placedSources = new Set(sourceActors.map(({ id }) => id));
  const sourceRow = (outputCount + graph.destinations.length) * 218;
  for (const [index, actor] of sourceActors.entries()) {
    addNode("sourceActor", sourceActorNodeId(actor.id), { x: 586 + index % 2 * 330, y: sourceRow + Math.floor(index / 2) * 110 }, {
      title: actor.contract,
      role: actor.parametersPending ? "Parameters pending" : "Source actor",
      detail: actor.entry,
    });
  }

  const plans = new Map<string, { source: string; target: string; links: SourceActorRoute[] }>();
  for (const link of sourceRoutes) {
    const { sourceId, route } = link;
    if (!route.actorId || !placedSources.has(sourceId) || !placedSources.has(route.actorId)) continue;
    const source = sourceActorNodeId(sourceId);
    const target = sourceActorNodeId(route.actorId);
    const key = `${source}/${target}`;
    const pair = plans.get(key);
    if (pair) pair.links.push(link);
    else plans.set(key, { source, target, links: [link] });
  }
  for (const { source, target, links } of plans.values()) {
    links.forEach(({ spend, route }, index) => {
      const spread = (index - (links.length - 1) / 2) * 44;
      addEdge("sourceActor", source, source, target, spend, `${spend} · ${amount(route.sats)} sats`, spread);
    });
  }

  for (const [index, edge] of graph.transitions.entries()) {
    addNode("transition", edge.id, { x: 322, y: 102 + index * 140 }, {
      title: edge.name || words(edge.id),
      role: "Arkade spend",
      detail: `${edge.inputs.length} in / ${edge.outputs.length} out`,
    });
    for (const [i, input] of edge.inputs.entries()) {
      if (graph.actors.some(({ id }) => id === input.actor)) {
        addEdge("transition", edge.id, input.actor, edge.id, `in-${i}`, `In ${i}`);
      }
    }
    const recipients = edge.outputs.map(({ target }) => target.kind === "preserve" ? target.actor : target.id);
    const routes = new Map<string, { count: number; index: number }>();
    for (const id of recipients) {
      const route = routes.get(id);
      if (route) route.count++;
      else routes.set(id, { count: 1, index: 0 });
    }
    for (const [i, id] of recipients.entries()) {
      if (nodes.some((node) => node.id === id)) {
        const route = routes.get(id)!;
        const spread = (route.index - (route.count - 1) / 2) * 44;
        route.index++;
        addEdge("transition", edge.id, edge.id, id, `out-${i}`, `Out ${i}`, spread);
      }
    }
  }
  return { nodes, edges };
}

function FlowControls() {
  const { zoomIn, zoomOut, fitView } = useReactFlow();
  const { zoom } = useViewport();
  return (
    <Panel position="bottom-right" className="flow-controls">
      <button type="button" className="flow-control" title="Zoom out" aria-label="Zoom out" onClick={() => void zoomOut({ duration: 130 })}><Minus size={15} /></button>
      <span className="flow-zoom">{Math.round(zoom * 100)}%</span>
      <button type="button" className="flow-control" title="Zoom in" aria-label="Zoom in" onClick={() => void zoomIn({ duration: 130 })}><Plus size={15} /></button>
      <button type="button" className="flow-control" title="Fit graph" aria-label="Fit graph" onClick={() => void fitView({ duration: 150, padding: "8%" })}><Maximize size={15} /></button>
    </Panel>
  );
}

function ItemActions({ id, actions }: { id: string; actions: readonly CanvasAction[] }) {
  const node = useInternalNode(id);
  const { x, y, zoom } = useViewport();
  const width = useViewportStore((viewport) => viewport.width);
  if (!node) return null;

  const { x: left, y: top } = node.internals.positionAbsolute;
  const leftSpace = x + left * zoom;
  const nodeWidth = (node.measured.width ?? 0) * zoom;
  const rightSpace = width - leftSpace - nodeWidth;
  const center = leftSpace + nodeWidth / 2;
  let maxWidth = Math.min(332, Math.max(144, width / 2));
  let align: "start" | "center" | "end" = center < maxWidth / 2 + 8 ? "start" : center > width - maxWidth / 2 - 8 ? "end" : "center";
  let position = Position.Top;
  if (y + top * zoom < 82) {
    const sideWidth = Math.min(220, maxWidth);
    position = Position.Bottom;
    if (Math.max(leftSpace, rightSpace) >= sideWidth + 8) {
      position = rightSpace >= leftSpace ? Position.Right : Position.Left;
      align = "center";
      maxWidth = sideWidth;
    }
  }
  return <NodeToolbar nodeId={id} isVisible offset={8} align={align} position={position}
    style={{ maxWidth }} className="graph-item-actions nodrag nopan" role="group" aria-label="Selected item actions">
    {actions.map(({ label, shortcut, run, disabled }) =>
      <button key={shortcut} type="button" className="button" aria-keyshortcuts={shortcut} disabled={disabled} onClick={run}>
        {label}<kbd aria-hidden="true">{shortcut}</kbd>
      </button>)}
  </NodeToolbar>;
}

function Canvas(props: CanvasProps) {
  const { fitView, screenToFlowPosition, setNodes } = useReactFlow<FlowNode, FlowEdge>();
  const { graph, sourceActors, sourceRoutes, selection, actions, issueIds, warningIds, placements, activeTransition, fitOnGrowth, onSelect, onDropPrimitive, onWire } = props;
  const { nodes, edges } = useMemo(
    () => getFlow(props),
    [graph, sourceActors, sourceRoutes, selection, issueIds, warningIds, placements, activeTransition],
  );
  const previous = useRef({ nodes, placements });

  useLayoutEffect(() => {
    if (previous.current.nodes === nodes) return;
    const grew = nodes.length > previous.current.nodes.length;
    const previousPlacements = previous.current.placements;
    previous.current = { nodes, placements };
    // Keep gesture state in React Flow when refreshing the graph's content.
    setNodes((current) => {
      const byId = new Map(current.map((node) => [node.id, node]));
      return nodes.map((node) => {
        const existing = byId.get(node.id);
        const requested = placements[node.id];
        const parent = node.parentId ? byId.get(node.parentId) : undefined;
        const position = requested && requested !== previousPlacements[node.id]
          ? parent ? { x: requested.x - parent.position.x, y: requested.y - parent.position.y } : requested
          : existing?.parentId === node.parentId ? existing?.position ?? node.position : node.position;
        return { ...existing, ...node, position };
      });
    });
    if (fitOnGrowth && grew) void fitView({ padding: "13%", maxZoom: 1.15 });
  }, [nodes, placements, setNodes, fitOnGrowth, fitView]);

  const onNodesChange: OnNodesChange<FlowNode> = (changes) => {
    for (const change of changes) {
      if (change.type !== "select" || !change.selected) continue;
      const node = nodes.find(({ id }) => id === change.id);
      if (node) onSelect({ kind: node.data.kind, id: node.id });
    }
  };

  return (
    <div
      className="studio-flow"
      data-theme="dark"
      onKeyDownCapture={(event) => {
        const target = event.target;
        if (event.defaultPrevented || event.repeat || event.nativeEvent.isComposing || event.altKey || event.ctrlKey ||
            event.metaKey || !(target instanceof Element) || target.closest("input, select, textarea, [contenteditable]") ||
            !target.closest(".react-flow__node.selected, .react-flow__edge.selected, .graph-item-actions")) return;
        const action = actions.find(({ disabled, shortcut }) => !disabled && shortcut.toLowerCase() === event.key.toLowerCase());
        if (!action && event.key !== "Escape") return;
        event.preventDefault();
        event.stopPropagation();
        if (action) action.run();
        else {
          if (target.closest(".graph-item-actions")) {
            event.currentTarget.querySelector<HTMLElement>(".react-flow__node.selected")?.focus({ preventScroll: true });
          }
          onSelect(null);
        }
      }}
      onDragOver={(event) => {
        if (event.dataTransfer.types.includes(mime)) {
          event.preventDefault();
          event.dataTransfer.dropEffect = "copy";
        }
      }}
      onDrop={(event) => {
        const kind = event.dataTransfer.getData(mime) as Primitive;
        if (primitives.has(kind)) {
          event.preventDefault();
          onDropPrimitive(kind, screenToFlowPosition({ x: event.clientX, y: event.clientY }));
        }
      }}
    >
      {/* Start selection on pointer down before Shadow DOM retargets mouseup. */}
      <ReactFlow
        defaultNodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        edgeTypes={edgeTypes}
        onNodesChange={onNodesChange}
        onNodeClick={(_, node) => onSelect({ kind: node.data.kind, id: node.id })}
        onEdgeClick={(_, edge) => { if (edge.data) onSelect({ kind: edge.data.kind, id: edge.data.selectionId }); }}
        onEdgesChange={(changes) => {
          const selected = [...changes].find((change) => change.type === "select" && change.selected);
          const data = selected?.type === "select" ? edges.find(({ id }) => id === selected.id)?.data : undefined;
          if (data) onSelect({ kind: data.kind, id: data.selectionId });
        }}
        onPaneClick={() => onSelect(null)}
        onConnect={({ source, target }) => onWire(source, target)}
        isValidConnection={({ source, target }) => {
          const from = nodes.find(({ id }) => id === source)?.data.kind;
          const to = nodes.find(({ id }) => id === target)?.data.kind;
          return (from === "actor" && to === "transition") ||
            (from === "transition" && (to === "actor" || to === "destination"));
        }}
        nodeDragThreshold={0}
        connectOnClick={false}
        fitView
        fitViewOptions={{ padding: "8%", maxZoom: 1.15 }}
        minZoom={0.22}
        maxZoom={2}
        deleteKeyCode={null}
        elevateEdgesOnSelect={false}
        ariaLabelConfig={{
          "node.a11yDescription.default": "Press Enter or Space to select. Use the arrow keys to move the selected node or Escape to clear the selection. Shortcut keys are shown in Selected item actions.",
          "edge.a11yDescription.default": "Press Enter or Space to select or Escape to clear the selection. Shortcut keys are shown in Selected item actions.",
        }}
        proOptions={{ hideAttribution: true }}
      >
        {selection && actions.length > 0 && <ItemActions id={selection.id} actions={actions} />}
        <FlowControls />
      </ReactFlow>
    </div>
  );
}

export function StudioCanvas(props: CanvasProps) {
  return <ReactFlowProvider><Canvas {...props} /></ReactFlowProvider>;
}
