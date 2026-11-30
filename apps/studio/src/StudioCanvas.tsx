import { useLayoutEffect, useMemo, useRef } from "react";
import {
  BaseEdge,
  EdgeLabelRenderer,
  Handle,
  MarkerType,
  Panel,
  Position,
  ReactFlow,
  ReactFlowProvider,
  getBezierPath,
  useReactFlow,
  useViewport,
  type Edge,
  type EdgeProps,
  type Node,
  type NodeProps,
  type OnNodesChange,
  type XYPosition,
} from "@xyflow/react";
import { Box, GitMerge, Maximize, Minus, Plus, ShieldAlert, ShieldCheck, Wallet } from "lucide-react";
import type { ContractActorNode, GraphIR } from "@arkade-os/compiler-ir";
import type { Primitive, Selection } from "./model";

interface CanvasProps {
  graph: GraphIR;
  selection: Selection | null;
  onSelect: (selection: Selection | null) => void;
  issueIds: ReadonlySet<string>;
  warningIds: ReadonlySet<string>;
  embedded?: boolean;
  activeTransition?: string;
  onDropPrimitive: (primitive: Primitive, position?: XYPosition) => void;
  placements: Readonly<Record<string, XYPosition>>;
  onWire?: (source: string, target: string) => void;
}

type CardData = Record<string, unknown> & {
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
type FlowEdge = Edge<{
  kind: "transition" | "exit";
  selectionId: string;
  active: boolean;
  dimmed: boolean;
  issue: boolean;
  warning: boolean;
}, "studioPath">;

const mime = "application/x-arkade-primitive";
const primitives = new Set<Primitive>(["actor", "transition", "exit", "asset", "timelock", "destination"]);
const icons = { actor: Box, transition: GitMerge, exit: ShieldCheck, destination: Wallet };
const sats = new Intl.NumberFormat("en-US", { maximumFractionDigits: 0 });

function words(id: string) {
  return id.replace(/[._-]+/g, " ").replace(/^./, (letter) => letter.toUpperCase());
}

function amount(value: string) {
  return /^\d+$/.test(value) ? sats.format(BigInt(value)) : value || "?";
}

function hasExit(actor: ContractActorNode) {
  const exit = actor.exit;
  return Boolean(exit && actor.state.some(({ name, type }) => name === exit.key && type === "pubkey") &&
    (exit.delay.kind === "operator" ||
      (exit.delay.seconds >= 512 && exit.delay.seconds <= 33_553_920 && exit.delay.seconds % 512 === 0)));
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
      {kind !== "exit" && <Handle id="in" type="target" position={Position.Left} className="flow-port" />}
      {(kind === "actor" || kind === "transition") &&
        <Handle id="out" type="source" position={Position.Right} className="flow-port" />}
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
      {detail && <div className="flow-card__detail">{detail}</div>}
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

function StudioPath({ id, data, label, markerEnd, style, selected, ...pathProps }: EdgeProps<FlowEdge>) {
  const [path, labelX, labelY] = getBezierPath(pathProps);
  const isExit = data?.kind === "exit";
  const classes = [
    "flow-edge-label", isExit && "flow-edge-label--exit", selected && "is-selected", data?.issue && "has-issue",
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

function getFlow({ graph, selection, issueIds, warningIds, activeTransition, placements }: CanvasProps) {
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
      ariaLabel: `Graph ${kind} ${data.title}`,
      style: { width: kind === "actor" || kind === "destination" ? 220 : 156 },
      data: {
        ...data, kind, issue: issueIds.has(id), warning: warningIds.has(id) && !issueIds.has(id),
        active, dimmed: Boolean(activeTransition) && !active,
      } as CardData,
    });
  }

  function addEdge(kind: "transition" | "exit", id: string, source: string, target: string, slot: string, option?: string) {
    const selected = selection?.kind === kind && selection.id === id;
    const issue = issueIds.has(id);
    const warning = warningIds.has(id) && !issue;
    const active = activeTransition === id;
    const dimmed = Boolean(activeTransition) && !active;
    const stroke = issue ? "#EB583C" : kind === "exit" || warning ? "#FF8A70" : active || selected ? "#D9D2FF" : "#9987E5";
    edges.push({
      id: `${kind}:${id}:${slot}`,
      source,
      target,
      sourceHandle: kind === "exit" ? "exit" : "out",
      targetHandle: kind === "exit" ? "exit" : "in",
      type: "studioPath",
      label: option,
      selected,
      ariaLabel: kind === "exit" ? `Bitcoin exit ${words(id)}` : `Arkade path ${words(id)} ${option ?? ""}`,
      style: {
        stroke,
        strokeWidth: selected || active ? 2 : 1.5,
        strokeDasharray: kind === "exit" ? "4 5" : undefined,
        opacity: dimmed ? 0.27 : 1,
      },
      markerEnd: { type: MarkerType.ArrowClosed, color: stroke, width: 15, height: 15 },
      data: { kind, selectionId: id, active, dimmed, issue, warning },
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

  for (const [index, edge] of graph.transitions.entries()) {
    addNode("transition", edge.id, { x: 322, y: 102 + index * 140 }, {
      title: words(edge.id),
      role: "Arkade spend",
      detail: `${edge.inputs.length} in / ${edge.outputs.length} out`,
    });
    for (const [i, input] of edge.inputs.entries()) {
      if (graph.actors.some(({ id }) => id === input.actor)) {
        addEdge("transition", edge.id, input.actor, edge.id, `in-${i}`, `In ${i}`);
      }
    }
    for (const [i, { target }] of edge.outputs.entries()) {
      const id = target.kind === "preserve" ? target.actor : target.id;
      if (nodes.some((node) => node.id === id)) {
        addEdge("transition", edge.id, edge.id, id, `out-${i}`, `Out ${i}`);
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

function Canvas(props: CanvasProps) {
  const { screenToFlowPosition, setNodes } = useReactFlow<FlowNode, FlowEdge>();
  const { graph, selection, issueIds, warningIds, placements, activeTransition, embedded, onSelect, onDropPrimitive, onWire } = props;
  const { nodes, edges } = useMemo(
    () => getFlow(props),
    [graph, selection, issueIds, warningIds, placements, activeTransition],
  );
  const previous = useRef({ nodes, placements });

  useLayoutEffect(() => {
    if (previous.current.nodes === nodes) return;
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
  }, [nodes, placements, setNodes]);

  const onNodesChange: OnNodesChange<FlowNode> = (changes) => {
    for (const change of changes) {
      if (change.type !== "select" || !change.selected) continue;
      const node = nodes.find(({ id }) => id === change.id);
      if (node) onSelect({ kind: node.data.kind, id: node.id });
    }
  };

  // Shadow DOM retargets mouseup outside React Flow, so select on pointer down in the Playground.
  const nodeDragThreshold = embedded ? 0 : 1;

  return (
    <div
      className="studio-flow"
      data-theme="dark"
      style={{ width: "100%", height: "100%", minHeight: 320 }}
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
        onConnect={({ source, target }) => onWire?.(source, target)}
        isValidConnection={({ source, target }) => {
          const from = nodes.find(({ id }) => id === source)?.data.kind;
          const to = nodes.find(({ id }) => id === target)?.data.kind;
          return (from === "actor" && to === "transition") ||
            (from === "transition" && (to === "actor" || to === "destination"));
        }}
        nodesConnectable={Boolean(onWire)}
        nodeDragThreshold={nodeDragThreshold}
        connectOnClick={false}
        fitView
        fitViewOptions={{ padding: "8%", maxZoom: 1.15 }}
        minZoom={0.22}
        maxZoom={2}
        deleteKeyCode={null}
        elevateEdgesOnSelect={false}
        proOptions={{ hideAttribution: true }}
      >
        <FlowControls />
      </ReactFlow>
    </div>
  );
}

export function StudioCanvas(props: CanvasProps) {
  return <ReactFlowProvider><Canvas {...props} /></ReactFlowProvider>;
}
