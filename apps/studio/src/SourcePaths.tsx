import { Controls, Position, ReactFlow, type Edge, type EdgeChange, type Node, type NodeChange } from "@xyflow/react";
import type { CompilerArtifact } from "@arkade-os/compiler";
import type { SourceActor, SourceOutputRoute } from "./model";

interface Props {
  artifact?: CompilerArtifact;
  selection: string | null;
  routes: Readonly<Record<string, SourceOutputRoute>>;
  actors?: readonly SourceActor[];
  activeActor?: SourceActor;
  onSelect(name: string | null): void;
  onOpenEntry(entry: string, actorId?: string): void;
}

export function SourcePaths({ artifact, selection, routes, actors = [], activeActor, onSelect, onOpenEntry }: Props) {
  function selectPath(id: string) {
    if (id === "contract") onSelect(null);
    else if (id.startsWith("path:")) onSelect(id.slice(5));
  }
  function selectChanges(changes: Iterable<NodeChange | EdgeChange>) {
    for (const change of changes) if (change.type === "select" && change.selected) selectPath(change.id);
  }
  const groups = artifact?.functions ?? [];
  const nameCounts = new Map<string, number>();
  const actorNames = new Map(actors.map((actor) => {
    const name = actor.id === activeActor?.id && artifact ? artifact.contractName : actor.contract;
    const count = (nameCounts.get(name) ?? 0) + 1;
    nameCounts.set(name, count);
    return [actor.id, count === 1 ? name : `${name} (${count})`];
  }));
  const activeName = activeActor ? actorNames.get(activeActor.id) ?? artifact?.contractName ?? activeActor.contract : artifact?.contractName;
  const activeRole = activeActor?.parametersPending ? "Parameters pending" : activeActor ? "Configured actor" : "Contract";
  const otherActors = new Map(actors.filter(({ id }) => id !== activeActor?.id).map((actor) => [actor.id, actor]));
  const nodes: Node[] = [];
  if (activeName) nodes.push({
    id: "contract",
    type: "input",
    ariaLabel: `Contract ${activeName}`,
    className: "source-contract-node",
    sourcePosition: Position.Right,
    position: { x: 0, y: Math.max(0, groups.length - 1) * 48 },
    selected: selection === null,
    data: { label: <><strong>{activeName}</strong><span>{activeRole}</span></> },
  });
  const edges: Edge[] = [];
  const actorRows = new Map<string, number>();
  const occupiedRows = new Set<number>();
  for (const [index, group] of groups.entries()) {
    const id = `path:${group.name}`;
    const kind = group.arkade ? "source-arkade" : "source-bitcoin";
    const route = group.arkade && Object.hasOwn(routes, group.name) ? routes[group.name] : undefined;
    nodes.push({
      id,
      type: route ? "default" : "output",
      ariaLabel: `Spend path ${group.name}`,
      className: kind,
      sourcePosition: Position.Right,
      targetPosition: Position.Left,
      position: { x: 270, y: index * 96 },
      selected: selection === group.name,
      data: { label: <><strong>{group.name}</strong><span>{group.arkade ? "Operator-enforced Arkade spend" : "Bitcoin tapscript"}</span></> },
    });
    edges.push({ id, source: "contract", target: id, className: kind, ariaLabel: `Inspect ${group.name}`, selected: selection === group.name });
    if (route) {
      const output = `output:${group.name}`;
      const target = route.actorId ? otherActors.get(route.actorId) : undefined;
      if (target) {
        if (!actorRows.has(target.id)) {
          actorRows.set(target.id, index);
          occupiedRows.add(index);
        }
        edges.push({ id: output, source: id, target: `actor:${target.id}`, className: "source-route", selectable: false,
          focusable: false, label: `${route.sats} sats` });
        continue;
      }
      occupiedRows.add(index);
      nodes.push({
        id: output,
        type: "output",
        className: "source-route",
        targetPosition: Position.Left,
        position: { x: 540, y: index * 96 },
        selectable: false,
        focusable: false,
        data: { label: <button type="button" className="source-node-open nopan" aria-label={`Planned output to ${route.contract}`} onClick={(event) => {
          event.stopPropagation();
          onOpenEntry(route.entry, route.actorId);
        }}>
          <strong>{route.contract}</strong><span>Planned output · {route.sats} sats</span>
        </button> },
      });
      edges.push({ id: output, source: id, target: output, className: "source-route", selectable: false, focusable: false });
    }
  }
  let nextRow = 0;
  for (const actor of otherActors.values()) {
    const plannedRow = actorRows.get(actor.id);
    while (occupiedRows.has(nextRow)) nextRow++;
    const row = plannedRow ?? nextRow++;
    const name = actorNames.get(actor.id) ?? actor.contract;
    nodes.push({
      id: `actor:${actor.id}`,
      type: "output",
      className: "source-instance",
      targetPosition: Position.Left,
      position: { x: activeName ? 540 : 0, y: row * 96 },
      selectable: false,
      focusable: false,
      data: { label: <button type="button" className="source-node-open nopan" aria-label={`Open actor ${name}`} onClick={(event) => {
        event.stopPropagation();
        onOpenEntry(actor.entry, actor.id);
      }}>
        <strong>{name}</strong><span title={actor.entry}>{actor.parametersPending ? "Parameters pending" : actor.entry}</span>
      </button> },
    });
  }

  return <div className="source-canvas" role="group" aria-label="Contract spend paths">
    <ReactFlow
      key={JSON.stringify([nodes.map(({ id }) => id), edges.map(({ id, target }) => [id, target])])}
      nodes={nodes}
      edges={edges}
      nodesDraggable={false}
      nodesConnectable={false}
      deleteKeyCode={null}
      onNodeClick={(_, node) => selectPath(node.id)}
      onEdgeClick={(_, edge) => selectPath(edge.target)}
      onNodesChange={selectChanges}
      onEdgesChange={selectChanges}
      onPaneClick={() => onSelect(null)}
      fitView
      fitViewOptions={{ padding: "8%", maxZoom: 1.15 }}
      minZoom={0.2}
      proOptions={{ hideAttribution: true }}
    >
      <Controls showInteractive={false} />
    </ReactFlow>
  </div>;
}
