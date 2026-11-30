import { X } from "lucide-react";
import type { ReactNode } from "react";
import type { GraphIR, TransitionEdge } from "@arkade-os/compiler-ir";
import type { Selection } from "./model";

interface Props {
  stage: "intro" | "active";
  graph: GraphIR;
  ready: boolean;
  onStart(): void;
  onClose(): void;
  onAdd(kind: "actor" | "transition", actorId?: string): void;
  onSelect(selection: Selection): void;
  onSimulate(id: string): void;
}

interface Step {
  number?: number;
  title: string;
  description: ReactNode;
  actions: ReactNode;
}

function routesTo(spend: TransitionEdge, recipient: string) {
  const output = spend.outputs[0]?.target;
  return output?.kind === "actor" && output.id === recipient;
}

function getStep({ stage, graph, ready, onStart, onClose, onAdd, onSelect, onSimulate }: Props): Step {
  const action = (label: string, click: () => void) =>
    <button className="button primary" type="button" onClick={click}>{label}</button>;
  if (stage === "intro") return {
    title: "Build a contract chain",
    description: <>
      <p>Build two spends in Studio. The output of the first spend becomes the input of the second.</p>
      <p>Starting the walkthrough replaces your current graph draft.</p>
    </>,
    actions: action("Replace draft and start", onStart),
  };

  const [first, second, third] = graph.actors;
  const spendFrom = (actor: string) => graph.transitions.find(({ inputs }) => inputs.length === 1 && inputs[0].actor === actor);
  const firstSpend = spendFrom(first.id);
  if (!firstSpend) return {
    number: 1,
    title: `Add a spend from ${first.name || first.id}`,
    description: <p>Build a chain of two spends. The starter contract has an <code>owner</code> key and a timed Bitcoin exit.</p>,
    actions: action("Add first spend", () => onAdd("transition", first.id)),
  };
  if (!second) return {
    number: 2,
    title: "Add a second contract",
    description: <p>The first spend returns funds to its input contract by default. Add another contract to receive the output.</p>,
    actions: action("Add next contract", () => onAdd("actor")),
  };

  function routingStep(number: number, ordinal: string, spend: TransitionEdge, recipient: string): Step {
    return {
      number,
      title: `Route the ${ordinal} spend to ${recipient}`,
      description: <p>In the inspector, set <strong>Output 0 routing</strong> to <strong>New contract state</strong>.
        Under <strong>Output 0 recipient</strong>, choose <strong>{recipient}</strong>. Keep the default amounts and owner mapping for this example.</p>,
      actions: action(`Select ${ordinal} spend`, () => onSelect({ kind: "transition", id: spend.id })),
    };
  }

  if (!routesTo(firstSpend, second.id)) return routingStep(3, "first", firstSpend, second.name || second.id);

  const secondSpend = spendFrom(second.id);
  if (!secondSpend) return {
    number: 4,
    title: `Spend the new output from ${second.name || second.id}`,
    description: <p>Use the second contract as the input of another spend. This spend has its own witness and output.</p>,
    actions: action("Add second spend", () => onAdd("transition", second.id)),
  };
  if (!third) return {
    number: 5,
    title: "Add the final contract",
    description: <p>This contract will receive the second spend’s output.</p>,
    actions: action("Add next contract", () => onAdd("actor")),
  };
  if (!routesTo(secondSpend, third.id)) return routingStep(6, "second", secondSpend, third.name || third.id);

  return {
    number: 7,
    title: "Simulate both spends",
    description: <>
      <p>After the graph compiles, open each simulation and click <strong>Run simulation</strong> to check that spend with mock data.</p>
      <p>Use <strong>Open in source editor</strong> to see the generated <code>.ark</code> files.</p>
    </>,
    actions: <>
      <button className="button" type="button" disabled={!ready} onClick={() => onSimulate(firstSpend.id)}>Simulate first spend</button>
      <button className="button" type="button" disabled={!ready} onClick={() => onSimulate(secondSpend.id)}>Simulate second spend</button>
      {action("Finish walkthrough", onClose)}
    </>,
  };
}

export function ChainWalkthrough(props: Props) {
  const { number, title, description, actions } = getStep(props);
  return <section className="chain-walkthrough" aria-label="Contract chain walkthrough">
    <div aria-live="polite">
      {number && <p className="walkthrough-progress">Step {number} of 7</p>}
      <h2>{title}</h2>
      {description}
    </div>
    <button className="icon-button" type="button" aria-label="Close walkthrough" title="Close walkthrough" onClick={props.onClose}>
      <X size={17} aria-hidden="true" />
    </button>
    <div className="walkthrough-actions">{actions}</div>
  </section>;
}
