import { X } from "lucide-react";
import { isGraphStep, type StudioDoc } from "./engine/plan.ts";

interface Props {
  doc: StudioDoc;
  ready: boolean;
  onAddContract(): void;
  onSpend(cardId: string): void;
  onRoute(stepId: string, index: number, graph: boolean): void;
  onSimulate(stepId: string): void;
  onClose(): void;
}

/** A first-use guide that acts on the real canvas. Each step reads the graph, so it follows what the user did. */
export function Guide({ doc, ready, onAddContract, onSpend, onRoute, onSimulate, onClose }: Props) {
  const open = doc.steps.flatMap((step) => step.outputs.flatMap(({ target }, index) => (target ? [] : [{ step, index }])))[0];
  const last = doc.steps.at(-1);
  const next = last?.outputs.find(({ target }) => target?.kind === "card")?.target;
  let progress = 1;
  let title = "Place a contract";
  let text = "A contract card is one output locked by a contract. Start with a contract authored on the graph.";
  let actions = <button className="button primary" type="button" onClick={onAddContract}>Place a contract</button>;
  if (doc.cards.length && !doc.steps.length) {
    progress = 2;
    title = "Choose how it is spent";
    text = "A spend path authorizes spending the contract. A graph-authored contract gets its path from the transaction step you add.";
    actions = <button className="button primary" type="button" onClick={() => onSpend(doc.cards[0].id)}>Add a spend</button>;
  } else if (open) {
    progress = doc.steps.length > 1 ? 3 : 2;
    title = `Route output ${open.index} of ${open.step.name}`;
    text = "Every output needs a destination. Send this one to a new contract, so the next step can spend it.";
    actions = <button className="button primary" type="button" onClick={() => onRoute(open.step.id, open.index, isGraphStep(doc, open.step))}>Send it to a new contract</button>;
  } else if (doc.steps.length === 1 && next) {
    progress = 3;
    title = "Spend the new output";
    text = `Output 0 of ${last!.name} now feeds another contract. Spend that contract to make a chain of two steps.`;
    actions = <button className="button primary" type="button" onClick={() => onSpend(next.id)}>Add the second spend</button>;
  } else if (doc.steps.length) {
    progress = 4;
    const chain = doc.steps.length > 1;
    title = chain ? "Simulate both steps" : `Simulate ${last!.name}`;
    text = `${chain ? "" : "Its outputs go to recipient keys, so the chain ends here. To continue it, send an output to a contract. "}Each simulation runs the compiled contract on a mock transaction and lists every check.`;
    actions = <>
      {doc.steps.slice(0, 2).map((step) => <button className="button" type="button" key={step.id} disabled={!ready} onClick={() => onSimulate(step.id)}>Simulate {step.name}</button>)}
      <button className="button primary" type="button" onClick={onClose}>Finish</button>
    </>;
  }
  return <section className="guide" aria-label="First chain guide">
    <div aria-live="polite">
      <p className="guide-progress">Build your first chain · step {progress} of 4</p>
      <h2>{title}</h2>
      <p>{text}</p>
    </div>
    <div className="next-actions">{actions}<button className="button" type="button" onClick={onClose}>Skip</button></div>
    <button className="icon-button" type="button" aria-label="Close guide" title="Close guide" onClick={onClose}><X size={16} aria-hidden="true" /></button>
  </section>;
}
