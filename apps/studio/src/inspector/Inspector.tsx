import { renewName } from "@arkade-os/compiler-ir";
import type { CanvasAction } from "../Canvas";
import { cardOf, stepTitle } from "../engine/plan.ts";
import { routeOf } from "../engine/routes.ts";
import type { Selection, StudioIssue } from "../model";
import { bindingCount, cardHolding, cardTitle, definitionName, holdingSourceText, holdingText, pathLookup, pathsOf, scopeLabel, targetLabel } from "../view";
import { CardSections, PathSections } from "./CardInspector";
import { Chip, Frame, type InspectorContext } from "./common";
import { FundingSections, RecipientSections, StepSections } from "./StepInspector";

export function Inspector({ context, selection, actions, issues }: {
  context: InspectorContext; selection: Selection | null; actions: readonly CanvasAction[]; issues: readonly StudioIssue[];
}) {
  const { doc, workspace } = context;
  const local = selection ? issues.filter(({ ids }) => ids.includes(selection.id)) : issues.filter(({ ids }) => ids.length === 0);
  if (!selection) {
    return <Frame kind="Nothing selected" title="Transaction graph" actions={actions} issues={local} lines={[
      "Select a contract, a spend path, a transaction step or an output to see what it is and what to do next.",
    ]}>{null}</Frame>;
  }
  const card = selection.kind === "card" || selection.kind === "path" ? cardOf(doc, selection.id) : undefined;
  const step = selection.kind === "step" || selection.kind === "output" ? doc.steps.find(({ id }) => id === selection.id) : undefined;
  if (card && selection.kind === "card") {
    const { set, total } = bindingCount(doc, workspace, card);
    const holding = cardHolding(doc, card);
    return <Frame kind="Contract instance" title={cardTitle(doc, workspace, card)} actions={actions} issues={local} lines={[
      card.definition.kind === "source"
        ? <>An instance of <strong>{definitionName(doc, workspace, card)}</strong>, defined in source <code>{card.definition.entry}</code>. Its paths and rules live in that file.</>
        : <>An instance of <strong>{definitionName(doc, workspace, card)}</strong>, a graph-authored definition. Its paths are defined by the transaction steps that spend it.</>,
      total === 0 ? "No constructor values." : `${set} of ${total} constructor values set${set < total ? `, ${total - set} pending` : ""}.`,
      <>Holds {holding.text} <Chip tone={holding.source === "assumed" ? "pending" : "set"}>{holdingSourceText[holding.source]}</Chip></>,
    ]}><CardSections context={context} card={card} /></Frame>;
  }
  if (card && selection.kind === "path") {
    const row = pathsOf(doc, workspace, card).find(({ name }) => name === selection.path);
    return <Frame kind="Spend path" title={`${cardTitle(doc, workspace, card)}.${selection.path}`} actions={actions} issues={local} lines={[
      <><Chip tone={row?.enforcement === "bitcoin" ? "bitcoin" : "operator"}>
        {row?.missing ? "Not in source" : row?.exit ? "Bitcoin exit" : row?.enforcement === "bitcoin" ? "Bitcoin tapscript" : "Operator-enforced"}</Chip> {card.definition.kind === "source"
        ? row?.missing ? <>No longer declared in <code>{card.definition.entry}</code>.</> : <>Declared in <code>{card.definition.entry}</code>.</> : row?.exit ? "Generated from this contract's Bitcoin exit setting."
          : selection.path === renewName ? "Generated from this contract's Renewal setting." : "Defined by a transaction step on this graph."}</>,
    ]}><PathSections context={context} card={card} name={selection.path} /></Frame>;
  }
  if (step) {
    const focus = selection.kind === "output" && step.outputs[selection.index] ? selection.index : undefined;
    const title = stepTitle(doc, step);
    const scope = <><Chip tone={step.scope === "arkade" || step.scope === "renewal" ? "operator" : "bitcoin"}>{scopeLabel[step.scope]}</Chip> {step.inputs.length} in / {step.outputs.length} out. The inputs are spent together and the outputs are created together.</>;
    const output = focus === undefined ? undefined : step.outputs[focus];
    const route = focus === undefined ? undefined : routeOf(doc, step, focus, pathLookup(doc, workspace, step));
    const event = context.events.find(({ id }) => id === step.id);
    const when = !event ? "" : event.status === "done" ? `Done in the scenario. ${event.detail}`
      : event.status === "ready" ? "Ready in the scenario: nothing it depends on is pending."
        : `Blocked in the scenario. Waiting for ${event.waits[0]?.what ?? "an earlier step"}${event.waits.length > 1 ? `, and ${event.waits.length - 1} more` : ""}. The Timeline shows each clock.`;
    return <Frame kind={output ? "Transaction output" : "Transaction step"} title={output ? `Output ${focus} of ${title}` : title} actions={actions} issues={local} lines={output && route ? [
      <>{output.target ? <>Goes to <strong>{targetLabel(doc, workspace, output.target)}</strong></> : "No recipient chosen"} <Chip tone={route.status}>{route.status}</Chip> with {holdingText(doc, output)}.</>,
      <>One output of <button type="button" className="link" onClick={() => context.select({ kind: "step", id: step.id })}>{title}</button>. {scope}</>,
      ...(when ? [when] : []),
    ] : [scope, ...(when ? [when] : [])]}><StepSections key={`${step.id}:${focus}`} context={context} step={step} focus={focus} /></Frame>;
  }
  const funding = doc.funding.find(({ id }) => id === selection.id);
  if (funding) {
    return <Frame kind="Funding input" title={funding.label} actions={actions} issues={local} lines={[
      <>Value from outside the modeled graph: {funding.kind === "bitcoin" ? "a mock Bitcoin UTXO" : "an existing Arkade virtual output"}, {funding.origin !== "snapshot" ? "saved fixture"
        : `observed snapshot${funding.state ? `, reported as ${funding.state === "unrolled" ? "unrolled onto Bitcoin" : funding.state}` : ""}`}.</>,
      holdingText(doc, funding),
    ]}><FundingSections key={funding.id} context={context} funding={funding} /></Frame>;
  }
  const recipient = doc.recipients.find(({ id }) => id === selection.id);
  if (recipient) {
    return <Frame kind="Recipient" title={recipient.label} actions={actions} issues={local} lines={["An external Taproot output key. Value sent here leaves the modeled graph."]}>
      <RecipientSections context={context} recipient={recipient} /></Frame>;
  }
  return <Frame kind="Missing item" title="No longer on the graph" actions={[]} issues={[]} lines={["Select another item."]}>{null}</Frame>;
}
