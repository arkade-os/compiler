import { useId, useMemo, useRef, useState } from "react";
import type { StateField, Value as GraphValue } from "@arkade-os/compiler-ir";
import { ChevronRight } from "lucide-react";
import {
  batchFlows, cardOf, clearHashlock, defaultArguments, defaultGuard, definesPath, expiryOf, finalizationNote, inputHolding, isGraphStep, onchainStep, pathSources, producerOf, removeInput, rootOf, setFundingKind,
  stamp, stepTitle, unused,
  type FundingInput, type GraphDefinition, type Guard, type Recipient, type Step, type StepOutput, type StudioDoc,
} from "../engine/plan.ts";
import { assetFlows } from "../engine/assets.ts";
import { carriesPackets, pathName, routeOf } from "../engine/routes.ts";
import { simulateStep } from "../engine/simulate.ts";
import { readSnapshot, reported } from "../engine/snapshot.ts";
import { sats } from "../values";
import { bindingCount, cardTitle, graphDefinition, holdingText, inputLabel, pathLookup, pathsOf, targetLabel } from "../view";
import { Add, Allocations, Chip, Field, NumberField, Pick, refocus, Remove, Section, type InspectorContext } from "./common";
import { AssetOperations, Extensions } from "./StepExtras";

const stepOf = (draft: StudioDoc, id: string) => draft.steps.find((step) => step.id === id)!;

export function stepBalance(doc: StudioDoc, step: Step) {
  const total = (values: readonly { sats: string }[]) => values.reduce((sum, { sats: amount }) => sum + BigInt(/^\d+$/.test(amount) ? amount : "0"), 0n);
  const satsIn = total(step.inputs.map((input) => inputHolding(doc, input)));
  const satsOut = total(step.outputs);
  return { satsIn, satsOut, fee: satsIn - satsOut };
}

function Balance({ doc, step }: { doc: StudioDoc; step: Step }) {
  const { satsIn, satsOut, fee } = stepBalance(doc, step);
  const offchain = step.scope === "arkade" && !onchainStep(doc, step);
  const ok = offchain ? fee === 0n : fee >= 0n;
  const amount = (keep: (output: StepOutput) => boolean) => step.outputs.filter(keep).reduce((total, { sats: value }) => total + BigInt(/^\d+$/.test(value) ? value : "0"), 0n);
  const sum = (keep: (output: StepOutput) => boolean) => sats(String(amount(keep)));
  const open = ({ target, change }: StepOutput) => !target && !change;
  return <output className="spend-balance" data-status={ok ? "balanced" : "invalid"} aria-label="Satoshi balance">
    <span>{sats(String(satsIn))} sats in · {sats(String(satsOut))} sats out</span>
    <span>Carried forward to contracts {sum(({ target, change }) => target?.kind === "card" && !change)} · paid to recipients {sum(({ target, change }) => target?.kind === "recipient" && !change)} · returned as change {sum(({ change }) => Boolean(change))}{amount(open) > 0n ? ` · in outputs with no planned recipient ${sum(open)}` : ""} · fee {sats(String(fee > 0n && !offchain ? fee : 0n))}</span>
    <strong>{fee === 0n ? "Balanced" : fee < 0n ? `Outputs exceed inputs by ${sats(String(-fee))} sats`
      : offchain ? `${sats(String(fee))} sats unassigned. Studio assumes an offchain step pays no fee.` : `${step.scope === "batch" ? "Batch" : "Miner"} fee ${sats(String(fee))} sats`}</strong>
  </output>;
}

function GuardEditor({ context: { update }, step, index, definition, peers }: {
  context: InspectorContext; step: Step; index: number; definition: GraphDefinition; peers: GraphDefinition[];
}) {
  const guard = step.inputs[index].guard ?? defaultGuard(definition);
  const label = `Input ${index}`;
  const { state } = definition;
  const edit = (change: (target: Guard, draft: StudioDoc) => void) => update((draft) => {
    const input = stepOf(draft, step.id).inputs[index];
    input.guard ??= defaultGuard(definition);
    change(input.guard, draft);
  });
  const witnessNames = (type?: string) => guard.witness.filter((item) => !type || item.type === type).map(({ name }) => name);
  const fresh = (prefix: string) => unused(prefix, [...state, ...guard.witness].map(({ name }) => name));
  const referenced = (name: string) => name === guard.authorization.signature || name === guard.hashlock?.preimage ||
    Boolean(guard.equals?.some((equality) => equality.witness === name));
  return <details className="inspector-subsection">
    <summary>Authorization and guards</summary>
    <p className="muted">The generated path checks these before it accepts the spend.</p>
    <div className="field-row">
      <Pick label={`${label} signing key`} value={guard.authorization.key} values={state.filter(({ type }) => type === "pubkey").map(({ name }) => name)}
        onChange={(key) => edit((target) => { target.authorization.key = key; })} />
      <Pick label={`${label} signature witness`} value={guard.authorization.signature} values={witnessNames("signature")}
        onChange={(signature) => edit((target) => { target.authorization.signature = signature; })} />
    </div>
    <Pick label={`${label} hashlock`} value={guard.hashlock ? "sha256" : "none"} values={[{ value: "none", label: "None" }, { value: "sha256", label: "SHA-256" }]}
      onChange={(mode) => (mode === "none" ? update((draft) => clearHashlock(draft, stepOf(draft, step.id).inputs[index])) : edit((target, draft) => {
        const digest = state.find(({ type }) => type === "bytes32")?.name ?? fresh("digest");
        const preimage = witnessNames("bytes")[0] ?? fresh("preimage");
        const owner = draft.definitions.find(({ id }) => id === definition.id)!;
        if (!owner.state.some(({ name }) => name === digest)) owner.state.push({ name: digest, type: "bytes32" });
        if (!target.witness.some(({ name }) => name === preimage)) target.witness.push({ name: preimage, type: "bytes" });
        target.hashlock = { digest, preimage };
      }))} />
    {guard.witness.map(({ name, type }, i) => <div className="field-row" key={i}>
      <Field label={`${label} witness ${i + 1} name`} value={name} onChange={(next) => edit((target) => {
        const rename = (current: string) => (current === name ? next : current);
        target.witness[i].name = next;
        target.authorization.signature = rename(target.authorization.signature);
        if (target.hashlock) target.hashlock.preimage = rename(target.hashlock.preimage);
        for (const equality of target.equals ?? []) equality.witness = rename(equality.witness);
      })} />
      <Field label={`${label} witness ${i + 1} type`} value={type} onChange={(next) => edit((target) => { target.witness[i].type = next; })} />
      <Remove label={`Remove ${label.toLowerCase()} witness ${i + 1}`} disabled={referenced(name)} onClick={() => edit((target) => { target.witness.splice(i, 1); })} />
    </div>)}
    {(guard.equals ?? []).map((equality, i) => <div className="field-row" key={i}>
      <Pick label={`${label} equality ${i + 1} field`} value={equality.state} values={state.map(({ name }) => name)}
        onChange={(value) => edit((target) => { target.equals![i].state = value; })} />
      <Pick label={`${label} equality ${i + 1} witness`} value={equality.witness} values={witnessNames()}
        onChange={(value) => edit((target) => { target.equals![i].witness = value; })} />
      <Remove label={`Remove ${label.toLowerCase()} equality ${i + 1}`} onClick={() => edit((target) => { target.equals!.splice(i, 1); })} />
    </div>)}
    <Add disabled={!state.length} onClick={() => edit((target) => {
      const field = state.find((item) => item.type === "int") ?? state[0];
      const witness = witnessNames(field.type)[0] ?? fresh("value");
      (target.equals ??= []).push({ state: field.name, witness });
      if (!target.witness.some(({ name }) => name === witness)) target.witness.push({ name: witness, type: field.type });
    })}>Add equality guard</Add>
    {step.inputs.length > 1 && <>
      <Pick label={`${label} peer identity`} value={guard.peer?.kind ?? "none"}
        values={[{ value: "none", label: "None" }, { value: "asset", label: "Asset credential" }, { value: "contract", label: "Exact contract script" }]}
        onChange={(kind) => edit((target, draft) => {
          const held = inputHolding(draft, stepOf(draft, step.id).inputs[index]).assets;
          if (kind === "asset") target.peer = { kind, asset: held[0]?.asset ?? "" };
          else if (kind === "contract") target.peer = { kind, arguments: defaultArguments(definition, peers) };
          else delete target.peer;
        })} />
      <p className="muted">Every other input checks this identity, so the inputs can only be spent together.</p>
    </>}
  </details>;
}

function Arguments({ label, target, sources, values, onChange }: {
  label: string; target: GraphDefinition; sources: GraphDefinition[]; values: GraphValue[]; onChange(values: GraphValue[]): void;
}) {
  const shared = (field: StateField) => sources.length > 0 && sources.every((source) =>
    source.state.some((entry) => entry.name === field.name && entry.type === field.type));
  return <>
    <p className="muted">Each constructor field of the successor comes from a field the spent contracts share, or from a literal.</p>
    {target.state.map((field, index) => {
      const value = values[index] ?? { kind: "literal", value: "" };
      const references = (sources[0]?.state ?? []).filter((entry) => entry.type === field.type && shared(entry)).map(({ name }) => name);
      const edit = (next: GraphValue) => onChange(target.state.map((_, i) => (i === index ? next : values[i] ?? { kind: "literal", value: "" })));
      return <div className="field-row" key={index}>
        <Pick label={`${label} ${field.name} source`} value={value.kind}
          values={[{ value: "state", label: "From spent contract" }, { value: "literal", label: "Literal" }]}
          onChange={(kind) => edit(kind === "state" ? { kind: "state", field: references[0] ?? "" } : { kind: "literal", value: field.type === "bool" ? false : "" })} />
        {value.kind === "state"
          ? <Pick label={`${label} ${field.name} field`} value={value.field} values={references} onChange={(name) => edit({ kind: "state", field: name })} />
          : field.type === "bool"
            ? <Pick label={`${label} ${field.name} value (bool)`} value={String(value.value === true)} values={["false", "true"]} onChange={(text) => edit({ kind: "literal", value: text === "true" })} />
            : <Field label={`${label} ${field.name} value (${field.type})`} value={String(value.value)} onChange={(text) => edit({ kind: "literal", value: text })} />}
      </div>;
    })}
  </>;
}

function OutputEditor({ context, step, index, open }: { context: InspectorContext; step: Step; index: number; open: boolean }) {
  const { doc, workspace, update, revealSource } = context;
  const output = step.outputs[index];
  const label = `Output ${index}`;
  const graph = isGraphStep(doc, step);
  const route = routeOf(doc, step, index, pathLookup(doc, workspace, step));
  const inputCards = step.inputs.flatMap(({ from }) => (from.kind === "card" && cardOf(doc, from.id) ? [cardOf(doc, from.id)!] : []));
  const free = doc.cards.filter((card) => !inputCards.includes(card) &&
    (!producerOf(doc, card.id) || (output.target?.kind === "card" && output.target.id === card.id)));
  const targetCard = output.target?.kind === "card" ? cardOf(doc, output.target.id) : undefined;
  const successorOf = targetCard && inputCards.find((card) => rootOf(doc, card).id === rootOf(doc, targetCard).id);
  const targetDefinition = targetCard && !successorOf ? graphDefinition(doc, targetCard) : undefined;
  const sources = pathSources(doc, step);
  const derived = workspace.graph?.transitions.find(({ id }) => id === step.id)?.outputs[index]?.target;
  const constructed = derived?.kind === "import" ? derived : undefined;
  const taken = !constructed ? "" : [
    constructed.parameters.filter((_, at) => constructed.arguments[at].kind === "literal").map(({ name }) => name).join(", ").replace(/(.+)/, "$1 from the values set on that contract"),
    ...constructed.parameters.flatMap(({ name }, at) => { const argument = constructed.arguments[at]; return argument.kind === "state" ? [`${name} from the spent contract's ${argument.field}`] : []; }),
  ].filter(Boolean).join(", and ") || "no constructor values";
  // A path named on a graph-authored contract comes from that contract's settings, not from a source file.
  const fixedBySetting = route.rules.some(({ input }) => { const from = step.inputs[input]?.from; return from?.kind === "card" && cardOf(doc, from.id)?.definition.kind === "graph"; });
  const edit = (change: (target: StepOutput) => void) => update((draft) => change(stepOf(draft, step.id).outputs[index]));
  const pending = (card: (typeof doc.cards)[number]) => { const { set, total } = bindingCount(doc, workspace, card); return set < total; };
  // What the step still has to place: a new allocation starts from it instead of one arbitrary unit.
  const spare = (asset: string) => {
    const flow = assetFlows(doc, step).find((entry) => entry.asset === asset);
    const left = flow ? flow.in + flow.issued - flow.out - flow.burned : 0n;
    return left > 0n ? String(left) : undefined;
  };
  const choose = (value: string) => {
    if (value.startsWith("same:")) return context.routeToSame(step.id, index, value.slice(5));
    edit((target) => {
      delete target.arguments;
      if (!value) { delete target.target; return; }
      const [kind, id] = value.split(":") as ["card" | "recipient", string];
      target.target = { kind, id };
    });
  };
  const entryOf = (input: number) => {
    const from = step.inputs[input]?.from;
    const card = from?.kind === "card" ? cardOf(doc, from.id) : undefined;
    return card?.definition.kind === "source" ? card.definition.entry : undefined;
  };
  return <details className="inspector-slot" open={open} id={`output-${index}`}>
    <summary>
      <ChevronRight size={13} aria-hidden="true" /><span>{label} <strong>{targetLabel(doc, workspace, output.target)}</strong></span>
      <Chip tone={route.status}>{route.status}</Chip>
    </summary>
    <p className="muted" role="note">
      {route.generated ? (output.target ? "Enforced. This step defines the path, so the generated contract pins this recipient, amount and assets."
        : "Unresolved. Choose where this output goes; the generated path will then enforce it.")
        : route.status === "enforced" ? `Enforced. A spent contract fixes this output. The plan cannot move it; ${fixedBySetting
          ? "the rule comes from that contract's Renewal setting." : "edit the source to change the rule."}`
          : route.status === "planned" ? "Planned recipient. No spent path constrains this output, so whoever builds the transaction chooses it."
            : route.unknown ? "Unresolved. A spent path uses instructions Studio does not classify, so this output may be constrained."
              : "Unresolved. No spent path constrains this output and no recipient is chosen."}
    </p>
    {route.rules.filter(({ statement }, i, all) => all.findIndex((other) => other.statement === statement) === i).map(({ input, path, statement }, i) => <p className="rule" key={i}>
      <strong>{inputLabel(doc, workspace, step.inputs[input])}.{path}</strong>
      <code>{statement.text}</code>
      {statement.when && <small>Applies only when <code>{statement.when}</code>.</small>}
      {entryOf(input) && <button type="button" className="link" onClick={() => revealSource(entryOf(input)!, statement.line)}>Go to source, line {statement.line}</button>}
    </p>)}
    <Pick label={`${label} recipient`} value={output.target ? `${output.target.kind}:${output.target.id}` : ""}
      values={[
        { value: "", label: "No recipient" },
        // A spent contract cannot be its own step's output, so the list offers a new output of it instead.
        ...inputCards.filter((card, at) => inputCards.findIndex((other) => rootOf(doc, other).id === rootOf(doc, card).id) === at)
          .map((card) => ({ value: `same:${card.id}`, label: `Same contract as ${cardTitle(doc, workspace, card)} (a new output)` })),
        ...free.map((card) => ({ value: `card:${card.id}`, label: `Contract · ${cardTitle(doc, workspace, card)}${pending(card) ? " (values pending)" : ""}` })),
        ...doc.recipients.map(({ id, label: name }) => ({ value: `recipient:${id}`, label: `Recipient · ${name}` })),
      ]} onChange={choose} />
    <div className="next-actions" role="group" aria-label={`Create a recipient for output ${index}`}>
      {graph && <Add onClick={() => context.routeToNew(step.id, index, "graph")}>New contract</Add>}
      {inputCards.length > 0 && <Add onClick={() => context.routeToNew(step.id, index, "successor")}>Same contract as {cardTitle(doc, workspace, inputCards[0])}</Add>}
      <Add onClick={() => context.routeToPicked(step.id, index)}>Contract from the Explorer…</Add>
      <Add onClick={() => context.routeToNew(step.id, index, "recipient")}>New recipient key</Add>
    </div>
    {!output.target && <p className="muted">A recipient key is the finished Taproot key of an output, not a public key.
      To pay a public key, send the output to a contract that takes it, such as SingleSig.</p>}
    {step.scope === "batch" && <Pick label={`${label} is created as`} value={output.onchain ? "onchain" : "virtual"}
      values={[{ value: "virtual", label: "Virtual output in the new batch" }, { value: "onchain", label: "Onchain output (collaborative exit)" }]}
      onChange={(value) => edit((target) => { if (value === "onchain") target.onchain = true; else delete target.onchain; })} />}
    {step.scope === "batch" && output.onchain && <p className="muted">This is offboarding, also called a collaborative exit. The commitment transaction pays this output on Bitcoin,
      and the operator charges a fee for it. It is in no batch afterwards, so it does not expire.</p>}
    <Field label={`${label} sats`} value={output.sats} numeric onChange={(value) => edit((target) => { target.sats = value; })} />
    <label className="simulation-toggle">
      <input type="checkbox" checked={Boolean(output.change)} onChange={(event) => edit((target) => { if (event.target.checked) target.change = true; else delete target.change; })} />
      Change returned to the spender
    </label>
    {graph && constructed && <p className="muted" role="note">The generated path constructs <code>{constructed.contract}</code> for this output, taking {taken}.</p>}
    <Allocations doc={doc} label={label} assets={output.assets} update={update} remaining={spare} onChange={(assets) => edit((target) => { target.assets = assets; })} />
    {graph && targetDefinition && <Arguments label={label} target={targetDefinition} sources={sources}
      values={output.arguments ?? defaultArguments(targetDefinition, sources)} onChange={(values) => edit((target) => { target.arguments = values; })} />}
    {step.outputs.length > 1 && <button type="button" className="button inspector-add" onClick={() => update((draft) => {
      const target = stepOf(draft, step.id);
      target.outputs.splice(index, 1);
      // The packet state names its successor output by position.
      if (target.state?.output === index) delete target.state;
      else if (target.state && target.state.output > index) target.state.output -= 1;
    })}>
      Remove output {index}</button>}
  </details>;
}

export function StepSections({ context, step, focus }: { context: InspectorContext; step: Step; focus?: number }) {
  const { doc, workspace, update, select } = context;
  const graph = isGraphStep(doc, step);
  const lookup = pathLookup(doc, workspace, step);
  const spent = new Set(step.inputs.map(({ from }) => from.id));
  const candidates = [
    ...doc.cards.filter((card) => !spent.has(card.id) && !step.outputs.some(({ target }) => target?.id === card.id))
      .map((card) => ({ value: `card:${card.id}`, label: `Contract · ${cardTitle(doc, workspace, card)}` })),
    ...doc.funding.filter((funding) => !spent.has(funding.id) && (step.scope !== "arkade" || (funding.kind === "bitcoin") === onchainStep(doc, step)) && !doc.cards.some((card) => card.funding === funding.id))
      .map((funding) => ({ value: `funding:${funding.id}`, label: `Wallet input · ${funding.label}` })),
  ];
  const timeFields = (pathSources(doc, step)[0]?.state ?? []).filter(({ type }) => type === "int").map(({ name }) => name);
  const time = step.notBefore;
  const report = useMemo(() => simulateStep(doc, step.id, context.definitions), [doc, step.id, context.definitions]);
  const [candidate, setCandidate] = useState("");
  const defining = step.inputs.findIndex((input) => definesPath(doc, input));
  const first = defining < 0 ? undefined : lookup(step.inputs[defining]);
  const tally = (label: string, count: number) => (count ? [`${count} ${label}`] : []);
  const generated = first && [
    ...tally("fix outputs", first.statements.filter(({ rules }) => rules.length).length),
    ...tally("check a signature", first.statements.filter(({ topics }) => topics.includes("signature")).length),
    ...tally("check time", first.statements.filter(({ topics }) => topics.includes("time")).length),
    ...tally("check assets", first.statements.filter(({ topics, rules }) => topics.includes("assets") && !rules.length).length),
    ...tally("read packets", first.statements.filter(({ topics, rules }) => topics.includes("packets") && !rules.length).length),
  ].join(", ");
  return <>
    <Section title="Balance"><Balance doc={doc} step={step} /></Section>
    {graph && <Section title="Path">
      <p className="muted">This step defines the path. Studio generates a function of this name in each spent contract.{onchainStep(doc, step)
        ? ` The path runs onchain only. It pins every amount and the output count, so its miner fee is fixed at ${sats(String(stepBalance(doc, step).fee))} sats.` : ""}</p>
      {generated && <p className="muted" role="note">Generated statements on input {defining}: {generated}. Select the path on the contract card to read each one.</p>}
      <div className="field-row">
        <Field label="Path name" value={step.name} onChange={(name) => update((draft) => { stepOf(draft, step.id).name = name; })} />
        <Pick label="Timelock" value={typeof time === "object" ? "state" : time === undefined ? "none" : "absolute"}
          values={[{ value: "none", label: "None" }, { value: "absolute", label: "Operator clock, Unix time" }, { value: "state", label: "Operator clock, constructor field" }]}
          onChange={(kind) => update((draft) => {
            const target = stepOf(draft, step.id);
            if (kind === "none") delete target.notBefore;
            else target.notBefore = kind === "state" ? { kind: "state", field: timeFields[0] ?? "" } : doc.scenario.now;
          })} />
      </div>
      {typeof time === "number" && <NumberField label="Earliest operator time (Unix seconds)" value={time} min={1}
        onChange={(value) => update((draft) => { stepOf(draft, step.id).notBefore = value; })} />}
      {typeof time === "object" && <Pick label="Timelock field" value={time.field} values={timeFields}
        onChange={(field) => update((draft) => { stepOf(draft, step.id).notBefore = { kind: "state", field }; })} />}
    </Section>}
    <Section title={`Inputs (${step.inputs.length})`}>
      {step.inputs.map((input, index) => {
        const card = input.from.kind === "card" ? cardOf(doc, input.from.id) : undefined;
        const definition = card && graphDefinition(doc, card);
        const info = lookup(input);
        const peers = step.inputs.flatMap((other, i) => {
          const peer = i !== index && other.from.kind === "card" ? cardOf(doc, other.from.id) : undefined;
          return (peer && graphDefinition(doc, peer)) ?? [];
        });
        return <div className="inspector-slot" key={index}>
          <div className="slot-title">
            <span>Input {index} <button type="button" className="link" onClick={() => select({ kind: input.from.kind, id: input.from.id })}>{inputLabel(doc, workspace, input)}</button></span>
            {step.inputs.length > 1 && <Remove label={`Remove input ${index}`} onClick={() => update((draft) => removeInput(stepOf(draft, step.id), index))} />}
          </div>
          <p className="muted">{holdingText(doc, inputHolding(doc, input))}</p>
          {input.from.kind === "funding" && <p><Chip tone="neutral">Wallet input</Chip> Signed by its owner. No contract path runs for it.</p>}
          {graph && !definesPath(doc, input) && <p className="muted" role="note">External to the generated path: it binds this input's amount and assets, not who provides it.</p>}
          {card && !definition && <Pick label={`Input ${index} spend path`} value={input.path ?? ""} values={pathsOf(doc, workspace, card).map(({ name }) => name)}
            onChange={(path) => update((draft) => { stepOf(draft, step.id).inputs[index].path = path; })} />}
          {card && <p><Chip tone={info?.enforcement === "bitcoin" ? "bitcoin" : "operator"}>
            {info?.exit ? "Bitcoin exit" : info?.enforcement === "bitcoin" ? "Bitcoin tapscript" : "Operator-enforced"}</Chip> via <button type="button" className="link"
              onClick={() => select({ kind: "path", id: card.id, path: pathName(doc, step, input) ?? "" })}>{pathName(doc, step, input)}</button></p>}
          {step.scope === "batch" && <p className="muted" role="note">{finalizationNote(doc, input)}</p>}
          {definition && <GuardEditor context={context} step={step} index={index} definition={definition} peers={peers} />}
        </div>;
      })}
      {candidates.length > 0 && <div className="field-row">
        <Pick label="Input to add" value={candidate} values={[{ value: "", label: "Spend another output in this transaction…" }, ...candidates]} onChange={setCandidate} />
        <button type="button" className="button pick-commit" disabled={!candidate} onClick={(event) => {
          context.addInput(step.id, candidate);
          setCandidate("");
          refocus(event.currentTarget, ".slot-title .link", 'select[aria-label="Input to add"]');
        }}>Add input</button>
      </div>}
    </Section>
    <Section title={`Outputs (${step.outputs.length})`} action={<Add onClick={() => update((draft) => { stepOf(draft, step.id).outputs.push({ sats: "330", assets: [] }); })}>Add output</Add>}>
      {step.outputs.map((_, index) => <OutputEditor key={index} context={context} step={step} index={index} open={focus === undefined || focus === index} />)}
      {step.scope === "arkade" && carriesPackets(doc, step, lookup) && <p className="muted">Compiled indexes continue after these: output {step.outputs.length} is the extension that carries packets{onchainStep(doc, step)
        ? ". An onchain transaction carries no anchor." : `, and output ${step.outputs.length + 1} is the P2A anchor.`}</p>}
      {step.scope === "arkade" && !carriesPackets(doc, step, lookup) && <p className="muted">This transaction carries no packet, so it has no extension output{onchainStep(doc, step)
        ? ", and an onchain transaction carries no anchor." : `: output ${step.outputs.length} is the P2A anchor.`}</p>}
      {batchFlows(doc, step).join() === "renewal" && <p className="muted">A registration proof pairs output k with this step's input k. The proof's own input 0 carries the message, so a path reads its input as k + 1.</p>}
    </Section>
    {step.scope === "arkade" && <AssetOperations context={context} step={step} report={report} />}
    {step.scope === "arkade" && <Extensions context={context} step={step} report={report} />}
    <div className="inspector-actions">
      <button type="button" className="button" onClick={() => context.remove(step.id)}>Remove step</button>
    </div>
  </>;
}

export function FundingSections({ context, funding }: { context: InspectorContext; funding: FundingInput }) {
  const { doc, workspace, update, select, announce } = context;
  const edit = (change: (target: FundingInput, draft: StudioDoc) => void) => update((draft) => change(draft.funding.find(({ id }) => id === funding.id)!, draft));
  const funded = doc.cards.filter((card) => card.funding === funding.id);
  const spentBy = doc.steps.filter((step) => step.inputs.some(({ from }) => from.kind === "funding" && from.id === funding.id));
  const assignable = doc.cards.filter((card) => !card.funding && !producerOf(doc, card.id));
  const [assignee, setAssignee] = useState("");
  const [pasted, setPasted] = useState("");
  const [outcome, setOutcome] = useState<{ text: string; error: boolean }>();
  const paste = useRef<HTMLDetailsElement>(null);
  const [note, refusal] = [useId(), useId()];
  // An observed output is a copy of what the source reported, so its values are not edited here.
  const observed = funding.origin === "snapshot";
  const expiry = expiryOf(doc, { kind: "funding", id: funding.id });
  // The kind decides where everything downstream executes, so a change says what it moved.
  const moved = (kind: FundingInput["kind"]) => (funded.length + spentBy.length === 0 ? "" : kind === "bitcoin"
    ? "What this input funds is now onchain: transactions that spend it confirm on Bitcoin, carry no anchor, pay a miner fee and have no batch expiry."
    : "What this input funds is now a virtual output: transactions that spend it execute offchain, carry the anchor and pay no fee.");
  function read() {
    try {
      const snapshot = readSnapshot(pasted, doc.assets, doc.scenario);
      const twin = doc.funding.find((other) => other.id !== funding.id && other.outpoint !== undefined && other.outpoint === snapshot.funding.outpoint);
      if (twin) throw new Error(`${twin.label} already holds this output. One output is one funding input.`);
      // Packets entered for this input described the transaction that made it. Another output was made by another transaction.
      const dropped = funding.packets.length > 0 && funding.outpoint !== snapshot.funding.outpoint;
      update((draft) => {
        draft.assets.push(...snapshot.assets);
        const target = draft.funding.find(({ id }) => id === funding.id)!;
        delete target.expiresAt;
        delete target.confirmedAt;
        delete target.state;
        if (dropped) target.packets = [];
        setFundingKind(target, snapshot.funding.kind);
        Object.assign(target, snapshot.funding);
      });
      const text = [`Read from ${snapshot.format}.`, ...snapshot.remarks, ...(snapshot.funding.kind !== funding.kind && moved(snapshot.funding.kind) ? [moved(snapshot.funding.kind)] : []),
        ...(dropped ? ["The packets this input carried were removed: they described the transaction that made another output."] : [])].join(" ");
      setOutcome({ text, error: false });
      announce(text);
      setPasted("");
      // The button disables once its text is read, so focus returns to the field.
      paste.current?.querySelector("textarea")?.focus();
    } catch (error) {
      setOutcome({ text: error instanceof Error ? error.message : String(error), error: true });
    }
  }
  return <>
    <Section title="Source">
      <Field label="Label" value={funding.label} onChange={(label) => edit((target) => { target.label = label; })} />
      <Pick label="Kind" disabled={observed} value={funding.kind} values={[{ value: "arkade", label: "Existing Arkade virtual output" }, { value: "bitcoin", label: "Mock Bitcoin UTXO" }]}
        onChange={(kind) => {
          edit((target) => {
            setFundingKind(target, kind as FundingInput["kind"]);
            if (kind === "bitcoin") target.confirmedAt ??= doc.scenario.height; else delete target.confirmedAt;
          });
          const text = moved(kind as FundingInput["kind"]);
          if (text) { setOutcome({ text, error: false }); announce(text); }
        }} />
      {/* Only reading a pasted output makes an input observed, so the choice here is one way. */}
      {observed
        ? <Pick label="Origin" value="snapshot" values={[{ value: "snapshot", label: "Observed snapshot (read-only copy)" }, { value: "fixture", label: "Saved fixture (values you enter)" }]}
            onChange={(origin) => { if (origin === "fixture") edit((target) => { target.origin = "fixture"; delete target.state; delete target.outpoint; }); }} />
        : <p className="muted">A saved fixture: its values are the ones you enter. To get an observed output, paste one below.</p>}
      {observed && <Field label="Observed output (outpoint, time observed)" value={funding.note ?? ""} readOnly describedBy={note} />}
      {observed && <p className="muted" role="note" id={note}>Read-only: its kind and amounts are what was observed, and its timing is placed on the scenario's chain and clock.
        Switch the origin to a saved fixture to change them.</p>}
      {funding.state && <p className="inline-issue" data-severity="warning">{reported[funding.state]}</p>}
      <details className="inspector-subsection" ref={paste}>
        <summary>Paste an observed output</summary>
        <p className="muted">One output as the operator's indexer (<code>/v1/indexer/vtxos</code>), <code>@arkade-os/sdk</code> or an Esplora <code>/utxo</code> endpoint
          returns it. Studio reads the pasted text and fetches nothing.</p>
        <Field label="Snapshot JSON" multiline value={pasted} onChange={setPasted} invalid={outcome?.error} describedBy={outcome?.error ? refusal : undefined} />
        <button type="button" className="button" disabled={!pasted.trim()} onClick={read}>Read snapshot</button>
      </details>
      {outcome && <p className={outcome.error ? "inline-issue" : "muted"} role={outcome.error ? "alert" : undefined} id={refusal}>{outcome.text}</p>}
      <p className="muted">Studio never signs or broadcasts. This input exists only in the simulation.</p>
    </Section>
    <Section title="Value">
      <Field label="BTC amount in sats" value={funding.sats} numeric readOnly={observed} describedBy={observed ? note : undefined} onChange={(value) => edit((target) => { target.sats = value; })} />
      {observed ? <p className="muted">{funding.assets.length ? `Holds ${holdingText(doc, funding)}.` : "Holds no assets."}</p>
          : <Allocations doc={doc} label="Funding" assets={funding.assets} update={update} onChange={(assets) => edit((target) => { target.assets = assets; })} />}
    </Section>
    <Section title="Availability">
      {funding.kind === "bitcoin"
        ? <>
            <Field label="Mined at Bitcoin height" value={funding.confirmedAt ?? doc.scenario.height} numeric readOnly={observed} describedBy={observed ? note : undefined}
              onChange={(value) => edit((target) => { target.confirmedAt = Number(value); })} />
            <p className="muted">{observed ? "A height of the mock chain: Studio placed the observed output at the scenario's tip when it was read. " : ""}
              An onchain Arkade transaction or a Bitcoin-enforced path can spend it once it is mined. A Boarding step takes its sats offchain, after {doc.scenario.confirmations} confirmation(s)
              (scenario assumption) and with the operator available. Arkade does not yet move assets between onchain and virtual outputs.</p>
          </>
        : <>
            <Field label="Batch expiry (Unix seconds)" value={funding.expiresAt ?? ""} numeric readOnly={observed} describedBy={observed ? note : undefined} placeholder={`${expiry?.at ?? ""} (assumed)`}
              onChange={(value) => edit((target) => { if (value) target.expiresAt = Number(value); else delete target.expiresAt; })} />
            <p className="muted">Expires {stamp(expiry?.at ?? 0)}. {!observed ? "Leave it blank to assume one batch lifetime after the scenario's start."
              : funding.expiresAt === undefined ? "Its expiry was not read, so one batch lifetime after the scenario's start is assumed."
                : "The scenario keeps its own clock, so this is the time the output had left when it was observed."}{" "}
              After expiry the operator rejects offchain spends of it; a renewal can still recover it.</p>
          </>}
    </Section>
    <Section title="Assigned to">
      {funded.map((card) => <p key={card.id}>Funds <button type="button" className="link" onClick={() => select({ kind: "card", id: card.id })}>{cardTitle(doc, workspace, card)}</button></p>)}
      {spentBy.map((step) => <p key={step.id}>Wallet input of <button type="button" className="link" onClick={() => select({ kind: "step", id: step.id })}>{stepTitle(doc, step)}</button></p>)}
      {funded.length + spentBy.length === 0 && <p className="inline-issue" data-severity="warning">Not assigned. Assign it to a contract, or add it as an input of a transaction step.</p>}
      {funded.length + spentBy.length > 1 && <p className="inline-issue">Consumed {funded.length + spentBy.length} times. One output can be spent once.</p>}
      <div className="field-row">
        <Pick label="Assign to contract" value={assignee} values={[{ value: "", label: "Choose a contract to fund…" }, ...assignable.map((card) => ({ value: card.id, label: cardTitle(doc, workspace, card) }))]}
          onChange={setAssignee} />
        <button type="button" className="button pick-commit" disabled={!assignee} onClick={(event) => {
          update((draft) => { cardOf(draft, assignee)!.funding = funding.id; });
          setAssignee("");
          event.currentTarget.closest(".field-row")?.querySelector("select")?.focus();
        }}>Assign</button>
      </div>
      {funding.kind === "bitcoin" && funded.length + spentBy.length === 0 && <button type="button" className="button" onClick={() => context.board(funding.id)}>Add boarding step</button>}
    </Section>
    <div className="inspector-actions"><button type="button" className="button" onClick={() => context.remove(funding.id)}>Remove funding input</button></div>
  </>;
}

export function RecipientSections({ context, recipient }: { context: InspectorContext; recipient: Recipient }) {
  const { update } = context;
  const edit = (change: (target: Recipient) => void) => update((draft) => change(draft.recipients.find(({ id }) => id === recipient.id)!));
  return <>
    <Section title="Destination">
      <Field label="Label" value={recipient.label} onChange={(label) => edit((target) => { target.label = label; })} />
      <Field label="Taproot output key (32 bytes, hex)" value={recipient.outputKey} multiline onChange={(outputKey) => edit((target) => { target.outputKey = outputKey.trim(); })} />
      <p className="muted">The final x-only output key, with any tweak already applied. Studio writes it as the output's Taproot key as it is, so a public key
        does not belong here: to pay a public key, send the output to a contract that takes it, such as SingleSig. Leave it blank to keep it pending:
        a simulation then assumes a key, and a graph-authored path that pays this recipient is generated once the key is set.</p>
    </Section>
    <div className="inspector-actions"><button type="button" className="button" onClick={() => context.remove(recipient.id)}>Remove recipient</button></div>
  </>;
}
