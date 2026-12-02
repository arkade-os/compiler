import { useId, useState } from "react";
import type { Parameter } from "@arkade-os/compiler";
import { P2A_ANCHOR_PROGRAM } from "@arkade-os/compiler-ir";
import { assetRef, type Value } from "../engine/instantiate.ts";
import { comparison, type PathInfo, type SlotRef, type StatementInfo } from "../engine/inspect.ts";
import { addFunding, cardOf, consumersOf, expiryOf, holdingOf, isOnchain, producerOf, rootOf, stamp, stepTitle, unused, type ContractCard, type StudioDoc } from "../engine/plan.ts";
import { isCompound, parseValue, sats, showValue } from "../values";
import { cardHolding, cardTitle, constructorOf, definitionName, graphDefinition, holdingSourceText, pathsOf, structsFor } from "../view";
import { Add, Allocations, Chip, Field, NumberField, Pick, Remove, Section, type InspectorContext } from "./common";

export function ValuesForm({ fields, structs, bindings, submit, onSave, assets = [] }: {
  fields: readonly Parameter[]; structs: ReadonlyMap<string, readonly Parameter[]>; bindings: Readonly<Record<string, Value>>;
  submit: string; onSave(bindings: Record<string, Value>): void;
  /** Assets of the plan an `AssetId` field can follow. */
  assets?: readonly { id: string; label: string }[];
}) {
  const [drafts, setDrafts] = useState(() => Object.fromEntries(fields.map(({ name }) => [name, showValue(bindings[name])])));
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [saved, setSaved] = useState(false);
  const form = useId();
  function save() {
    const next: Record<string, Value> = {};
    const problems: Record<string, string> = {};
    for (const { name, type } of fields) {
      const text = (drafts[name] ?? "").trim();
      if (!text) continue;
      try { next[name] = parseValue(text, type, structs); } catch (error) {
        problems[name] = error instanceof Error ? error.message : String(error);
      }
    }
    setErrors(problems);
    if (Object.keys(problems).length) return;
    onSave(next);
    setSaved(true);
  }
  if (!fields.length) return <p className="muted">This contract takes no constructor values.</p>;
  return <form className="values-form" onSubmit={(event) => { event.preventDefault(); save(); }}>
    <p className="muted">Each field shows its declared type. Leave a field blank to keep it pending.</p>
    {fields.map(({ name, type }) => {
      const text = drafts[name] ?? "";
      let followed = "";
      try { followed = type === "AssetId" ? assetRef(JSON.parse(text) as Value) ?? "" : ""; } catch { /* Not a reference while it is being typed. */ }
      return <div className="value-row" key={name}>
        {type === "AssetId" && assets.length > 0 && <Pick label={`${name} follows a plan asset`} value={followed}
          values={[{ value: "", label: "No: enter its txid, as displayed, and gidx below" }, ...assets.map(({ id, label }) => ({ value: id, label }))]}
          onChange={(asset) => { setDrafts((current) => ({ ...current, [name]: asset ? JSON.stringify({ $asset: asset }) : "" })); setSaved(false); }} />}
        {followed
          ? <p className="muted" role="note"><code>{name}</code> takes the asset ID of {assets.find(({ id }) => id === followed)?.label ?? followed} from the plan.
              For an asset issued on the graph, that is the ID its issuing transaction gives it.</p>
          : <Field multiline={isCompound(type, structs)} inputLabel={name} value={text} placeholder="pending" invalid={Boolean(errors[name])} describedBy={errors[name] ? `${form}-${name}` : undefined}
              label={<><code>{name}</code> <span className="muted">{type}</span> <Chip tone={text.trim() ? "set" : "pending"}>{text.trim() ? "value" : "pending"}</Chip></>}
              onChange={(value) => { setDrafts((current) => ({ ...current, [name]: value })); setSaved(false); }} />}
        {errors[name] && <p className="inline-issue" role="alert" id={`${form}-${name}`}>{name} ({type}). {errors[name]}</p>}
      </div>;
    })}
    <div className="next-actions">
      <button className="button primary" type="submit">{submit}</button>
      {saved && <span className="muted">Saved</span>}
    </div>
  </form>;
}

function renameField(draft: StudioDoc, definitionId: string, from: string, to: string) {
  const uses = (cardId: string) => {
    const card = cardOf(draft, cardId);
    return card?.definition.kind === "graph" && card.definition.id === definitionId;
  };
  const definition = draft.definitions.find(({ id }) => id === definitionId)!;
  if (definition.exit.key === from) definition.exit.key = to;
  for (const card of draft.cards) {
    if (uses(card.id) && Object.hasOwn(card.bindings, from)) {
      card.bindings[to] = card.bindings[from];
      delete card.bindings[from];
    }
  }
  for (const step of draft.steps) {
    const spends = step.inputs.some(({ from: source }) => source.kind === "card" && uses(source.id));
    for (const input of step.inputs) {
      if (input.from.kind !== "card" || !uses(input.from.id) || !input.guard) continue;
      const { guard } = input;
      if (guard.authorization.key === from) guard.authorization.key = to;
      if (guard.hashlock?.digest === from) guard.hashlock.digest = to;
      for (const equality of guard.equals ?? []) if (equality.state === from) equality.state = to;
    }
    if (!spends) continue;
    if (typeof step.notBefore === "object" && step.notBefore.field === from) step.notBefore.field = to;
    for (const output of step.outputs) for (const argument of output.arguments ?? []) {
      if (argument.kind === "state" && argument.field === from) argument.field = to;
    }
  }
}

function DefinitionEditor({ context: { doc, update, announce }, card }: { context: InspectorContext; card: ContractCard }) {
  const definition = graphDefinition(doc, card)!;
  const edit = (change: (target: StudioDoc["definitions"][number], draft: StudioDoc) => void) =>
    update((draft) => change(draft.definitions.find(({ id }) => id === definition.id)!, draft));
  return <details className="inspector-slot" open={definition.state.length <= 1}>
    <summary>Definition: name, fields and types</summary>
    <p className="muted">These fields belong to the definition. Every instance of {definition.name} shares them.</p>
    <Field label="Contract name" value={definition.name} onChange={(name) => edit((target) => { target.name = name; })} />
    {definition.state.map(({ name, type }, index) => <div className="field-row" key={index}>
      <Field label={`Field ${index + 1} name`} value={name} onChange={(next) => {
        // A rename moves the field's values with it, so taking another field's name would overwrite that field's values.
        if (definition.state.some((other, at) => at !== index && other.name === next)) return announce(`A field named ${next} already exists.`);
        edit((target, draft) => {
          renameField(draft, target.id, name, next);
          target.state[index].name = next;
        });
      }} />
      <Field label={`Field ${index + 1} type`} value={type} onChange={(next) => edit((target) => { target.state[index].type = next; })} />
      <Remove label={`Remove field ${index + 1}`} disabled={definition.exit.key === name} onClick={() => edit((target) => { target.state.splice(index, 1); })} />
    </div>)}
    <Add onClick={() => edit((target) => { target.state.push({ name: unused("field", target.state.map(({ name }) => name)), type: "int" }); })}>Add field</Add>
  </details>;
}

function ExitEditor({ context: { doc, update }, card }: { context: InspectorContext; card: ContractCard }) {
  const definition = graphDefinition(doc, card)!;
  const { exit } = definition;
  const edit = (change: (target: typeof exit) => void) => update((draft) => change(draft.definitions.find(({ id }) => id === definition.id)!.exit));
  return <Section title="Bitcoin exit">
    <p className="muted">Bitcoin-enforced. The chosen key can spend alone after the delay, without the operator.</p>
    <Pick label="Exit key" value={exit.key} values={definition.state.filter(({ type }) => type === "pubkey").map(({ name }) => name)}
      onChange={(key) => edit((target) => { target.key = key; })} />
    <Pick label="Exit delay" value={exit.delay.kind}
      values={[{ value: "operator", label: "The operator's exit delay" }, { value: "seconds", label: "Fixed relative delay" }]}
      onChange={(kind) => edit((target) => { target.delay = kind === "seconds" ? { kind, seconds: 1024 } : { kind: "operator" }; })} />
    {exit.delay.kind === "seconds" && <Field label="Delay in seconds (multiples of 512)" value={exit.delay.seconds} numeric
      onChange={(value) => edit((target) => { target.delay = { kind: "seconds", seconds: Number(value) }; })} />}
  </Section>;
}

function RenewalEditor({ context: { doc, update }, card }: { context: InspectorContext; card: ContractCard }) {
  const definition = graphDefinition(doc, card)!;
  const { renewal } = definition;
  const edit = (change: (target: StudioDoc["definitions"][number]) => void) => update((draft) => change(draft.definitions.find(({ id }) => id === definition.id)!));
  return <Section title="Renewal">
    <p className="muted">{renewal ? `Operator-enforced, with no signature: anyone can move this contract's output into a new batch before it expires. It keeps the script and assets.
      The output may come back smaller by up to the amount below, and whoever renews can keep what the operator does not charge.`
      : "Off: no path of this contract moves its output into a new batch, so it has to be spent or exited before its batch expires."}</p>
    <Pick label="Renewal path" value={renewal ? "open" : "none"} values={[{ value: "none", label: "None" }, { value: "open", label: "Anyone, near expiry" }]}
      onChange={(kind) => edit((target) => { if (kind === "open") target.renewal = { window: 86_400, maxFee: "500" }; else delete target.renewal; })} />
    {renewal && <div className="field-row">
      <NumberField label="Opens this many seconds before expiry" value={renewal.window} min={1} onChange={(value) => edit((target) => { target.renewal!.window = value; })} />
      <Field label="Most sats a renewal may take" value={renewal.maxFee} numeric onChange={(value) => edit((target) => { target.renewal!.maxFee = value || "0"; })} />
    </div>}
  </Section>;
}

export function CardSections({ context, card }: { context: InspectorContext; card: ContractCard }) {
  const { doc, workspace, update, select } = context;
  const root = rootOf(doc, card);
  const graph = card.definition.kind === "graph";
  const fields = constructorOf(doc, workspace, card);
  const holding = holdingOf(doc, card);
  const produced = producerOf(doc, card.id);
  const spentBy = consumersOf(doc, "card", card.id);
  const paths = pathsOf(doc, workspace, card);
  const expiry = expiryOf(doc, { kind: "card", id: card.id });
  const onchain = isOnchain(doc, { kind: "card", id: card.id });
  return <>
    <Section title="Constructor" label="Constructor values">
      <Field label="Instance label (optional)" value={card.label ?? ""} placeholder={definitionName(doc, workspace, card)}
        onChange={(label) => update((draft) => { const target = cardOf(draft, card.id)!; if (label) target.label = label; else delete target.label; })} />
      {graph && <DefinitionEditor context={context} card={card} />}
      {root.id !== card.id
        ? <p className="muted">This output keeps the script of <button type="button" className="link" onClick={() => select({ kind: "card", id: root.id })}>
            {cardTitle(doc, workspace, root)}</button>, so it shares that instance's values.</p>
        : <ValuesForm key={`${card.id}:${fields.map(({ name, type }) => `${name}:${type}`).join()}`} fields={fields}
            structs={structsFor(doc, workspace, card)} bindings={card.bindings} assets={doc.assets} submit="Save values"
            onSave={(bindings) => { update((draft) => { cardOf(draft, card.id)!.bindings = bindings; }); context.announce("Constructor values saved."); }} />}
    </Section>
    <Section title="Spend paths">
      <p className="muted">{graph ? "A graph-authored contract gets a path from each transaction step that spends it."
        : "The source file declares these paths. Edit the source to add or change one."}</p>
      <ul className="path-list">
        {paths.map((path) => <li key={path.name}>
          <button type="button" className="link" onClick={() => select({ kind: "path", id: card.id, path: path.name })}>{path.name}</button>
          <Chip tone={path.enforcement === "operator" ? "operator" : "bitcoin"}>
            {path.exit ? "Bitcoin exit" : path.enforcement === "operator" ? "Operator-enforced" : "Bitcoin tapscript"}</Chip>
          {!path.missing && (!graph || path.exit || path.info?.proof) && <button type="button" className="button inspector-add" onClick={() => context.usePath(card.id, path.name)}>Use</button>}
        </li>)}
      </ul>
      {graph && <Add onClick={() => context.usePath(card.id, undefined)}>Define new path</Add>}
    </Section>
    <Section title="Funding" label="Funding">
      <p>Holds <strong>{cardHolding(doc, card).text}</strong> <Chip tone={holding.source === "assumed" ? "pending" : "set"}>{holdingSourceText[holding.source]}</Chip></p>
      {expiry && <p className="muted">Expires {stamp(expiry.at)} <Chip tone={expiry.basis === "set" ? "set" : "pending"}>{expiry.basis}</Chip>{" "}
        {expiry.basis === "assumed" ? "One batch lifetime after the scenario's start."
          : expiry.basis === "estimated" ? "Its batch has not confirmed in the scenario: this is one batch lifetime from now, as if it confirmed at once." : ""}</p>}
      {onchain && <p className="muted">An onchain output: an ordinary Bitcoin output, in no batch. It does not expire, and a transaction that spends it confirms on Bitcoin and pays a miner fee.</p>}
      {produced && <p className="muted">Created by output {produced.index} of <button type="button" className="link"
        onClick={() => select({ kind: "output", id: produced.step.id, index: produced.index })}>{stepTitle(doc, produced.step)}</button>.</p>}
      {!produced && holding.source === "assumed" && <>
        <p className="muted">Nothing funds this contract yet, so Studio assumes an amount in a virtual output. Attach a funding input to trace real provenance: a Bitcoin UTXO makes this an onchain output.</p>
        <Field label="Assumed sats" value={card.assumed.sats} numeric onChange={(value) => update((draft) => { cardOf(draft, card.id)!.assumed.sats = value; })} />
        <Allocations doc={doc} label="Assumed" assets={card.assumed.assets} update={update}
          onChange={(assets) => update((draft) => { cardOf(draft, card.id)!.assumed.assets = assets; })} />
      </>}
      {!produced && <Pick label="Funding input" value={card.funding ?? ""}
        values={[{ value: "", label: "None (assumed amount)" }, ...doc.funding.map(({ id, label, kind }) => ({ value: id, label: `${label} (${kind === "bitcoin" ? "Bitcoin UTXO, onchain" : "virtual output"})` }))]}
        onChange={(id) => update((draft) => {
          const target = cardOf(draft, card.id)!;
          if (id) target.funding = id; else delete target.funding;
        })} />}
      {!produced && !card.funding && <Add onClick={() => update((draft) => {
        const target = cardOf(draft, card.id)!;
        target.funding = addFunding(draft, "bitcoin");
        Object.assign(draft.funding.at(-1)!, structuredClone(target.assumed));
      })}>Fund from a new Bitcoin UTXO</Add>}
      {spentBy.length > 1 && <p className="inline-issue" data-severity="warning">
        {spentBy.map(({ step }) => stepTitle(doc, step)).join(" and ")} all spend this output. They are alternatives: only one can confirm.</p>}
    </Section>
    {graph && <ExitEditor context={context} card={card} />}
    {graph && <RenewalEditor context={context} card={card} />}
    <div className="inspector-actions">
      <button type="button" className="button" onClick={() => context.remove(card.id)}>Remove contract</button>
    </div>
  </>;
}

const slotText = (slot: SlotRef) =>
  slot.kind === "index" ? `Output ${slot.index}`
    : slot.kind === "active" ? (slot.offset === 0 ? "The output at this input's index" : `The output at this input's index ${slot.offset > 0 ? "+" : "−"} ${Math.abs(slot.offset)}`)
      : "An output chosen at spend time";

function ruleText(statement: StatementInfo): string[] {
  const compare = statement.rules.filter(({ subject }) => subject === "value").length === 1 ? comparison.exec(statement.text) : null;
  return statement.rules.map(({ slot, subject, script }) => {
    const where = slotText(slot);
    if (subject === "value") return `${where}: amount${compare ? ` ${compare[1]} ${compare[2].trim()}` : ""}`;
    if (subject === "assets") return `${where}: assets`;
    if (script?.kind === "contract") return `${where} → a new ${script.contract} (${script.token.slice(script.token.indexOf("(") + 1, -2).replaceAll(/[<>]/g, "") || "no arguments"})`;
    if (script?.kind === "parameter") return `${where} → constructor value ${script.name}`;
    if (script?.kind === "input") return `${where} → the same script as ${slot.kind === "active" && script.slot.kind === "active" ? "this input" : script.slot.kind === "index" ? `input ${script.slot.index}` : "an input"}`;
    // Witness version 1 with the anchor program is the P2A anchor; version -1 is a non-witness output, which the packet extension is.
    if (script?.kind === "literal") return script.program === P2A_ANCHOR_PROGRAM ? `${where} → the P2A anchor` : `${where} → a fixed script ${script.program.slice(0, 12)}…`;
    return /witnessVersion\s*==\s*-1/.test(statement.text) ? `${where} → a non-witness output, as the packet extension is` : `${where} → set by custom logic`;
  });
}

function Statements({ title, statements, onReveal }: { title: string; statements: StatementInfo[]; onReveal?(line: number): void }) {
  if (!statements.length) return null;
  return <Section title={title}>
    <ul className="rule-list">
      {statements.map((statement, index) => <li key={index}>
        {ruleText(statement).map((text, i) => <strong key={i}>{text}</strong>)}
        {statement.when && <small>Only when <code>{statement.when}</code></small>}
        <code>{statement.text}</code>
        {onReveal ? <button type="button" className="link" aria-label={`Go to source line ${statement.line}`} onClick={() => onReveal(statement.line)}>line {statement.line}</button>
          : <small className="muted">line {statement.line} of the generated source</small>}
      </li>)}
    </ul>
  </Section>;
}

export function pathSummary(info: PathInfo | undefined, exitDelay: number): string[] {
  if (!info) return [];
  const lines: string[] = [];
  if (info.enforcement === "operator") {
    lines.push("Operator-enforced: the operator runs this Arkade Script and cosigns only when it passes.");
    if (info.signers.length) lines.push(`Signed by ${info.signers.map((key) => key.replaceAll(/[<>]/g, "")).join(", ")}.`);
    else if (info.statements.some(({ topics }) => topics.includes("signature"))) lines.push("Authorized by a signature the script checks.");
    else lines.push("No transaction signature: its other conditions alone authorize the spend.");
    for (const gate of info.timeGates) lines.push(`Available once the operator's clock reaches ${gate.replaceAll(/[<>]/g, "")}.`);
    for (const gate of info.expiryGates) lines.push(`Opens ${gate.replaceAll(/[<>]/g, "")} seconds before the spent output's batch expires.`);
    if (info.proof) lines.push("Runs only in a registration proof, the request that moves this output into a new batch. It pairs output k - 1 with input k, since a proof's first input carries the message.");
    lines.push(info.outputs === "open" ? "Leaves its outputs open: the spender chooses them."
      : info.outputs === "constrained" ? "Constrains the spending transaction's outputs." : "Uses instructions Studio does not classify, so its outputs may be constrained.");
  }
  for (const leaf of info.leaves) {
    const who = leaf.signers.map((key) => (key.startsWith("<OPERATOR_KEY") ? "the operator" : key.replaceAll(/[<>]/g, ""))).join(" and ");
    const when = leaf.csv ? `after ${leaf.csv === "<OPERATOR_EXIT_DELAY>" ? `the operator's exit delay (${sats(String(exitDelay))} s in this scenario)` : `a relative lock of ${leaf.csv}`}`
      : leaf.cltv ? `after absolute lock ${leaf.cltv.replaceAll(/[<>]/g, "")} (a block height below 500,000,000, else a Unix time)` : "at any time";
    const terms = `signed by ${who || "no key"}, ${when}${leaf.hash ? `, with ${leaf.hash.replaceAll(/[<>]/g, "")}` : ""}`;
    lines.push(info.enforcement === "bitcoin" ? `Bitcoin-enforced ${leaf.name}: ${terms}.`
      : `What Bitcoin checks for this path, tapscript leaf ${leaf.name}: ${terms}.${leaf.operator ? " The operator signs only after the Arkade Script passes." : ""}`);
  }
  if (info.exit) lines.push("Outputs are chosen by the signers. Packet and asset introspection do not apply on this path.");
  return lines;
}

export function PathSections({ context, card, name }: { context: InspectorContext; card: ContractCard; name: string }) {
  const { doc, workspace, revealSource, select } = context;
  const row = pathsOf(doc, workspace, card).find((path) => path.name === name);
  const info = row?.info;
  const entry = card.definition.kind === "source" ? card.definition.entry : undefined;
  const reveal = entry ? (line: number) => revealSource(entry, line) : undefined;
  const steps = doc.steps.filter((step) => step.inputs.some((input) =>
    input.from.kind === "card" && input.from.id === card.id && (input.path ?? step.name) === name));
  if (!row) return <p className="inspector-section muted">This path is not in the compiled contract.</p>;
  // An `if` maps its opening and closing to the same statement.
  const statements = (info?.statements ?? []).filter((statement, index, all) =>
    all.findIndex(({ line, text }) => line === statement.line && text === statement.text) === index);
  const about = (topic: StatementInfo["topics"][number]) => statements.filter(({ topics, rules }) => topics.includes(topic) && !rules.length);
  const listed = new Set([...statements.filter(({ rules }) => rules.length), ...about("signature"), ...about("time"), ...about("assets"), ...about("packets")]);
  return <>
    <Section title="Who can use it and when">
      <ul className="summary-list">{pathSummary(info, doc.scenario.exitDelay).map((line) => <li key={line}>{line}</li>)}</ul>
      {row.missing && <p className="inline-issue">A transaction step uses this path, but the source no longer declares it.</p>}
      {info && !info.mapped && <p className="muted">This compiler returned no source map, so rules are not split by statement.</p>}
    </Section>
    <Statements title="What fixes each output" statements={statements.filter(({ rules }) => rules.length)} onReveal={reveal} />
    <Statements title="Authorization" statements={about("signature")} onReveal={reveal} />
    <Statements title="Time" statements={about("time")} onReveal={reveal} />
    <Statements title="Assets" statements={about("assets")} onReveal={reveal} />
    <Statements title="Packets" statements={about("packets")} onReveal={reveal} />
    <Statements title="Other checks" statements={statements.filter((statement) => !listed.has(statement))} onReveal={reveal} />
    {info && info.inputs.length > 0 && <Section title="Witness">
      <p><code>{info.inputs.map(({ type, name: witness }) => `${type} ${witness}`).join(", ")}</code></p>
    </Section>}
    {steps.length > 0 && <Section title="Used by">
      {steps.map((step) => <p key={step.id}><button type="button" className="link" onClick={() => select({ kind: "step", id: step.id })}>{stepTitle(doc, step)}</button></p>)}
    </Section>}
  </>;
}
