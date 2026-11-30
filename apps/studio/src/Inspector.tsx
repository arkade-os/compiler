import type { ReactNode } from "react";
import { ChevronRight, CircleAlert, Plus, Shield, Trash2 } from "lucide-react";
import type {
  AssetAllocation, ContractActorNode, GraphIR, StateField, TransitionEdge,
  TransitionInput, TransitionOutput, Value,
} from "@arkade-os/compiler-ir";
import type { Selection, StudioIssue } from "./model";
import { initialValue, newInput, unusedName } from "./primitives";

type Option = { value: string; label: string };
type EditGraph = (update: (next: GraphIR) => void) => void;
type InspectorProps = {
  graph: GraphIR;
  selection: Selection | null;
  onChange: (graph: GraphIR) => void;
  onSelect: (selection: Selection) => void;
  issues: readonly StudioIssue[];
};

export function Field({ label, inputLabel, value, onChange, multiline, numeric }: {
  label: ReactNode; value: string | number; onChange: (value: string) => void;
  multiline?: boolean; numeric?: boolean; inputLabel?: string;
}) {
  const Control = multiline ? "textarea" : "input";
  return <label className="field">
    <span>{label}</span>
    <Control className="control" value={value} rows={multiline ? 2 : undefined} aria-label={inputLabel}
      inputMode={numeric ? "numeric" : undefined} autoComplete="off" spellCheck={false}
      onChange={(event) => {
        const draft = event.target.value;
        if (typeof value !== "number" || /^\d*$/.test(draft)) onChange(draft);
      }} />
  </label>;
}

function Pick({ label, value, values, onChange, disabled }: {
  label: string; value: string; values: readonly (Option | string)[];
  onChange: (value: string) => void; disabled?: boolean;
}) {
  const options = values.map((option) => typeof option === "string" ? { value: option, label: option } : option);
  if (!options.some((option) => option.value === value)) options.unshift({ value, label: value || "Choose…" });
  return <label className="field">
    <span>{label}</span>
    <select className="control" aria-label={label} value={value} disabled={disabled}
      onChange={(event) => onChange(event.target.value)}>
      {options.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
    </select>
  </label>;
}

function Add({ children, onClick, disabled }: { children: ReactNode; onClick: () => void; disabled?: boolean }) {
  return <button className="button inspector-add" type="button" onClick={onClick} disabled={disabled}>
    <Plus size={13} aria-hidden="true" />{children}
  </button>;
}

function Remove({ label, onClick, disabled }: { label: string; onClick: () => void; disabled?: boolean }) {
  return <button className="button inspector-remove" type="button" aria-label={label} title={label} onClick={onClick} disabled={disabled}>
    <Trash2 size={14} aria-hidden="true" />
  </button>;
}

function Section({ title, children, action }: { title: string; children: ReactNode; action?: ReactNode }) {
  return <section className="inspector-section">
    <div className="inspector-section-title"><h3>{title}</h3>{action}</div>
    {children}
  </section>;
}

function Header({ title, context, id }: { title: string; context: string; id: string }) {
  return <div className="inspector-header">
    <h2>{title}</h2>
    <span className="muted">{context}</span>
    <code>{id}</code>
  </div>;
}

function TypedFields({ fields, label, removeLabel = label.toLowerCase(), change, remove, locked }: {
  fields: readonly StateField[]; label: string; removeLabel?: string;
  change: (index: number, value: Partial<StateField>) => void;
  remove: (index: number) => void; locked?: (name: string) => boolean | undefined;
}) {
  return fields.map(({ name, type }, i) => <div className="field-row" key={i}>
    <Field label={`${label} ${i + 1} name`} value={name} onChange={(name) => change(i, { name })} />
    <Field label={`${label} ${i + 1} type`} value={type} onChange={(type) => change(i, { type })} />
    <Remove label={`Remove ${removeLabel} ${i + 1}`} disabled={locked?.(name)} onClick={() => remove(i)} />
  </div>);
}

function SharedTypes({ graph, edit }: { graph: GraphIR; edit: EditGraph }) {
  return <details className="inspector-slot">
    <summary><ChevronRight size={13} aria-hidden="true" />Shared types</summary>
    {(graph.structs ?? []).map((struct, i) => {
      const update = (change: (next: NonNullable<GraphIR["structs"]>[number]) => void) =>
        edit((next) => change(next.structs![i]));
      return <div key={i} className="inspector-subsection">
        <div className="field-row">
          <Field label={`Struct ${i + 1} name`} value={struct.name} onChange={(name) => update((type) => { type.name = name; })} />
          <Remove label={`Remove struct ${i + 1}`} onClick={() => edit((next) => { next.structs!.splice(i, 1); })} />
        </div>
        <TypedFields fields={struct.fields} label={`Struct ${i + 1} field`} locked={() => struct.fields.length === 1}
          change={(j, field) => update((type) => Object.assign(type.fields[j], field))}
          remove={(j) => update((type) => type.fields.splice(j, 1))} />
        <Add onClick={() => update((type) => type.fields.push({
          name: unusedName("field", type.fields.map(({ name }) => name)), type: "int",
        }))}>Add struct field</Add>
      </div>;
    })}
    <Add onClick={() => edit((next) => {
      const taken = [...next.actors.map(({ name }) => name), ...(next.structs ?? []).map(({ name }) => name)];
      (next.structs ??= []).push({ name: unusedName("State", taken), fields: [{ name: "value", type: "int" }] });
    })}>Add shared struct</Add>
  </details>;
}

function ActorEditor({ graph, index, edit, onSelect }: {
  graph: GraphIR; index: number; edit: EditGraph; onSelect: InspectorProps["onSelect"];
}) {
  const actor = graph.actors[index];
  const update = (change: (next: ContractActorNode) => void) => edit((next) => change(next.actors[index]));
  const slots = graph.transitions.flatMap(({ inputs, outputs }) => [
    ...inputs.filter((slot) => slot.actor === actor.id),
    ...outputs.filter(({ target }) =>
      target.kind === "preserve" ? target.actor === actor.id : target.kind === "actor" && target.id === actor.id),
  ]);
  const remainingAssets = graph.assets.filter(({ id }) => !actor.assetBindings.includes(id));
  return <>
    <Header title={actor.name || "Unnamed actor"} context="Graph contract template" id={actor.id} />
    <Section title="Constructor">
      <p className="muted">Define the fields each contract instance commits to. An owner’s <code>pubkey</code> value is supplied when creating the instance.</p>
      <Field label="Contract name" value={actor.name} onChange={(name) => update((next) => { next.name = name; })} />
      <TypedFields fields={actor.state} label="State" removeLabel="state field"
        change={(i, field) => update((next) => Object.assign(next.state[i], field))}
        remove={(i) => update((next) => next.state.splice(i, 1))} />
      <Add onClick={() => update((next) => next.state.push({ name: unusedName("field", next.state.map(({ name }) => name)), type: "int" }))}>
        Add state field
      </Add>
      <SharedTypes graph={graph} edit={edit} />
    </Section>
    <Section title="Arkade assets">
      {actor.assetBindings.length === 0 && <p className="muted">This actor has no bound assets.</p>}
      {actor.assetBindings.map((id) => {
        const asset = graph.assets.find((entry) => entry.id === id);
        return <details className="inspector-slot" key={id}>
          <summary><ChevronRight size={13} aria-hidden="true" />{id}</summary>
          {asset && <>
            <Field label={`${id} genesis transaction ID`} value={asset.txid} multiline
              onChange={(txid) => edit((next) => { next.assets.find((entry) => entry.id === id)!.txid = txid; })} />
            <Field label={`${id} group index`} value={asset.gidx} numeric
              onChange={(value) => edit((next) => { next.assets.find((entry) => entry.id === id)!.gidx = Number(value); })} />
          </>}
          <button className="button" type="button" disabled={slots.some(({ assets }) => assets.some(({ asset }) => asset === id))}
            onClick={() => update((next) => { next.assetBindings = next.assetBindings.filter((assetId) => assetId !== id); })}>
            Unbind asset
          </button>
        </details>;
      })}
      {remainingAssets.length > 0 && <Pick label="Bind existing asset" value=""
        values={[{ value: "", label: "Choose an asset…" }, ...remainingAssets.map(({ id }) => id)]}
        onChange={(id) => { if (id) update((next) => next.assetBindings.push(id)); }} />}
    </Section>
    <Section title="Bitcoin exit">
      <button className="button inspector-link" type="button" onClick={() => onSelect({ kind: "exit", id: actor.exit.id })}>
        <Shield size={14} aria-hidden="true" /> Edit unilateral exit <ChevronRight size={14} aria-hidden="true" />
      </button>
    </Section>
    {graph.actors.length > 1 && slots.length === 0 && <div className="inspector-actions">
      <button type="button" className="button" onClick={() => {
        edit((next) => { next.actors.splice(index, 1); });
        onSelect({ kind: "actor", id: graph.actors.find(({ id }) => id !== actor.id)!.id });
      }}><Trash2 size={14} aria-hidden="true" /> Remove actor</button>
    </div>}
  </>;
}

function ExitEditor({ actor, onChange }: {
  actor: ContractActorNode; onChange: (value: ContractActorNode["exit"]) => void;
}) {
  return <>
    <Header title="Unilateral exit" context={actor.name} id={actor.exit.id} />
    <Section title="Bitcoin-enforced conditions">
      <p className="muted">Choose the constructor key that can sign the Bitcoin exit after the delay.</p>
      <Pick label="Exit key" value={actor.exit.key} values={actor.state.filter(({ type }) => type === "pubkey").map(({ name }) => name)}
        onChange={(key) => onChange({ ...actor.exit, key })} />
      <Pick label="Exit delay source" value={actor.exit.delay.kind}
        values={[{ value: "operator", label: "Operator exit delay" }, { value: "seconds", label: "Fixed relative delay" }]}
        onChange={(kind) => onChange({ ...actor.exit, delay: kind === "seconds" ? { kind, seconds: 1024 } : { kind: "operator" } })} />
      {actor.exit.delay.kind === "seconds" && <Field label="Exit delay in seconds" value={actor.exit.delay.seconds} numeric
        onChange={(value) => onChange({ ...actor.exit, delay: { kind: "seconds", seconds: Number(value) } })} />}
      {actor.exit.delay.kind === "seconds" && <p className="muted">Fixed delays use 512-second increments.</p>}
    </Section>
  </>;
}

function Allocations({ label, assets, available, onChange }: {
  label: string; assets: AssetAllocation[]; available: readonly string[]; onChange: (value: AssetAllocation[]) => void;
}) {
  const firstUnused = available.find((id) => !assets.some(({ asset }) => id === asset));
  const update = (i: number, patch: Partial<AssetAllocation>) =>
    onChange(assets.map((entry, j) => j === i ? { ...entry, ...patch } : entry));
  return <div className="inspector-subsection">
    {assets.map((entry, i) => <div className="field-row" key={i}>
      <Pick label={`${label} asset ${i + 1}`} value={entry.asset} values={available}
        onChange={(asset) => update(i, { asset })} />
      <Field label={`${label} asset ${i + 1} amount`} value={entry.amount} numeric
        onChange={(amount) => update(i, { amount })} />
      <Remove label={`Remove ${label.toLowerCase()} asset ${i + 1}`} onClick={() => onChange(assets.filter((_, j) => j !== i))} />
    </div>)}
    {firstUnused !== undefined && <Add onClick={() => onChange([...assets, { asset: firstUnused, amount: "1" }])}>Add asset allocation</Add>}
  </div>;
}

function ArgumentEditor({ label, target, sources, args, onChange }: {
  label: string; target: ContractActorNode | undefined; sources: ContractActorNode[]; args: Value[]; onChange: (args: Value[]) => void;
}) {
  const fields = target?.state ?? [];
  const values = fields.map(({ type }, i) => args[i] ?? initialValue(type, sources));
  return fields.map((field, i) => {
    const value = values[i];
    const literal = initialValue(field.type, []);
    const arg = value.kind === "literal" && literal.kind === "state" ? literal : value;
    const edit = (next: Value) => onChange(values.map((value, j) => j === i ? next : value));
    const references = sources[0]?.state.filter((entry) => entry.type === field.type &&
      sources.every((actor) => actor.state.some((item) => item.name === entry.name && item.type === entry.type)),
    ).map(({ name }) => name) ?? [];
    const prefix = `${label} ${field.name}`;
    const modes = [{ value: "state", label: "Constructor state" }];
    if (literal.kind === "literal") modes.push({ value: "literal", label: "Literal" });
    return <div className="field-row" key={i}>
      <Pick label={`${prefix} source`} value={arg.kind} values={modes}
        onChange={(kind) => edit(kind === "literal" ? literal : { kind: "state", field: references[0] ?? "" })} />
      {arg.kind === "state"
        ? <Pick label={`${prefix} field`} value={arg.field} values={references}
            onChange={(field) => edit({ kind: "state", field })} />
        : field.type === "bool"
          ? <Pick label={`${prefix} value`} value={String(arg.value)} values={["false", "true"]}
              onChange={(value) => edit({ kind: "literal", value: value === "true" })} />
          : <Field label={`${prefix} value`} value={String(arg.value)} numeric={field.type === "int"}
              onChange={(value) => edit({ kind: "literal", value })} />}
    </div>;
  });
}

function preservesInput(edge: TransitionEdge, actor: string) {
  return edge.outputs.some(({ target }) => target.kind === "preserve" && target.actor === actor);
}

function InputEditor({ graph, edge, index, update, edit }: {
  graph: GraphIR; edge: TransitionEdge; index: number;
  update: (value: TransitionInput) => void;
  edit: EditGraph;
}) {
  const slot = edge.inputs[index];
  const preserved = preservesInput(edge, slot.actor);
  const label = `Input ${index}`;
  const actor = graph.actors.find(({ id }) => id === slot.actor);
  const peers = edge.inputs.filter((_, offset) => offset !== index)
    .flatMap(({ actor: id }) => graph.actors.filter((entry) => entry.id === id));
  const state = actor?.state ?? [];
  const keyNames = state.filter(({ type }) => type === "pubkey").map(({ name }) => name);
  const witnessNames = (type?: string) => slot.witness.filter((item) => !type || item.type === type).map(({ name }) => name);
  const patch = (values: Partial<TransitionInput>) => update({ ...slot, ...values });
  const changeWitness = (offset: number, field: Partial<StateField>) => {
    const previous = slot.witness[offset].name;
    const updatedName = (original: string) => original === previous ? field.name ?? original : original;
    patch({
      witness: slot.witness.map((item, i) => i === offset ? { ...item, ...field } : item),
      authorization: { ...slot.authorization, signature: updatedName(slot.authorization.signature) },
      hashlock: slot.hashlock && { ...slot.hashlock, preimage: updatedName(slot.hashlock.preimage) },
      equals: slot.equals?.map((guard) => ({ ...guard, witness: updatedName(guard.witness) })),
    });
  };
  const referencesWitness = (name: string) => name === slot.authorization.signature ||
    name === slot.hashlock?.preimage || slot.equals?.some((guard) => guard.witness === name);
  const witnessName = (prefix: string) => unusedName(prefix, [...state, ...slot.witness].map(({ name }) => name));
  const guardState = state.find(({ type }) => type === "bytes32");
  function toggleHashlock(mode: string) {
    if (mode === "none") {
      patch({ hashlock: undefined });
      return;
    }
    if (!actor) return;
    const preimage = witnessNames("bytes")[0] ?? witnessName("preimage");
    const digest = guardState?.name ?? witnessName("digest");
    edit((next) => {
      const target = next.actors.find(({ id }) => id === actor.id)!;
      const input = next.transitions.find(({ id }) => id === edge.id)!.inputs[index];
      if (!guardState) target.state.push({ name: digest, type: "bytes32" });
      if (!input.witness.some(({ name }) => name === preimage)) input.witness.push({ name: preimage, type: "bytes" });
      input.hashlock = { digest, preimage };
    });
  }
  return <details className="inspector-slot" open>
    <summary>
      <ChevronRight size={13} aria-hidden="true" /><span>{label} <strong>{actor?.name ?? slot.actor}</strong></span>
    </summary>
    <Pick label={`${label} actor`} value={slot.actor} disabled={preserved}
      values={graph.actors.filter(({ id }) => id === slot.actor || !edge.inputs.some((input) => input.actor === id))
        .map(({ id, name }) => ({ value: id, label: name }))}
      onChange={(id) => {
        const nextActor = graph.actors.find((candidate) => candidate.id === id);
        if (nextActor) update({ ...newInput(nextActor), sats: slot.sats, assets: slot.assets });
      }} />
    {preserved && <p className="muted">Reroute outputs that preserve this input before changing its actor.</p>}
    <Field label={`${label} satoshis`} value={slot.sats} numeric onChange={(sats) => patch({ sats })} />
    <Allocations label={label} assets={slot.assets} available={actor?.assetBindings ?? []} onChange={(assets) => patch({ assets })} />
    <Pick label={`${label} peer identity`} value={slot.peer?.kind ?? "none"}
      values={[
        { value: "none", label: "None" }, { value: "asset", label: "Asset credential" },
        { value: "contract", label: "Exact contract script" },
      ]} onChange={(kind) => {
        if (kind === "asset") return patch({ peer: { kind, asset: slot.assets[0]?.asset ?? "" } });
        if (kind === "contract" && actor) return patch({ peer: { kind, arguments: actor.state.map(({ type }) => initialValue(type, peers)) } });
        patch({ peer: undefined });
      }} />
    {slot.peer?.kind === "asset" && <Pick label={`${label} peer asset`} value={slot.peer.asset}
      values={slot.assets.map(({ asset }) => asset)} onChange={(asset) => patch({ peer: { kind: "asset", asset } })} />}
    {slot.peer?.kind === "contract" && <ArgumentEditor label={`${label} peer`} target={actor} sources={peers}
      args={slot.peer.arguments} onChange={(args) => patch({ peer: { kind: "contract", arguments: args } })} />}
    <details className="inspector-subsection">
      <summary>Witness and guards</summary>
      <p className="muted">Choose the constructor key that authorizes this input. The signer supplies its signature when spending.</p>
      <div className="field-row">
        <Pick label={`${label} signing key`} value={slot.authorization.key}
          values={keyNames} onChange={(key) => patch({ authorization: { ...slot.authorization, key } })} />
        <Pick label={`${label} signature witness`} value={slot.authorization.signature}
          values={witnessNames("signature")} onChange={(signature) => patch({ authorization: { ...slot.authorization, signature } })} />
      </div>
      <Pick label={`${label} hashlock`} value={slot.hashlock ? "sha256" : "none"}
        values={[{ value: "none", label: "None" }, { value: "sha256", label: "SHA-256" }]} onChange={toggleHashlock} />
      {slot.hashlock && <div className="field-row">
        <Pick label={`${label} digest state`} value={slot.hashlock.digest}
          values={state.filter(({ type }) => type === "bytes32").map(({ name }) => name)}
          onChange={(digest) => patch({ hashlock: { preimage: slot.hashlock!.preimage, digest } })} />
        <Pick label={`${label} preimage witness`} value={slot.hashlock.preimage}
          values={witnessNames("bytes")} onChange={(preimage) => patch({ hashlock: { preimage, digest: slot.hashlock!.digest } })} />
      </div>}
      <TypedFields fields={slot.witness} label={`${label} witness`} locked={referencesWitness}
        change={changeWitness} remove={(i) => patch({ witness: slot.witness.filter((_, j) => j !== i) })} />
      <Add onClick={() => patch({ witness: [...slot.witness, { name: witnessName("value"), type: "int" }] })}>Add witness</Add>
      {(slot.equals ?? []).map((guard, i) => <div className="field-row" key={i}>
        <Pick label={`${label} equality ${i + 1} state`} value={guard.state} values={state.map(({ name }) => name)}
          onChange={(value) => patch({ equals: slot.equals!.map((item, j) => j === i ? { ...item, state: value } : item) })} />
        <Pick label={`${label} equality ${i + 1} witness`} value={guard.witness} values={witnessNames()}
          onChange={(value) => patch({ equals: slot.equals!.map((item, j) => j === i ? { ...item, witness: value } : item) })} />
        <Remove label={`Remove ${label.toLowerCase()} equality ${i + 1}`}
          onClick={() => patch({ equals: slot.equals?.filter((_, j) => j !== i) })} />
      </div>)}
      <Add disabled={!state.length} onClick={() => {
        const field = state.find((item) => item.type === "int") ?? state[0];
        if (!field) return;
        const witness = witnessNames(field.type)[0] ?? witnessName("value");
        patch({
          equals: [...(slot.equals ?? []), { state: field.name, witness }],
          witness: slot.witness.some(({ name }) => name === witness)
            ? slot.witness : [...slot.witness, { name: witness, type: field.type }],
        });
      }}>Add equality</Add>
    </details>
  </details>;
}

function OutputEditor({ graph, edge, index, update }: {
  graph: GraphIR; edge: TransitionEdge; index: number; update: (value: TransitionOutput) => void;
}) {
  const output = edge.outputs[index];
  const target = output.target;
  const label = `Output ${index}`;
  const sources = edge.inputs.flatMap(({ actor }) => graph.actors.filter(({ id }) => id === actor));
  const recipient = target.kind === "preserve" ? target.actor : target.id;
  const actor = graph.actors.find(({ id }) => id === recipient);
  const options = [
    { value: "actor", label: "New contract state", recipients: graph.actors.filter(({ id }) => !sources.some((source) => source.id === id)) },
    { value: "preserve", label: "Preserve input script", recipients: sources },
    { value: "destination", label: "Taproot destination", recipients: graph.destinations },
  ];
  const recipients = options.find(({ value }) => value === target.kind)?.recipients ?? [];
  function changeTarget(kind: string, id: string) {
    if (kind === "actor") {
      const next = graph.actors.find((candidate) => candidate.id === id);
      if (next) update({ ...output, target: { kind, id, arguments: next.state.map(({ type }) => initialValue(type, sources)) } });
      return;
    }
    update({ ...output, target: kind === "destination" ? { kind, id } : { kind: "preserve", actor: id } });
  }
  return <details className="inspector-slot" open>
    <summary><ChevronRight size={13} aria-hidden="true" /><span>{label} <strong>{actor?.name ?? recipient}</strong></span></summary>
    <div className="field-row">
      <Pick label={`${label} routing`} value={target.kind}
        values={options.filter(({ value, recipients }) => value === target.kind || recipients.length)}
        onChange={(kind) => {
          const first = options.find(({ value }) => value === kind)?.recipients[0];
          if (first) changeTarget(kind, first.id);
        }} />
      <Pick label={`${label} recipient`} value={recipient}
        values={recipients.map((entry) => ({ value: entry.id, label: "name" in entry ? entry.name : entry.id }))}
        onChange={(id) => changeTarget(target.kind, id)} />
    </div>
    <Field label={`${label} satoshis`} value={output.sats} numeric onChange={(sats) => update({ ...output, sats })} />
    <Allocations label={label} assets={output.assets}
      available={target.kind === "destination" ? graph.assets.map(({ id }) => id) : actor?.assetBindings ?? []}
      onChange={(assets) => update({ ...output, assets })} />
    {target.kind === "actor" && !!actor?.state.length && <>
      <p className="muted">Bind each new constructor field to a value shared by the inputs or enter a literal where supported.</p>
      <ArgumentEditor label={label} target={actor} sources={sources} args={target.arguments}
        onChange={(args) => update({ ...output, target: { ...target, arguments: args } })} />
    </>}
  </details>;
}

const maxSats = 2_100_000_000_000_000n;

function sumSats(slots: readonly { sats: string }[]) {
  let total = 0n;
  for (const { sats } of slots) {
    if (!/^[1-9][0-9]{0,15}(?![\s\S])/.test(sats)) return undefined;
    const amount = BigInt(sats);
    if (amount < 330n || amount > maxSats) return undefined;
    total += amount;
  }
  return total;
}

function formatSats(amount: bigint) {
  return `${amount.toLocaleString("en-US")} ${amount === 1n ? "sat" : "sats"}`;
}

function SpendBalance({ edge }: { edge: TransitionEdge }) {
  const satsIn = sumSats(edge.inputs);
  const satsOut = sumSats(edge.outputs);
  if (satsIn === undefined || satsOut === undefined) {
    return <output className="spend-balance" data-status="invalid" aria-label="Satoshi balance">
      Enter whole amounts from 330 to {maxSats.toLocaleString("en-US")} sats.
    </output>;
  }
  const difference = satsIn - satsOut;
  const withinLimit = satsIn <= maxSats && satsOut <= maxSats;
  const balanced = difference === 0n && withinLimit;
  return <output className="spend-balance" data-status={balanced ? "balanced" : "invalid"} aria-label="Satoshi balance">
    <span>{formatSats(satsIn)} in · {formatSats(satsOut)} out</span>
    <strong>{!withinLimit ? "Total exceeds the Bitcoin supply limit"
      : difference === 0n ? "Balanced"
        : difference > 0n ? `Add ${formatSats(difference)} to outputs`
          : `Remove ${formatSats(-difference)} from outputs`}</strong>
  </output>;
}

function EdgeEditor({ graph, index, edit, onSelect }: {
  graph: GraphIR; index: number; edit: EditGraph;
  onSelect: InspectorProps["onSelect"];
}) {
  const edge = graph.transitions[index];
  const update = (change: (next: TransitionEdge) => void) => edit((next) => change(next.transitions[index]));
  const nextActor = graph.actors.find(({ id }) => !edge.inputs.some((input) => input.actor === id));
  const source = graph.actors.find(({ id }) => id === edge.inputs[0]?.actor);
  const time = edge.notBefore;
  const timeFields = source?.state.filter(({ name, type }) => type === "int" && edge.inputs.every(({ actor }) =>
    graph.actors.some((entry) => entry.id === actor && entry.state.some((field) => field.name === name && field.type === "int")),
  )).map(({ name }) => name) ?? [];
  return <>
    <Header title={edge.name || "Unnamed spend"} context="Operator-enforced spend" id={edge.id} />
    <Section title="Transition">
      <SpendBalance edge={edge} />
      <div className="field-row">
        <Field label="Function name" value={edge.name} onChange={(name) => update((value) => { value.name = name; })} />
        <Pick label="Timelock" value={typeof time === "object" ? "state" : time === undefined ? "none" : "absolute"}
          values={[
            { value: "none", label: "None" }, { value: "absolute", label: "Unix time" },
            { value: "state", label: "Constructor state" },
          ]}
          onChange={(kind) => update((value) => {
            value.notBefore = kind === "state" ? { kind, field: timeFields[0] ?? "" }
              : kind === "absolute" ? 1_800_000_000 : undefined;
          })} />
      </div>
      {typeof time === "number" && <Field label="Earliest Unix time" value={time} numeric
        onChange={(value) => update((next) => { next.notBefore = Number(value); })} />}
      {typeof time === "object" && <Pick label="Timelock constructor field" value={time.field} values={timeFields}
        onChange={(field) => update((next) => { next.notBefore = { kind: "state", field }; })} />}
    </Section>
    <Section title={`Inputs (${edge.inputs.length})`} action={nextActor && <Add onClick={() => update((next) => next.inputs.push(newInput(nextActor)))}>Add input</Add>}>
      <p className="muted">Set the exact amount this spend takes from each contract.
        {edge.inputs.length > 1 ? " Use an exact contract script or a unique asset credential to identify each input."
          : !nextActor ? " Add a Contract actor from the palette to spend two contracts together." : ""}</p>
      {edge.inputs.map((slot, i) => <div className="inspector-slot-row" key={i}>
        <InputEditor graph={graph} edge={edge} index={i} edit={edit} update={(value) => update((next) => { next.inputs[i] = value; })} />
        {edge.inputs.length > 1 && <Remove label={`Remove input ${i}`} disabled={preservesInput(edge, slot.actor)}
          onClick={() => update((next) => { next.inputs.splice(i, 1); })} />}
      </div>)}
    </Section>
    <Section title={`Outputs (${edge.outputs.length})`} action={source && <Add onClick={() => update((next) => next.outputs.push({
      target: { kind: "preserve", actor: source.id }, sats: "330", assets: [],
    }))}>Add output</Add>}>
      <p className="muted">Choose where the funds go and set each output amount.
        {!graph.destinations.length && " Add a Destination from the palette to pay an external Taproot key."}</p>
      {edge.outputs.map((_, i) => <div className="inspector-slot-row" key={i}>
        <OutputEditor graph={graph} edge={edge} index={i} update={(value) => update((next) => { next.outputs[i] = value; })} />
        {edge.outputs.length > 1 && <Remove label={`Remove output ${i}`} onClick={() => update((next) => { next.outputs.splice(i, 1); })} />}
      </div>)}
    </Section>
    <div className="inspector-actions">
      <Remove label="Remove transition" onClick={() => {
        edit((next) => { next.transitions.splice(index, 1); });
        onSelect({ kind: "actor", id: source?.id ?? graph.actors[0].id });
      }} />
    </div>
  </>;
}

export function Inspector({ graph, selection, onChange, onSelect, issues }: InspectorProps) {
  if (!selection) return <div className="inspector inspector-empty"><h2>Inspector</h2><p className="muted">Select a node or path to edit its properties.</p></div>;
  const edit = (update: (draft: GraphIR) => void) => {
    const draft = structuredClone(graph);
    update(draft);
    onChange(draft);
  };
  const actorIndex = graph.actors.findIndex((actor) => actor.id === selection.id || actor.exit.id === selection.id);
  const edgeIndex = graph.transitions.findIndex(({ id }) => id === selection.id);
  const destinationIndex = graph.destinations.findIndex(({ id }) => id === selection.id);
  const localIssues = issues.filter(({ ids }) => ids.includes(selection.id) || ids.length === 0);
  return <aside className="inspector" aria-label="Inspector">
    {localIssues.length > 0 && <div className="inspector-issues" aria-live="polite">
      {localIssues.map((issue, i) => <div className="inline-issue" data-severity={issue.severity} key={i}>
        <CircleAlert size={14} aria-hidden="true" /><span>{issue.message}</span>
      </div>)}
    </div>}
    {selection.kind === "actor" && actorIndex >= 0 && <ActorEditor graph={graph} index={actorIndex} edit={edit} onSelect={onSelect} />}
    {selection.kind === "exit" && actorIndex >= 0 && <ExitEditor actor={graph.actors[actorIndex]}
      onChange={(value) => edit((next) => { next.actors[actorIndex].exit = value; })} />}
    {selection.kind === "transition" && edgeIndex >= 0 &&
      <EdgeEditor graph={graph} index={edgeIndex} edit={edit} onSelect={onSelect} />}
    {selection.kind === "destination" && destinationIndex >= 0 && <>
      <Header title="Taproot destination" context="External output" id={selection.id} />
      <Section title="Routing">
        <Field label="Taproot output key" value={graph.destinations[destinationIndex].outputKey} multiline
          onChange={(value) => edit((next) => { next.destinations[destinationIndex].outputKey = value; })} />
        <p className="muted">Enter the final 32-byte Taproot output key in hex. Then select this destination under a spend’s output Routing.</p>
      </Section>
      {!graph.transitions.some(({ outputs }) => outputs.some(({ target }) => target.kind === "destination" && target.id === selection.id)) &&
        <div className="inspector-actions">
          <button type="button" className="button" onClick={() => {
            edit((next) => { next.destinations.splice(destinationIndex, 1); });
            onSelect({ kind: "actor", id: graph.actors[0].id });
          }}><Trash2 size={14} aria-hidden="true" /> Remove destination</button>
        </div>}
    </>}
  </aside>;
}
