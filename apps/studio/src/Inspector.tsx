import type { ReactNode } from "react";
import { ArrowDownRight, ChevronRight, CircleAlert, FlaskConical, Plus, Shield, Trash2 } from "lucide-react";
import type {
  AssetAllocation, ContractActorNode, GraphIR, StateField, TransitionEdge,
  TransitionInput, TransitionOutput, Value,
} from "@arkade-os/compiler-ir";
import type { Selection, StudioIssue } from "./model";
import { initialValue, newInput, unusedName } from "./primitives";

type Option = { value: string; label: string };
type InspectorProps = {
  graph: GraphIR;
  selection: Selection | null;
  onChange: (graph: GraphIR) => void;
  onSelect: (selection: Selection) => void;
  issues: readonly StudioIssue[];
  onSimulate: (transitionId: string) => void;
};

function Field({ label, value, onChange, multiline, numeric }: {
  label: string; value: string | number; onChange: (value: string) => void;
  multiline?: boolean; numeric?: boolean;
}) {
  return <label className="field">
    <span>{label}</span>
    {multiline
      ? <textarea className="control" value={value} onChange={(event) => onChange(event.target.value)} rows={2} spellCheck={false} />
      : <input className="control" value={value} onChange={(event) => {
          const draft = event.target.value;
          if (typeof value !== "number" || /^\d*$/.test(draft)) onChange(draft);
        }}
          inputMode={numeric ? "numeric" : undefined} spellCheck={false} />}
  </label>;
}

function Pick({ label, value, values, onChange }: {
  label: string; value: string; values: readonly (Option | string)[]; onChange: (value: string) => void;
}) {
  const options = values.map((option) => typeof option === "string" ? { value: option, label: option } : option);
  if (!options.some((option) => option.value === value)) options.unshift({ value, label: value || "Choose…" });
  return <label className="field">
    <span>{label}</span>
    <select className="control" aria-label={label} value={value} onChange={(event) => onChange(event.target.value)}>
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

function SharedTypes({ graph, edit }: { graph: GraphIR; edit: (update: (next: GraphIR) => void) => void }) {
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
        {struct.fields.map((field, j) => <div key={j} className="field-row">
          <Field label={`Struct ${i + 1} field ${j + 1} name`} value={field.name}
            onChange={(name) => update((type) => { type.fields[j].name = name; })} />
          <Field label={`Struct ${i + 1} field ${j + 1} type`} value={field.type}
            onChange={(fieldType) => update((type) => { type.fields[j].type = fieldType; })} />
          <Remove label={`Remove struct ${i + 1} field ${j + 1}`} disabled={struct.fields.length === 1}
            onClick={() => update((type) => { type.fields.splice(j, 1); })} />
        </div>)}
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
  graph: GraphIR; index: number; edit: (update: (next: GraphIR) => void) => void; onSelect: InspectorProps["onSelect"];
}) {
  const actor = graph.actors[index];
  const update = (change: (next: ContractActorNode) => void) => edit((next) => change(next.actors[index]));
  const editField = (i: number, field: StateField) => update((next) => { next.state[i] = field; });
  const canRemove = graph.actors.length > 1 && !graph.transitions.some(({ inputs, outputs }) =>
    inputs.some((slot) => slot.actor === actor.id) ||
    outputs.some(({ target }) => target.kind === "actor" && target.id === actor.id ||
      target.kind === "preserve" && target.actor === actor.id),
  );
  const remainingAssets = graph.assets.filter(({ id }) => !actor.assetBindings.includes(id));
  const bindsAsset = (asset: string) => graph.transitions.some(({ inputs, outputs }) =>
    inputs.some((slot) => slot.actor === actor.id && slot.assets.some((entry) => entry.asset === asset)) ||
    outputs.some((slot) => (slot.target.kind === "actor" && slot.target.id === actor.id ||
      slot.target.kind === "preserve" && slot.target.actor === actor.id) &&
      slot.assets.some((entry) => entry.asset === asset)),
  );
  return <>
    <Header title={actor.name || "Unnamed actor"} context="Contract actor" id={actor.id} />
    <Section title="Constructor">
      <Field label="Contract name" value={actor.name} onChange={(name) => update((next) => { next.name = name; })} />
      {actor.state.map((field, i) => <div className="field-row" key={i}>
        <Field label={`State ${i + 1} name`} value={field.name} onChange={(name) => editField(i, { ...field, name })} />
        <Field label={`State ${i + 1} type`} value={field.type} onChange={(type) => editField(i, { ...field, type })} />
        <Remove label={`Remove state field ${i + 1}`} onClick={() => update((next) => { next.state.splice(i, 1); })} />
      </div>)}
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
          <button className="button" type="button" disabled={bindsAsset(id)}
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
    {canRemove && <div className="inspector-actions">
      <button type="button" className="button" onClick={() => {
        edit((next) => { next.actors.splice(index, 1); });
        onSelect({ kind: "actor", id: graph.actors.find(({ id }) => id !== actor.id)!.id });
      }}><Trash2 size={14} aria-hidden="true" /> Remove actor</button>
    </div>}
  </>;
}

function ExitEditor({ actor, onChange, onSimulate }: {
  actor: ContractActorNode; onChange: (value: ContractActorNode["exit"]) => void; onSimulate: InspectorProps["onSimulate"];
}) {
  return <>
    <Header title="Unilateral exit" context={actor.name} id={actor.exit.id} />
    <Section title="Bitcoin-enforced conditions">
      <Pick label="Exit key" value={actor.exit.key} values={actor.state.filter(({ type }) => type === "pubkey").map(({ name }) => name)}
        onChange={(key) => onChange({ ...actor.exit, key })} />
      <Pick label="Exit delay source" value={actor.exit.delay.kind}
        values={[{ value: "operator", label: "Operator exit delay" }, { value: "seconds", label: "Fixed relative delay" }]}
        onChange={(kind) => onChange({ ...actor.exit, delay: kind === "seconds" ? { kind, seconds: 1024 } : { kind: "operator" } })} />
      {actor.exit.delay.kind === "seconds" && <Field label="Exit delay in seconds" value={actor.exit.delay.seconds} numeric
        onChange={(value) => onChange({ ...actor.exit, delay: { kind: "seconds", seconds: Number(value) } })} />}
      <p className="muted">Use a constructor key controlled by the intended signer. Fixed delays use 512-second increments.</p>
    </Section>
    <div className="inspector-actions">
      <button className="button inspector-simulate" type="button" onClick={() => onSimulate(actor.exit.id)}>
        <FlaskConical size={15} aria-hidden="true" /> Simulate exit <ArrowDownRight size={13} aria-hidden="true" />
      </button>
    </div>
  </>;
}

function Allocations({ label, assets, available, onChange }: {
  label: string; assets: AssetAllocation[]; available: readonly string[]; onChange: (value: AssetAllocation[]) => void;
}) {
  const firstUnused = available.find((id) => !assets.some(({ asset }) => id === asset));
  return <div className="inspector-subsection">
    {assets.map((entry, i) => <div className="field-row" key={i}>
      <Pick label={`${label} asset ${i + 1}`} value={entry.asset} values={available}
        onChange={(asset) => onChange(assets.map((item, j) => j === i ? { ...item, asset } : item))} />
      <Field label={`${label} asset ${i + 1} amount`} value={entry.amount} numeric
        onChange={(amount) => onChange(assets.map((item, j) => j === i ? { ...item, amount } : item))} />
      <Remove label={`Remove ${label.toLowerCase()} asset ${i + 1}`} onClick={() => onChange(assets.filter((_, j) => j !== i))} />
    </div>)}
    {firstUnused !== undefined && <Add onClick={() => onChange([...assets, { asset: firstUnused, amount: "1" }])}>Add asset allocation</Add>}
  </div>;
}

function ArgumentEditor({ label, target, sources, args, onChange }: {
  label: string; target: ContractActorNode | undefined; sources: ContractActorNode[]; args: Value[]; onChange: (args: Value[]) => void;
}) {
  if (!target) return null;
  function editArgument(index: number, value: Value) {
    const next = target!.state.map((field, i) => i === index ? value : (args[i] ?? initialValue(field.type, sources)));
    onChange(next);
  }
  return target.state.map((field, i) => {
    const arg = args[i] ?? initialValue(field.type, sources);
    const references = sources[0]?.state.filter((entry) => entry.type === field.type &&
      sources.every((actor) => actor.state.some((item) => item.name === entry.name && item.type === entry.type)),
    ).map(({ name }) => name) ?? [];
    const prefix = `${label} ${field.name}`;
    return <div className="field-row" key={i}>
      <Pick label={`${prefix} source`} value={arg.kind}
        values={[{ value: "state", label: "Constructor state" }, { value: "literal", label: "Literal" }]}
        onChange={(kind) => editArgument(i, kind === "literal" ? initialValue(field.type, []) : { kind: "state", field: references[0] ?? "" })} />
      {arg.kind === "state"
        ? <Pick label={`${prefix} field`} value={arg.field} values={references}
            onChange={(field) => editArgument(i, { kind: "state", field })} />
        : field.type === "bool"
          ? <Pick label={`${prefix} value`} value={String(arg.value)} values={["false", "true"]}
              onChange={(value) => editArgument(i, { kind: "literal", value: value === "true" })} />
          : <Field label={`${prefix} value`} value={String(arg.value)} numeric={field.type === "int"}
              onChange={(value) => editArgument(i, { kind: "literal", value })} />}
    </div>;
  });
}

function InputEditor({ graph, edge, index, update, edit }: {
  graph: GraphIR; edge: TransitionEdge; index: number;
  update: (value: TransitionInput) => void;
  edit: (change: (graph: GraphIR) => void) => void;
}) {
  const slot = edge.inputs[index];
  const label = `Input ${index}`;
  const actor = graph.actors.find(({ id }) => id === slot.actor);
  const peers = edge.inputs.filter((_, offset) => offset !== index)
    .flatMap(({ actor: id }) => graph.actors.filter((entry) => entry.id === id));
  const state = actor?.state ?? [];
  const keyNames = state.filter(({ type }) => type === "pubkey").map(({ name }) => name);
  const witnessNames = (type?: string) => slot.witness.filter((item) => !type || item.type === type).map(({ name }) => name);
  const patch = (values: Partial<TransitionInput>) => update({ ...slot, ...values });
  const renameWitness = (offset: number, name: string) => {
    const previous = slot.witness[offset].name;
    const updatedName = (original: string) => original === previous ? name : original;
    patch({
      witness: slot.witness.map((item, i) => i === offset ? { ...item, name } : item),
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
      patch({
        hashlock: undefined,
        witness: slot.witness.filter(({ name }) => name !== slot.hashlock?.preimage ||
          slot.equals?.some((guard) => guard.witness === name)),
      });
      return;
    }
    if (!actor) return;
    const preimage = witnessNames("bytes")[0] ?? witnessName("preimage");
    const digest = guardState?.name ?? unusedName("digest", [...state, ...slot.witness].map(({ name }) => name));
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
    <Pick label={`${label} actor`} value={slot.actor}
      values={graph.actors.filter(({ id }) => id === slot.actor || !edge.inputs.some((input) => input.actor === id))
        .map(({ id, name }) => ({ value: id, label: name }))}
      onChange={(id) => {
        const nextActor = graph.actors.find((candidate) => candidate.id === id);
        if (nextActor) update({ ...newInput(nextActor), sats: slot.sats, assets: slot.assets });
      }} />
    <Field label={`${label} satoshis`} value={slot.sats} numeric onChange={(sats) => patch({ sats })} />
    <Allocations label={label} assets={slot.assets} available={actor?.assetBindings ?? []} onChange={(assets) => patch({ assets })} />
    <Pick label={`${label} peer identity`} value={slot.peer?.kind ?? "none"}
      values={[
        { value: "none", label: "None" }, { value: "asset", label: "Asset credential" },
        { value: "contract", label: "Exact contract script" },
      ]} onChange={(kind) => {
        if (kind === "asset") {
          patch({ peer: { kind: "asset", asset: slot.assets[0]?.asset ?? "" } });
        } else if (kind === "contract" && actor) {
          patch({ peer: { kind: "contract", arguments: actor.state.map(({ type }) => initialValue(type, peers)) } });
        } else {
          patch({ peer: undefined });
        }
      }} />
    {slot.peer?.kind === "asset" && <Pick label={`${label} peer asset`} value={slot.peer.asset}
      values={slot.assets.map(({ asset }) => asset)} onChange={(asset) => patch({ peer: { kind: "asset", asset } })} />}
    {slot.peer?.kind === "contract" && <ArgumentEditor label={`${label} peer`} target={actor} sources={peers}
      args={slot.peer.arguments} onChange={(args) => patch({ peer: { kind: "contract", arguments: args } })} />}
    <details className="inspector-subsection">
      <summary>Witness and guards</summary>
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
      {slot.witness.map((witness, offset) => <div className="field-row" key={offset}>
        <Field label={`${label} witness ${offset + 1} name`} value={witness.name} onChange={(name) => renameWitness(offset, name)} />
        <Field label={`${label} witness ${offset + 1} type`} value={witness.type}
          onChange={(type) => patch({ witness: slot.witness.map((item, i) => i === offset ? { ...item, type } : item) })} />
        <Remove label={`Remove ${label.toLowerCase()} witness ${offset + 1}`} disabled={referencesWitness(witness.name)}
          onClick={() => patch({ witness: slot.witness.filter((_, i) => i !== offset) })} />
      </div>)}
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
  const options: readonly [string, readonly Option[]][] = [
    ["actor", graph.actors.filter(({ id }) => !sources.some((source) => source.id === id))
      .map(({ id, name }) => ({ value: id, label: name }))],
    ["preserve", sources.map(({ id, name }) => ({ value: id, label: name }))],
    ["destination", graph.destinations.map(({ id }) => ({ value: id, label: id }))],
  ];
  const recipients = options.find(([kind]) => kind === target.kind)?.[1] ?? [];
  function changeTarget(kind: string, id: string) {
    if (kind === "actor") {
      const next = graph.actors.find((candidate) => candidate.id === id);
      if (next) update({ ...output, target: { kind, id, arguments: next.state.map(({ type }) => initialValue(type, sources)) } });
    } else if (kind === "destination") {
      update({ ...output, target: { kind, id } });
    } else {
      update({ ...output, target: { kind: "preserve", actor: id } });
    }
  }
  return <details className="inspector-slot" open>
    <summary><ChevronRight size={13} aria-hidden="true" /><span>{label} <strong>{actor?.name ?? recipient}</strong></span></summary>
    <div className="field-row">
      <Pick label={`${label} routing`} value={target.kind}
        values={[
          { value: "actor", label: "New contract state" }, { value: "preserve", label: "Preserve input script" },
          { value: "destination", label: "Taproot destination" },
        ].filter(({ value }) => value === target.kind || options.some(([kind, list]) => value === kind && list.length))}
        onChange={(kind) => {
          const first = options.find(([value]) => value === kind)?.[1][0];
          if (first) changeTarget(kind, first.value);
        }} />
      <Pick label={`${label} recipient`} value={recipient} values={recipients}
        onChange={(id) => changeTarget(target.kind, id)} />
    </div>
    <Field label={`${label} satoshis`} value={output.sats} numeric onChange={(sats) => update({ ...output, sats })} />
    <Allocations label={label} assets={output.assets}
      available={target.kind === "destination" ? graph.assets.map(({ id }) => id) : actor?.assetBindings ?? []}
      onChange={(assets) => update({ ...output, assets })} />
    {target.kind === "actor" && <ArgumentEditor label={label} target={actor} sources={sources} args={target.arguments}
      onChange={(args) => update({ ...output, target: { ...target, arguments: args } })} />}
  </details>;
}

function EdgeEditor({ graph, index, edit, onSimulate, onSelect }: {
  graph: GraphIR; index: number; edit: (update: (next: GraphIR) => void) => void; onSimulate: InspectorProps["onSimulate"];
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
      {edge.inputs.map((slot, i) => <div className="inspector-slot-row" key={i}>
        <InputEditor graph={graph} edge={edge} index={i} edit={edit} update={(value) => update((next) => { next.inputs[i] = value; })} />
        {edge.inputs.length > 1 && <Remove label={`Remove input ${i}`} disabled={edge.outputs.some(
          ({ target }) => target.kind === "preserve" && target.actor === slot.actor,
        )} onClick={() => update((next) => { next.inputs.splice(i, 1); })} />}
      </div>)}
    </Section>
    <Section title={`Outputs (${edge.outputs.length})`} action={source && <Add onClick={() => update((next) => next.outputs.push({
      target: { kind: "preserve", actor: source.id }, sats: "330", assets: [],
    }))}>Add output</Add>}>
      {edge.outputs.map((_, i) => <div className="inspector-slot-row" key={i}>
        <OutputEditor graph={graph} edge={edge} index={i} update={(value) => update((next) => { next.outputs[i] = value; })} />
        {edge.outputs.length > 1 && <Remove label={`Remove output ${i}`} onClick={() => update((next) => { next.outputs.splice(i, 1); })} />}
      </div>)}
    </Section>
    <div className="inspector-actions">
      <button className="button inspector-simulate" type="button" onClick={() => onSimulate(edge.id)}>
        <FlaskConical size={15} aria-hidden="true" /> Simulate spend <ArrowDownRight size={13} aria-hidden="true" />
      </button>
      <Remove label="Remove transition" onClick={() => {
        edit((next) => { next.transitions.splice(index, 1); });
        onSelect({ kind: "actor", id: source?.id ?? graph.actors[0].id });
      }} />
    </div>
  </>;
}

export function Inspector({ graph, selection, onChange, onSelect, issues, onSimulate }: InspectorProps) {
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
    {selection.kind === "exit" && actorIndex >= 0 && <ExitEditor actor={graph.actors[actorIndex]} onSimulate={onSimulate}
      onChange={(value) => edit((next) => { next.actors[actorIndex].exit = value; })} />}
    {selection.kind === "transition" && edgeIndex >= 0 &&
      <EdgeEditor graph={graph} index={edgeIndex} edit={edit} onSimulate={onSimulate} onSelect={onSelect} />}
    {selection.kind === "destination" && destinationIndex >= 0 && <>
      <Header title="Taproot destination" context="External output" id={selection.id} />
      <Section title="Routing">
        <Field label="Taproot output key" value={graph.destinations[destinationIndex].outputKey} multiline
          onChange={(value) => edit((next) => { next.destinations[destinationIndex].outputKey = value; })} />
        <p className="muted">Use the final x-only output key, including any Taproot tweak.</p>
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
