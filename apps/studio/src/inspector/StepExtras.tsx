import { useState } from "react";
import { assetFlows, flowKind, validateAssets } from "../engine/assets.ts";
import { hex, unhex } from "../engine/bytes.ts";
import { decodePacket, encodeFields, formatOf, formats } from "../engine/packets.ts";
import { onchainStep, unused, type Step, type StudioDoc } from "../engine/plan.ts";
import type { SimulationReport } from "../engine/simulate.ts";
import { CheckRows } from "../Simulation";
import { inputLabel, pathLookup } from "../view";
import { Add, Chip, DraftField, Field, Pick, refocus, Remove, Section, type InspectorContext } from "./common";

const stepOf = (draft: StudioDoc, id: string) => draft.steps.find((step) => step.id === id)!;

export function AssetOperations({ context, step, report }: { context: InspectorContext; step: Step; report?: SimulationReport }) {
  const { doc, workspace, update } = context;
  const [issue, setIssue] = useState<{ label: string; units: string; control: string; output: string; outputs: number }>();
  // Removing an output moves the ones after it, so an output picked before that is picked again.
  if (issue && issue.outputs !== step.outputs.length) setIssue({ ...issue, outputs: step.outputs.length, ...(step.outputs.length < issue.outputs ? { output: "" } : {}) });
  const [chosen, setChosen] = useState({ reissue: "", burn: "" });
  const flows = report?.flows ?? assetFlows(doc, step);
  const held = flows.filter((flow) => flow.in > 0n);
  // Only an asset with a control asset can be reissued.
  const reissuable = doc.assets.filter(({ id, origin, control }) => control !== undefined && !(origin.kind === "issued" && origin.step === step.id) &&
    !step.ops.some((op) => op.asset === id && op.kind !== "burn"));
  const verdicts = validateAssets(flows, doc.assets);
  const lookup = pathLookup(doc, workspace, step);
  const contractRules = step.inputs.flatMap((input, index) => (lookup(input)?.statements ?? []).filter(({ topics }) => topics.includes("assets"))
    .map((statement) => ({ input: index, statement })));
  const edit = (change: (target: Step, draft: StudioDoc) => void) => update((draft) => change(stepOf(draft, step.id), draft));
  const allocate = (target: Step, asset: string, output: number, amount: bigint) => {
    const slot = target.outputs[output];
    if (!slot) return;
    const entry = slot.assets.find((allocation) => allocation.asset === asset);
    if (entry) entry.amount = String(BigInt(entry.amount || "0") + amount); else slot.assets.push({ asset, amount: String(amount) });
  };
  const outputs = step.outputs.map((_, index) => ({ value: String(index), label: `Output ${index}` }));
  return <Section title="Asset operations" label="Asset operations">
    <p className="muted">Units, not sats. Studio asks each asset to satisfy <strong>input + issued = output + burned</strong> in this transaction, so no unit appears or disappears unnoticed.
      The asset protocol itself rejects only outputs above inputs without the control asset.</p>
    {!flows.length && <p className="muted">This transaction moves no assets.</p>}
    {flows.map((flow) => {
      const balanced = flow.in + flow.issued === flow.out + flow.burned;
      const kind = flowKind(flow);
      const control = doc.assets.find(({ id }) => id === flow.control);
      // Balanced units can still break an asset protocol rule, such as a reissue with no control asset.
      const rejected = verdicts.some(({ passed, asset }) => !passed && asset === flow.asset);
      return <div className="inspector-slot asset-flow" key={flow.asset} data-balanced={balanced}>
        <div className="slot-title"><span><strong>{flow.label}</strong> <Chip tone={kind === "transfer" ? "neutral" : kind === "burn" ? "bitcoin" : "operator"}>{kind}</Chip></span>
          <Chip tone={balanced && !rejected ? "set" : "unresolved"}>{!balanced ? "unbalanced" : rejected ? "rejected by the asset protocol" : "balanced"}</Chip></div>
        <output className="asset-equation" aria-label={`${flow.label} balance`}>
          {String(flow.in)} input + {String(flow.issued)} issued = {String(flow.out)} output + {String(flow.burned)} burned
        </output>
        <p className="muted">
          {flow.inputs.length ? `From ${flow.inputs.map(({ index, amount }) => `input ${index} (${inputLabel(doc, workspace, step.inputs[index])}): ${amount}`).join(", ")}.` : "No input carries it."}{" "}
          {flow.outputs.length ? `To ${flow.outputs.map(({ index, amount }) => `output ${index}: ${amount}`).join(", ")}.` : "No output receives it."}
        </p>
        <p className="muted">{flow.fresh ? "Draft reference: issued here. Its ID is this transaction's ID and its group index, known once the genesis transaction exists."
          : "An existing asset, referenced by ID."}{report?.flows.find(({ asset }) => asset === flow.asset)?.id ? <> Simulated ID <code>{report.flows.find(({ asset }) => asset === flow.asset)!.id}</code>.</> : null}</p>
        <p className="muted">{control ? `Supply controlled by ${control.label}: a reissue must spend ${control.label} in the same transaction.` : "Fixed supply: it has no control asset, so it can never be reissued."}</p>
        {step.ops.map((op, index) => (op.asset === flow.asset ? <div className="field-row" key={index} data-op={`${op.asset}:${op.kind}`}>
          <Field label={`${flow.label} ${op.kind} units`} value={op.amount} numeric onChange={(amount) => edit((target) => { target.ops[index].amount = amount; })} />
          <Remove label={`Remove ${op.kind} of ${flow.label}`} onClick={(event) => {
            refocus(event.currentTarget, ".next-actions > .inspector-add");
            edit((target) => { target.ops.splice(index, 1); });
          }} />
        </div> : null))}
      </div>;
    })}
    {flows.length > 0 && <p className="muted">An asset ID reads txid:group index, with the txid in display byte order, as the asset packet stores it.
      An <code>AssetId</code> literal in Arkade source holds the reversed bytes.</p>}
    <div className="next-actions">
      <Add onClick={() => setIssue({ label: unused("TOKEN", doc.assets.map(({ label }) => label)), units: "1000", control: "", output: "0", outputs: step.outputs.length })}>Issue new asset</Add>
    </div>
    {reissuable.length > 0 && <div className="field-row">
      <Pick label="Asset to reissue" value={chosen.reissue} values={[{ value: "", label: "Reissue an existing asset…" }, ...reissuable.map(({ id, label }) => ({ value: id, label }))]}
        onChange={(reissue) => setChosen({ ...chosen, reissue })} />
      <button type="button" className="button pick-commit" disabled={!chosen.reissue} onClick={(event) => {
        edit((target) => { target.ops.push({ asset: chosen.reissue, kind: "reissue", amount: "1" }); allocate(target, chosen.reissue, 0, 1n); });
        setChosen({ ...chosen, reissue: "" });
        refocus(event.currentTarget, `[data-op="${chosen.reissue}:reissue"] input`, 'select[aria-label="Asset to reissue"]');
      }}>Reissue</button>
    </div>}
    {held.length > 0 && <div className="field-row">
      <Pick label="Asset to burn" value={chosen.burn} values={[{ value: "", label: "Burn units of…" }, ...held.map(({ asset, label }) => ({ value: asset, label }))]}
        onChange={(burn) => setChosen({ ...chosen, burn })} />
      <button type="button" className="button pick-commit" disabled={!chosen.burn} onClick={(event) => {
        edit((target) => { target.ops.push({ asset: chosen.burn, kind: "burn", amount: "1" }); });
        setChosen({ ...chosen, burn: "" });
        refocus(event.currentTarget, `[data-op="${chosen.burn}:burn"] input`, 'select[aria-label="Asset to burn"]');
      }}>Burn</button>
    </div>}
    {issue && <form className="inspector-slot" aria-label="Issue new asset" onSubmit={(event) => {
      event.preventDefault();
      if (issue.output === "" || !step.outputs[Number(issue.output)]) return;
      edit((target, draft) => {
        const taken = draft.assets.map(({ id }) => id);
        const id = unused("asset-", taken);
        let control = issue.control || undefined;
        if (control === "new") {
          control = unused("asset-", [...taken, id]);
          draft.assets.push({ id: control, label: unused("CTRL", draft.assets.map(({ label }) => label)), origin: { kind: "issued", step: step.id } });
          target.ops.push({ asset: control, kind: "issue", amount: "1" });
          allocate(target, control, Number(issue.output), 1n);
        }
        draft.assets.push({ id, label: issue.label, origin: { kind: "issued", step: step.id }, ...(control ? { control } : {}) });
        target.ops.push({ asset: id, kind: "issue", amount: issue.units || "1" });
        allocate(target, id, Number(issue.output), BigInt(issue.units || "1"));
      });
      setIssue(undefined);
    }}>
      <Field label="Asset label (draft reference)" value={issue.label} onChange={(label) => setIssue({ ...issue, label })} />
      <Field label="Initial units" value={issue.units} numeric onChange={(units) => setIssue({ ...issue, units })} />
      <Pick label="Supply" value={issue.control} onChange={(control) => setIssue({ ...issue, control })} values={[
        { value: "", label: "Fixed supply (no control asset)" }, { value: "new", label: "Controlled by a new control asset issued here" },
        ...doc.assets.map(({ id, label }) => ({ value: id, label: `Controlled by ${label}` })),
      ]} />
      <Pick label="Receiving output" value={issue.output} values={issue.output === "" ? [{ value: "", label: "Choose the receiving output…" }, ...outputs] : outputs}
        onChange={(output) => setIssue({ ...issue, output })} />
      <div className="next-actions"><button type="submit" className="button primary" disabled={issue.output === ""}>Issue</button>
        <button type="button" className="button" onClick={() => setIssue(undefined)}>Cancel</button></div>
    </form>}
    {report && flows.length > 0 && <>
      <h4>Who enforces what</h4>
      <p className="muted">{onchainStep(doc, step) ? "Asset protocol. The operator cosigns an onchain transaction without checking it yet, and that support is planned:" : "Asset protocol, checked by the operator:"}</p>
      <CheckRows checks={report.checks.filter(({ layer }) => layer === "asset")} />
      <p className="muted">{contractRules.length ? "Contract, in the spent paths:" : "Contract: no spent path checks assets, so only the protocol rules apply."}</p>
      {contractRules.map(({ input, statement }, index) => <p className="rule" key={index}><strong>Input {input}</strong><code>{statement.text}</code></p>)}
      <p className="muted">Plan, still to settle:</p>
      <CheckRows checks={report.checks.filter(({ layer, status, label }) => layer === "plan" && status !== "pass" && /asset|unit|issue|burn/i.test(label))} />
      {report.packets.filter(({ kind }) => kind === "asset").map((packet) => <details className="inspector-subsection" key={packet.type}>
        <summary>Asset packet preview: type 0, {flows.length} group(s), {packet.hex.length / 2} bytes</summary>
        <ol className="summary-list">{flows.map((flow, index) => <li key={flow.asset}>Group {index}: {flow.label}, {flow.fresh ? "fresh issuance, no asset ID" : "existing asset ID"}, {flow.inputs.length} input record(s), {flow.outputs.length} output record(s)</li>)}</ol>
        <code className="bytes">{packet.hex}</code>
      </details>)}
    </>}
  </Section>;
}

export function Extensions({ context, step, report }: { context: InspectorContext; step: Step; report?: SimulationReport }) {
  const { doc, workspace, update, revealSource } = context;
  const edit = (change: (target: Step) => void) => update((draft) => change(stepOf(draft, step.id)));
  const lookup = pathLookup(doc, workspace, step);
  const continuity = step.inputs.flatMap((input, index) => (lookup(input)?.statements ?? [])
    .filter(({ topics, rules }) => topics.includes("packets") || rules.some(({ script }) => script?.kind === "input"))
    .map((statement) => ({ input: index, statement, entry: input.from.kind === "card" ? doc.cards.find(({ id }) => id === input.from.id)?.definition : undefined })));
  const state = step.state;
  // A path's packet rules count for this binding when the path requires the bound packet type.
  const reads = (index: number) => (lookup(step.inputs[index])?.packets ?? []).some(({ type }) => type === state?.type);
  const view = report?.state;
  const freeType = Array.from({ length: 254 }, (_, at) => at + 2).find((type) => !step.packets.some((packet) => packet.type === type));
  const show = (data: string | undefined, type: number) => {
    if (data === undefined) return "absent";
    const format = formatOf(step.packets.find((packet) => packet.type === type)?.format ?? "raw");
    const decoded = format.fields.length ? decodePacket(format, unhex(data)) : undefined;
    return Array.isArray(decoded) ? `${decoded.map(({ name, value }) => `${name} = ${value}`).join(", ")} (0x${data})` : `0x${data}`;
  };
  return <Section title="Extensions" label="Extensions">
    <p className="muted">Packets ride in this transaction's ARK extension output. A packet belongs to the transaction, not to one output.</p>
    {(report?.packets ?? []).filter(({ kind }) => kind !== "application").map((packet) => <p key={packet.type} className="muted">
      <Chip tone="neutral">type {packet.type}</Chip> {packet.name}. Written by the transaction builder.</p>)}
    {step.packets.map((packet, index) => {
      const format = formatOf(packet.format);
      const decoded = format.fields.length ? decodePacket(format, unhex(packet.hex)) : undefined;
      return <div className="inspector-slot" key={index}>
        <div className="slot-title"><span>Application packet</span><Remove label={`Remove packet ${packet.type}`} onClick={() => edit((target) => {
          target.packets.splice(index, 1);
          if (target.state?.type === packet.type) delete target.state;
        })} /></div>
        <div className="field-row">
          <DraftField label="Type ID (2 to 255)" inputLabel={`Packet ${index} type`} value={String(packet.type)} resetKey={step.packets.map(({ type }) => type).join()}
            check={(text) => (!/^\d+$/.test(text) || Number(text) < 2 || Number(text) > 255 ? "Enter a type from 2 to 255."
              : step.packets.some((other, at) => at !== index && other.type === Number(text)) ? "Another packet of this step has that type." : undefined)}
            onChange={(text) => edit((target) => {
              // The state binding names its packet by type, so it follows the packet.
              if (target.state?.type === packet.type) target.state.type = Number(text);
              target.packets[index].type = Number(text);
            })} />
          <Pick label={`Packet ${index} format`} value={packet.format} values={formats.map(({ id, name, version }) => ({ value: id, label: version ? `${name} v${version}` : name }))}
            onChange={(id) => edit((target) => { target.packets[index].format = id; })} />
        </div>
        {Array.isArray(decoded) && decoded.map((field) => {
          const encoded = (value: string) => hex(encodeFields(format, { ...Object.fromEntries(decoded.map(({ name, value: current }) => [name, current])), [field.name]: value }));
          return <DraftField key={field.name} label={`${field.name} (${field.kind}${field.kind === "bytes" ? `, ${field.size} bytes` : ""})`}
            inputLabel={`Packet ${packet.type} ${field.name}`} value={field.value} resetKey={step.packets.length}
            check={(value) => { try { encoded(value); return undefined; } catch { return "This is not yet a value the field can hold."; } }}
            onChange={(value) => edit((target) => { target.packets[index].hex = encoded(value); })} />;
        })}
        {typeof decoded === "string" && <p className="inline-issue">Does not match {format.name}. {decoded}</p>}
        <DraftField label="Exact encoded bytes (hex)" inputLabel={`Packet ${packet.type} bytes`} value={packet.hex} multiline resetKey={step.packets.length}
          check={(value) => (/^(?:[0-9a-f]{2})*$/i.test(value.trim()) ? undefined : "Enter whole bytes: an even number of hex digits.")}
          onChange={(value) => edit((target) => { target.packets[index].hex = value.trim().toLowerCase(); })} />
        <p className="muted">{packet.hex.length / 2} byte(s). A script reads at most 520.</p>
      </div>;
    })}
    <Add disabled={freeType === undefined} onClick={() => edit((target) => { target.packets.push({ type: freeType!, format: "raw", hex: "" }); })}>Add application packet</Add>
    {step.packets.length > 0 && <>
      <h4>State carried by a packet</h4>
      <Pick label="State packet" value={state ? String(state.type) : ""} values={[{ value: "", label: "This step carries no state" }, ...step.packets.map(({ type }) => ({ value: String(type), label: `Packet type ${type}` }))]}
        onChange={(value) => edit((target) => { if (value) target.state = { type: Number(value), input: state?.input ?? 0, output: state?.output ?? 0 }; else delete target.state; })} />
      {state && <div className="field-row">
        <Pick label="Previous state from input" value={String(state.input)} values={step.inputs.map((input, index) => ({ value: String(index), label: `Input ${index} · ${inputLabel(doc, workspace, input)}` }))}
          onChange={(value) => edit((target) => { target.state!.input = Number(value); })} />
        <Pick label="Successor output" value={String(state.output)} values={step.outputs.map((_, index) => ({ value: String(index), label: `Output ${index}` }))}
          onChange={(value) => edit((target) => { target.state!.output = Number(value); })} />
      </div>}
    </>}
    {state && <div className="state-flow" aria-label="State transition">
      <div><span>Previous state</span><strong>{show(view?.previous, state.type)}</strong><small>Packet {state.type} of the transaction that created input {state.input}: {view?.origin ?? "unknown"}.</small></div>
      <div><span>Proposed state</span><strong>{show(view?.proposed, state.type)}</strong><small>Packet {state.type} of this transaction.</small></div>
      <div><span>Successor output</span><strong>Output {state.output}</strong><small>The contract that must carry the state forward.</small></div>
    </div>}
    {state && <>
      <h4>What makes this binding valid</h4>
      {!continuity.some(({ input, statement }) => !statement.topics.includes("packets") || reads(input))
        && <p className="inline-issue" data-severity="warning">No spent path reads this packet or pins the successor, so the packet is data only. Nothing validates it as state.</p>}
      {continuity.map(({ input, statement, entry }, index) => <p className="rule" key={index}>
        <strong>Input {input}: {!statement.topics.includes("packets") ? "pins the successor" : reads(input) ? "reads packet state" : `reads a packet, not known to be packet ${state.type}`}</strong>
        <code>{statement.text}</code>
        {entry?.kind === "source" && <button type="button" className="link" onClick={() => revealSource(entry.entry, statement.line)}>Go to source, line {statement.line}</button>}
      </p>)}
      <p className="muted">Packet contents are validated only by what a spent path checks. Constructor values, by contrast, are committed in the contract's script.
        Packet introspection exists on the operator-enforced path only; a Bitcoin exit ignores packets.</p>
    </>}
  </Section>;
}
