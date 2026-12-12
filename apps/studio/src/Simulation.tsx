import { useEffect, useMemo, useRef, useState } from "react";
import { Ban, Check, CircleHelp, Play, RotateCcw, TriangleAlert, X } from "lucide-react";
import { formatOf, decodePacket, encodeFields } from "./engine/packets.ts";
import { hex, unhex } from "./engine/bytes.ts";
import { assetFlows } from "./engine/assets.ts";
import { cardOf, definesPath, producerOf, stepTitle, type StudioDoc } from "./engine/plan.ts";
import { pathName } from "./engine/routes.ts";
import { defaultPreimage, issuedGroups, simulateStep, type Check as Result, type Definitions, type Layer, type SimulationReport } from "./engine/simulate.ts";
import { DraftField, Field, Pick, Section } from "./inspector/common";
import type { Workspace } from "./useWorkspace";
import { sats } from "./values";
import { cardTitle, inputLabel, targetLabel } from "./view";

const layers: { key: Layer; title: string; note: string }[] = [
  { key: "plan", title: "Plan checks", note: "Studio checks the plan itself: funding, balances, declared operations." },
  { key: "asset", title: "Asset protocol", note: "A mock of the operator's asset validation, from the rules in ark-lib." },
  { key: "contract", title: "Contract checks", note: "Studio's mock VM runs the Arkade Script that arkadec compiled, one row per source statement." },
  { key: "bitcoin", title: "Bitcoin Script", note: "Studio's mock VM runs the compiled tapscript leaf against the mock chain." },
];
const icons = { pass: Check, fail: X, warn: TriangleAlert, unsupported: CircleHelp, skipped: Ban } as const;
const words = { pass: "Passed", fail: "Failed", warn: "Warning", unsupported: "Unsupported", skipped: "Not run" } as const;

/** The operator stops evaluating an input at its first failure, so its later rows only say what would happen next. */
const reached = (check: Result) => !check.context || Boolean(check.first);
export const stopping = (check: Result) => (check.status === "fail" || check.status === "unsupported") && reached(check);

export function CheckRows({ checks, onReveal }: { checks: readonly Result[]; onReveal?(file: string, line: number): void }) {
  return <ul className="simulation-checks">
    {checks.map((check, index) => {
      const Icon = icons[check.status];
      const context = !reached(check);
      return <li className={`simulation-check is-${check.status} ${check.first ? "is-first" : ""} ${context ? "is-context" : ""}`} key={index}>
        <Icon size={14} aria-label={context ? `Not reached. ${check.status === "pass" ? "Would pass" : check.status === "fail" ? "Would also fail" : words[check.status]}` : words[check.status]} />
        <div>
          <strong>{check.label}</strong>
          {context && <span className="context-note">Not reached: evaluation stopped above. {check.status === "pass" ? "It would pass." : check.status === "fail" ? "It would also fail." : ""}</span>}
          {check.first && <span className="first-failure">The operator stops evaluating here. Later rows are shown for context.</span>}
          {check.detail && !(context && check.status === "skipped") && <span>{check.detail}</span>}
          {check.reads && check.reads.length > 0 && <span className="reads">Read: {check.reads.map(({ what, value }) => `${what} = ${value}`).join("; ")}</span>}
          {check.file && check.line && onReveal && <button type="button" className="link" onClick={() => onReveal(check.file!, check.line!)}>{check.file}, line {check.line}</button>}
        </div>
      </li>;
    })}
  </ul>;
}

export function Outcome({ report }: { report: SimulationReport }) {
  const count = (status: Result["status"]) => report.checks.filter((check) => check.status === status && reached(check)).length;
  const [passed, failed, unsupported] = [count("pass"), count("fail"), count("unsupported")];
  const after = report.checks.filter((check) => !reached(check)).length;
  // The most specific rejection leads: the asset protocol and the contract, then Bitcoin Script, then Studio's own plan checks.
  const cause = (["asset", "contract", "bitcoin", "plan"] as const).flatMap((layer) => report.checks.filter((check) => check.layer === layer && stopping(check)))[0];
  return <div className={`simulation-outcome ${report.ok ? "is-passed" : "is-failed"}`}>
    <strong>{report.ok ? "Simulation passed" : "Simulation failed"}</strong>
    <span>{passed} passed{failed ? `, ${failed} failed` : ""}{unsupported ? `, ${unsupported} unsupported` : ""}{after ? `, ${after} not reached` : ""}</span>
    {cause && <span className="simulation-cause">First failing check: <code>{cause.label}</code>{cause.detail ? ` (${cause.detail})` : ""}</span>}
  </div>;
}

interface Props {
  doc: StudioDoc;
  workspace: Workspace;
  definitions: Definitions;
  stepId: string;
  onClose(): void;
  onReport(report: SimulationReport | undefined): void;
  onReveal(file: string, line: number): void;
}

/** Runs one step against a private copy of the plan, so trying a change never edits the graph. */
export function SimulationPanel({ doc, workspace, definitions, stepId, onClose, onReport, onReveal }: Props) {
  const [sandbox, setSandbox] = useState(() => structuredClone(doc));
  const [report, setReport] = useState<SimulationReport>();
  const [changed, setChanged] = useState(false);
  // Counts returns to the plan, so a field holding an unfinished entry lets go of it even when its value did not change.
  const [resets, setResets] = useState(0);
  const outcome = useRef<HTMLDivElement>(null);
  const reset = () => { setSandbox(structuredClone(doc)); setReport(undefined); setChanged(false); setResets((count) => count + 1); onReport(undefined); };
  // Moving a card makes a new plan object but changes nothing a simulation reads, so this run's edits stay.
  const plan = useMemo(() => JSON.stringify({ ...doc, positions: null }), [doc]);
  useEffect(reset, [plan]);
  // A result belongs to the compiled contracts it ran: a source edit or another Optimize setting retires it.
  useEffect(() => { setReport(undefined); onReport(undefined); }, [definitions]);
  const step = sandbox.steps.find(({ id }) => id === stepId);
  if (!step) return <div className="simulation-panel"><p className="inspector-section inline-issue" role="alert">This step is no longer on the graph.</p></div>;

  function edit(change: (draft: StudioDoc) => void) {
    const next = structuredClone(sandbox);
    change(next);
    setSandbox(next);
    setReport(undefined);
    setChanged(true);
    onReport(undefined);
  }
  const editStep = (change: (target: StudioDoc["steps"][number]) => void) => edit((draft) => change(draft.steps.find(({ id }) => id === stepId)!));
  function run() {
    // A step that defines a path cannot run until the path is generated; the run then says what the step still needs.
    const next = simulateStep(sandbox, stepId, definitions, workspace.issues.find(({ ids, severity }) => severity !== "warning" && ids.includes(stepId))?.message);
    setReport(next);
    onReport(next);
    requestAnimationFrame(() => outcome.current?.scrollIntoView({ block: "nearest" }));
  }

  const issuedAt = issuedGroups(assetFlows(sandbox, step));
  const targets = [
    ...sandbox.cards.filter((card) => !step.inputs.some(({ from }) => from.id === card.id)).map((card) => ({ value: `card:${card.id}`, label: `Contract · ${cardTitle(sandbox, workspace, card)}` })),
    ...sandbox.recipients.map(({ id, label }) => ({ value: `recipient:${id}`, label: `Recipient · ${label}` })),
  ];
  return (
    <div className="simulation-panel" aria-label="Simulation">
      <header className="inspector-header simulation-heading">
        <div><span className="inspector-kind">Simulate spend</span><h2>{stepTitle(sandbox, step)}</h2></div>
        <button type="button" className="button icon-button" aria-label="Close simulation" title="Close simulation" onClick={onClose}><X size={16} aria-hidden="true" /></button>
      </header>
      <p className="inspector-section simulation-text muted">
        A mock run on a private copy of the plan. Scripts, artifacts and source maps come from <code>arkadec</code>. Signatures are mock approvals, script identities
        are stand-ins for Taproot keys, and nothing is signed or broadcast.
      </p>
      <form onSubmit={(event) => { event.preventDefault(); run(); }}>
        <Section title="Witnesses" label="Witnesses">
          {step.inputs.map((input, position) => {
            const card = input.from.kind === "card" ? cardOf(sandbox, input.from.id) : undefined;
            const name = pathName(sandbox, step, input);
            const path = card && definitions(card)?.paths.find((entry) => entry.name === name);
            const leaf = path?.leaves.find(({ csv }) => path.enforcement === "bitcoin" || csv === undefined) ?? path?.leaves[0];
            const fields = [...(path?.inputs ?? []), ...(leaf?.witness.filter(({ injected, name: witness }) => !injected && !path?.inputs.some((entry) => entry.name === witness)) ?? [])];
            const set = (witness: string, value: string) => editStep((target) => { target.inputs[position].witness[witness] = value; });
            const groups = definesPath(sandbox, input) ? fields.filter(({ type }) => type === "AssetGroup").map(({ name: witness }) => witness) : [];
            const group = (witness: string) => issuedAt[groups.indexOf(witness)];
            return <div className="simulation-slot" key={position}>
              <div className="simulation-slot-label"><span>Input {position}</span><strong>{inputLabel(sandbox, workspace, input)}{name ? `.${name}` : ""}</strong></div>
              {!card && <p className="muted">Wallet input. Signed by its owner (mock approval).</p>}
              {card && !fields.length && <p className="muted">This path takes no witness values.</p>}
              {fields.map(({ name: witness, type }) => (type === "signature"
                ? <Pick key={witness} label={`Input ${position} ${witness}`} value={input.witness[witness] || "signed"}
                    values={[{ value: "signed", label: "Signed (mock approval)" }, { value: "missing", label: "Missing (empty)" }, { value: "invalid", label: "Invalid signature" }]}
                    onChange={(value) => set(witness, value)} />
                : <Field key={witness} numeric={type === "AssetGroup"} label={<>{witness} <small>{type}{type.startsWith("bytes") || type === "pubkey" ? ", hex" : type === "AssetGroup" ? ", position in the asset packet" : ""}</small></>}
                    inputLabel={`Input ${position} ${witness}`} value={input.witness[witness] ?? ""} onChange={(value) => set(witness, value)}
                    placeholder={input.guard?.hashlock?.preimage === witness ? `${hex(defaultPreimage)} (default preimage)` : type === "int" ? "0"
                      : type !== "AssetGroup" ? "empty" : group(witness) === undefined ? "0" : `${group(witness)}, where this step's packet puts the group it issues`} />))}
            </div>;
          })}
        </Section>
        <details className="inspector-section simulation-options">
          <summary>Funding for this run</summary>
          <p className="muted">Change what the inputs carry without changing the contracts. The compiled paths still expect the plan's amounts.</p>
          {step.inputs.map((input, position) => {
            const card = input.from.kind === "card" ? cardOf(sandbox, input.from.id) : undefined;
            const produced = card && producerOf(sandbox, card.id);
            const fundingId = input.from.kind === "funding" ? input.from.id : card?.funding;
            const funding = sandbox.funding.find(({ id }) => id === fundingId);
            const holding = funding ?? (card && !produced ? card.assumed : undefined);
            if (!holding) return <p className="muted" key={position}>Input {position} comes from output {produced?.index} of {produced && stepTitle(sandbox, produced.step)}.</p>;
            const target = (draft: StudioDoc) => (funding ? draft.funding.find(({ id }) => id === funding.id)! : cardOf(draft, card!.id)!.assumed);
            return <div className="simulation-slot" key={position}>
              <div className="simulation-slot-label"><span>Input {position}</span><strong>{funding ? funding.label : "assumed amount"}</strong></div>
              <Field numeric label={`Input ${position} sats`} value={holding.sats} onChange={(value) => edit((draft) => { target(draft).sats = value; })} />
              {holding.assets.map(({ asset, amount }, index) => (
                <Field key={asset} numeric label={`Input ${position} ${sandbox.assets.find(({ id }) => id === asset)?.label ?? asset} units`} value={amount}
                  onChange={(value) => edit((draft) => { target(draft).assets[index].amount = value; })} />))}
            </div>;
          })}
        </details>
        <details className="inspector-section simulation-options">
          <summary>Mock transaction</summary>
          {step.outputs.map((output, index) => <div className="simulation-slot" key={index}>
            <div className="simulation-slot-label"><span>Output {index}</span><strong>{targetLabel(sandbox, workspace, output.target)}</strong></div>
            <Field numeric label={`Output ${index} mock sats`} value={output.sats} onChange={(value) => editStep((target) => { target.outputs[index].sats = value; })} />
            <Pick label={`Output ${index} mock recipient`} value={output.target ? `${output.target.kind}:${output.target.id}` : ""}
              values={[{ value: "", label: "As the spent path requires, or none" }, ...targets]}
              onChange={(value) => editStep((target) => {
                if (!value) { delete target.outputs[index].target; return; }
                const [kind, id] = value.split(":") as ["card" | "recipient", string];
                target.outputs[index].target = { kind, id };
              })} />
          </div>)}
          {step.packets.map((packet, index) => {
            const format = formatOf(packet.format);
            const decoded = format.fields.length ? decodePacket(format, unhex(packet.hex)) : undefined;
            return <div className="simulation-slot" key={index}>
              <div className="simulation-slot-label"><span>Packet type {packet.type}</span><strong>{format.name}</strong></div>
              {Array.isArray(decoded) && format.fields.length === 1
                ? <Field label={`Packet ${packet.type} ${decoded[0].name}`} value={decoded[0].value} numeric
                    onChange={(value) => editStep((target) => { target.packets[index].hex = hex(encodeFields(format, { [decoded[0].name]: value || "0" })); })} />
                : <DraftField label={`Packet ${packet.type} bytes (hex)`} value={packet.hex} resetKey={`${step.packets.length}:${resets}`}
                    check={(value) => (/^(?:[0-9a-f]{2})*$/i.test(value) ? undefined : "Enter whole bytes: an even number of hex digits.")}
                    onChange={(value) => editStep((target) => { target.packets[index].hex = value.toLowerCase(); })} />}
              <button type="button" className="button inspector-add" onClick={() => editStep((target) => { target.packets.splice(index, 1); })}>Omit packet {packet.type}</button>
            </div>;
          })}
          <label className="simulation-toggle">
            <input type="checkbox" checked={sandbox.scenario.operatorAvailable} onChange={(event) => edit((draft) => { draft.scenario.operatorAvailable = event.target.checked; })} />
            Operator available
          </label>
          <Field numeric label="Operator clock (Unix seconds)" value={sandbox.scenario.now} onChange={(value) => edit((draft) => { draft.scenario.now = Number(value); })} />
        </details>
        <div className="inspector-section simulation-actions">
          <button className="button primary" type="submit"><Play size={14} aria-hidden="true" />Run simulation</button>
          {changed && <button className="button" type="button" onClick={reset}>
            <RotateCcw size={14} aria-hidden="true" />Reset to plan</button>}
          {changed && <p className="muted" role="note">This run differs from the plan. The graph is unchanged.</p>}
          <div ref={outcome}>{report && <Outcome report={report} />}</div>
        </div>
      </form>
      {report && layers.map(({ key, title, note }) => {
        const rows = report.checks.filter(({ layer }) => layer === key);
        if (!rows.length) return null;
        // A long run of passes hides the rows that need attention, so it folds.
        const quiet = rows.filter(({ status }) => status === "pass");
        const fold = quiet.length > 6;
        const late = quiet.filter((check) => !reached(check)).length;
        return <section className="inspector-section" key={key} aria-label={title}>
          <h3>{title}</h3>
          <p className="muted">{note}</p>
          <CheckRows checks={fold ? rows.filter(({ status }) => status !== "pass") : rows} onReveal={onReveal} />
          {fold && <details className="simulation-fold">
            <summary>{late ? `${quiet.length - late} passed, and ${late} more would pass after the stop` : `${quiet.length} passing rows`}</summary>
            <CheckRows checks={quiet} onReveal={onReveal} />
          </details>}
        </section>;
      })}
      {report && report.assumptions.length > 0 && <Section title="Assumed values">
        <p className="muted">These constructor values are pending, so the run used stand-ins. Set them on the contract to test real values.</p>
        <ul className="summary-list">
          {report.assumptions.map(({ card, path, type, value }) => {
            const owner = cardOf(sandbox, card);
            return <li key={`${card}:${path}`}>{owner ? cardTitle(sandbox, workspace, owner) : card}.{path} <span className="muted">{type}{/^(?:[0-9a-f]{2})*$/.test(value) ? "" : `, set to ${value}`}</span></li>;
          })}
        </ul>
      </Section>}
      {report && <Section title="Mock transaction">
        <p className="muted">Mock ID {report.txid.slice(0, 16)}…</p>
        <ul className="summary-list">
          {report.inputs.map((slot, index) => <li key={`in${index}`}>in {index} · {slot.label} · {sats(slot.sats)} sats{slot.assets.map(({ label, amount }) => ` · ${amount} ${label}`).join("")} <span className="muted">from {slot.note}</span></li>)}
          {report.outputs.map((slot, index) => <li key={`out${index}`}>{slot.label} · {sats(slot.sats)} sats{slot.assets.map(({ label, amount }) => ` · ${amount} ${label}`).join("")} <span className="muted">{slot.script}{slot.note ? `, ${slot.note}` : ""}</span></li>)}
        </ul>
      </Section>}
    </div>
  );
}
