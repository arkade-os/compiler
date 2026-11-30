import { Check, Play, X } from "lucide-react";
import { type ReactNode, useMemo, useState } from "react";
import { lowerGraphToArk } from "@arkade-os/compiler-ir";
import type { GraphIR, TransitionEdge } from "@arkade-os/compiler-ir";
import { Field } from "./Inspector";
import { createMockSpend, simulateExit, simulateSpend } from "./simulate";
import type { MockExit, MockSpend, SimulationCheck } from "./simulate";

interface SimulationPanelProps {
  graph: GraphIR;
  transitionId: string;
  onClose: () => void;
}

function SimulationOutcome({ result }: { result: SimulationCheck[] }) {
  const passed = result.filter((check) => check.passed).length;
  const success = passed === result.length;
  return (
    <div className={`simulation-outcome ${success ? "is-passed" : "is-failed"}`} role="status">
      <strong>{success ? "Simulation passed" : "Simulation failed"}</strong>
      <span>{passed} of {result.length} checks passed</span>
    </div>
  );
}

function CheckList({ result }: { result: SimulationCheck[] }) {
  return (
    <ul className="simulation-checks" aria-label="Simulation checks">
      {[...result].sort((left, right) => Number(left.passed) - Number(right.passed)).map(({ label, passed, detail }) => (
        <li className={`simulation-check ${passed ? "is-passed" : "is-failed"}`} key={label}>
          {passed ? <Check size={14} aria-label="Passed" /> : <X size={14} aria-label="Failed" />}
          <div><strong>{label}</strong><span>{detail}</span></div>
        </li>
      ))}
    </ul>
  );
}

function Toggle({ children, checked, inputLabel, onChange }: {
  children: ReactNode; checked: boolean; inputLabel?: string; onChange: (checked: boolean) => void;
}) {
  return <label className="simulation-toggle">
    <input type="checkbox" aria-label={inputLabel} checked={checked} onChange={(event) => onChange(event.target.checked)} />
    {children}
  </label>;
}

function RunForm({ children, run, result, running, error }: {
  children: ReactNode; run: () => void; result?: SimulationCheck[]; running?: boolean; error?: string;
}) {
  return <>
    <form onSubmit={(event) => { event.preventDefault(); run(); }}>
      <fieldset className="simulation-fields" disabled={running}>{children}</fieldset>
      <div className="inspector-section simulation-actions">
        <button className="button primary" type="submit" disabled={running}>
          <Play size={14} aria-hidden="true" />
          {running ? "Running simulation" : "Run simulation"}
        </button>
        {error && <p className="inline-issue" role="alert">{error}</p>}
        {result && <SimulationOutcome result={result} />}
      </div>
    </form>
    {result && <CheckList result={result} />}
  </>;
}

function SpendForm({ graph, edge }: { graph: GraphIR; edge: TransitionEdge }) {
  const [mock, setMock] = useState(() => createMockSpend(graph, edge));
  const [result, setResult] = useState<SimulationCheck[]>();
  const [error, setError] = useState<string>();
  const [running, setRunning] = useState(false);

  function edit(update: (draft: MockSpend) => void) {
    const draft = structuredClone(mock);
    update(draft);
    setMock(draft);
    setResult(undefined);
    setError(undefined);
  }

  async function run() {
    setRunning(true);
    setError(undefined);
    try {
      setResult(await simulateSpend(graph, edge, mock));
    } catch (error) {
      setResult(undefined);
      setError(error instanceof Error ? error.message : "The simulation could not finish.");
    } finally {
      setRunning(false);
    }
  }

  const flag = (field: "anchor" | "extension" | "assetPacket" | "localAssetInputs" | "existingAssets", label: string) =>
    <Toggle checked={mock[field]} onChange={(checked) => edit((draft) => { draft[field] = checked; })}>{label}</Toggle>;
  const number = (field: "now" | "anchorSats" | "extensionSats", label: string) =>
    <Field numeric label={label} value={mock[field]} onChange={(value) => edit((draft) => { draft[field] = value; })} />;

  return <RunForm run={() => void run()} result={result} running={running} error={error}>
    <div className="inspector-section simulation-section">
      <div className="simulation-section-heading">Witness inputs</div>
      {edge.inputs.map(({ actor, witness, authorization, hashlock }, index) => {
        const name = graph.actors.find(({ id }) => id === actor)?.name ?? actor;
        const actual = mock.inputs[index];
        return <div className="simulation-slot" key={actor}>
          <div className="simulation-slot-label"><span>Input {index}</span><strong>{name}</strong></div>
          {witness.map(({ name, type }) => name === authorization.signature ? (
            <Toggle key={name} inputLabel={`Input ${index} ${name}`} checked={actual.witness[name] === true}
              onChange={(checked) => edit((draft) => { draft.inputs[index].witness[name] = checked; })}>
              <span>{name} <small>Mock signature</small></span>
            </Toggle>
          ) : (
            <Field key={name} label={<>{name} <small>{hashlock?.preimage === name ? "Hex bytes" : type}</small></>}
              inputLabel={`Input ${index} ${name}`} value={String(actual.witness[name] ?? "")}
              onChange={(value) => edit((draft) => { draft.inputs[index].witness[name] = value; })} />
          ))}
        </div>;
      })}
      {edge.notBefore !== undefined && number("now", "Mock operator time in Unix seconds")}
    </div>
    <details className="inspector-section simulation-section simulation-options">
      <summary>Mock transaction</summary>
      <div className="simulation-section-body">
        {(["inputs", "outputs"] as const).flatMap((kind) => mock[kind].map(({ script, sats, assets }, index) => {
          const label = `${kind === "inputs" ? "Input" : "Output"} ${index}`;
          return <div className="simulation-slot" key={label}>
            <div className="simulation-slot-label"><span>{label}</span></div>
            <Field numeric label={`${label} mock satoshis`} value={sats}
              onChange={(value) => edit((draft) => { draft[kind][index].sats = value; })} />
            {assets.map(({ asset, amount }, assetIndex) => (
              <Field key={asset} numeric label={`Mock ${asset} units`} inputLabel={`${label} mock ${asset} units`} value={amount}
                onChange={(value) => edit((draft) => { draft[kind][index].assets[assetIndex].amount = value; })} />
            ))}
            {kind === "inputs" && <Field numeric label={`${label} active index`} value={mock.inputs[index].activeIndex}
              onChange={(value) => edit((draft) => { draft.inputs[index].activeIndex = value; })} />}
            {kind === "outputs" && script.kind === "destination" && <Field label={`${label} mock output key`} value={script.outputKey}
              onChange={(value) => edit((draft) => { draft.outputs[index].script = { kind: "destination", outputKey: value }; })} />}
          </div>;
        }))}
        {flag("anchor", "P2A anchor output")}
        {mock.anchor && number("anchorSats", "Mock anchor satoshis")}
        {flag("extension", "Extension output")}
        {mock.extension && number("extensionSats", "Mock extension satoshis")}
        {flag("assetPacket", "Asset packet")}
        {mock.assetPacket && flag("localAssetInputs", "Local asset input records")}
        {mock.assetPacket && flag("existingAssets", "Existing asset groups")}
      </div>
    </details>
  </RunForm>;
}

function ExitForm({ actor }: { actor: GraphIR["actors"][number] }) {
  const operatorDelay = actor.exit.delay.kind === "operator";
  const [mock, setMock] = useState<MockExit>({
    elapsedSeconds: String(actor.exit.delay.kind === "seconds" ? actor.exit.delay.seconds : 1024),
    operatorDelaySeconds: "1024",
    signature: true,
  });
  const [result, setResult] = useState<SimulationCheck[]>();

  function update<K extends keyof MockExit>(field: K, value: MockExit[K]) {
    setMock((previous) => ({ ...previous, [field]: value }));
    setResult(undefined);
  }

  return <RunForm run={() => setResult(simulateExit(actor, mock))} result={result}>
    <div className="inspector-section simulation-section">
      <div className="simulation-section-heading">Exit witness</div>
      <Field numeric label="Seconds since mock confirmation" value={mock.elapsedSeconds}
        onChange={(value) => update("elapsedSeconds", value)} />
      {operatorDelay && <Field numeric label="Mock operator CSV delay in seconds" value={mock.operatorDelaySeconds}
        onChange={(value) => update("operatorDelaySeconds", value)} />}
      <Toggle checked={mock.signature} onChange={(checked) => update("signature", checked)}>
        <span>{actor.exit.key} <small>Mock owner signature</small></span>
      </Toggle>
    </div>
  </RunForm>;
}

export function SimulationPanel({ graph, transitionId, onClose }: SimulationPanelProps) {
  const prepared = useMemo(() => {
    const edge = graph.transitions.find(({ id }) => id === transitionId);
    const actor = graph.actors.find(({ exit }) => exit.id === transitionId);
    if (!edge && !actor) return { error: "Select an Arkade spend or a Bitcoin exit to dry-run." };
    try {
      lowerGraphToArk(graph);
      return { edge, actor, key: JSON.stringify(graph) };
    } catch {
      return { error: "Fix the graph diagnostics before simulating this spend." };
    }
  }, [graph, transitionId]);

  return (
    <div className="simulation-panel">
      <header className="inspector-header simulation-heading">
        <div><h2>{prepared.edge?.name ?? prepared.actor?.exit.id ?? "Simulate spend"}</h2><span>Spend simulation</span></div>
        <button type="button" className="button icon-button" aria-label="Close simulation" title="Close simulation" onClick={onClose}>
          <X size={16} aria-hidden="true" />
        </button>
      </header>
      <p className="inspector-section simulation-text muted">Dry-run the selected spend with mock signatures and transaction data.</p>
      {prepared.edge && <SpendForm key={`${transitionId}:${prepared.key}`} graph={graph} edge={prepared.edge} />}
      {prepared.actor && <ExitForm key={`${transitionId}:${prepared.key}`} actor={prepared.actor} />}
      {prepared.error && <p className="inspector-section inline-issue" role="alert">{prepared.error}</p>}
    </div>
  );
}
