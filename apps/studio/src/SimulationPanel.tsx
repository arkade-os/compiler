import { Check, Play, X } from "lucide-react";
import { useMemo, useState } from "react";
import { lowerGraphToArk } from "@arkade-os/compiler-ir";
import type { GraphIR, TransitionEdge } from "@arkade-os/compiler-ir";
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

function SimulationForm({ graph, edge }: { graph: GraphIR; edge: TransitionEdge }) {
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
      setResult(await simulateSpend(graph, edge.id, mock));
    } catch (error) {
      setResult(undefined);
      setError(error instanceof Error ? error.message : "The simulation could not finish.");
    } finally {
      setRunning(false);
    }
  }

  const slotControls = (kind: "inputs" | "outputs", index: number) => {
    const label = kind === "inputs" ? "Input" : "Output";
    const slot = mock[kind][index];
    return (
      <>
        <label className="field">
          {label} {index} mock satoshis
          <input className="control" inputMode="numeric" value={slot.sats}
            onChange={(event) => edit((draft) => { draft[kind][index].sats = event.target.value; })} />
        </label>
        {slot.assets.map(({ asset, amount }, assetIndex) => (
          <label className="field" key={asset}>
            Mock {asset} units
            <input className="control" aria-label={`${label} ${index} mock ${asset} units`}
              inputMode="numeric" value={amount}
              onChange={(event) => edit((draft) => { draft[kind][index].assets[assetIndex].amount = event.target.value; })} />
          </label>
        ))}
      </>
    );
  };

  const setFlag = (field: "anchor" | "extension" | "assetPacket" | "localAssetInputs" | "existingAssets",
    label: string) => (
    <label className="simulation-toggle">
      <input type="checkbox" checked={mock[field]}
        onChange={(event) => edit((draft) => { draft[field] = event.target.checked; })} />
      {label}
    </label>
  );

  return (
    <>
      <form onSubmit={(event) => { event.preventDefault(); void run(); }}>
        <fieldset className="simulation-fields" disabled={running}>
          <div className="inspector-section simulation-section">
            <div className="simulation-section-heading">Witness inputs</div>
            {edge.inputs.map(({ actor, witness, authorization, hashlock }, index) => {
              const name = graph.actors.find(({ id }) => id === actor)?.name ?? actor;
              const actual = mock.inputs[index];
              return (
                <div className="simulation-slot" key={actor}>
                  <div className="simulation-slot-label"><span>Input {index}</span><strong>{name}</strong></div>
                  {witness.map(({ name, type }) => name === authorization.signature ? (
                    <label className="simulation-toggle" key={name}>
                      <input type="checkbox" aria-label={`Input ${index} ${name}`} checked={actual.witness[name] === true}
                        onChange={(event) => edit((draft) => { draft.inputs[index].witness[name] = event.target.checked; })} />
                      <span>{name} <small>Mock signature</small></span>
                    </label>
                  ) : (
                    <label className="field" key={name}>
                      <span>{name} <small>{hashlock?.preimage === name ? "Hex bytes" : type}</small></span>
                      <input className="control" aria-label={`Input ${index} ${name}`}
                        value={String(actual.witness[name] ?? "")} autoComplete="off" spellCheck={false}
                        onChange={(event) => edit((draft) => { draft.inputs[index].witness[name] = event.target.value; })} />
                    </label>
                  ))}
                </div>
              );
            })}
            {edge.notBefore !== undefined && (
              <label className="field">
                Mock operator time in Unix seconds
                <input className="control" inputMode="numeric" value={mock.now}
                  onChange={(event) => edit((draft) => { draft.now = event.target.value; })} />
              </label>
            )}
          </div>
          <details className="inspector-section simulation-section simulation-options">
            <summary>Mock transaction</summary>
            <div className="simulation-section-body">
              {mock.inputs.map((_slot, index) => (
                <div className="simulation-slot" key={`in-${index}`}>
                  <div className="simulation-slot-label"><span>Input {index}</span></div>
                  {slotControls("inputs", index)}
                  <label className="field">
                    Input {index} active index
                    <input className="control" inputMode="numeric" value={mock.inputs[index].activeIndex}
                      onChange={(event) => edit((draft) => { draft.inputs[index].activeIndex = event.target.value; })} />
                  </label>
                </div>
              ))}
              {mock.outputs.map(({ script }, index) => (
                <div className="simulation-slot" key={`out-${index}`}>
                  <div className="simulation-slot-label"><span>Output {index}</span></div>
                  {slotControls("outputs", index)}
                  {script.kind === "destination" && (
                    <label className="field">
                      Output {index} mock output key
                      <input className="control" value={script.outputKey} autoComplete="off" spellCheck={false}
                        onChange={(event) => edit((draft) => {
                          draft.outputs[index].script = { kind: "destination", outputKey: event.target.value };
                        })} />
                    </label>
                  )}
                </div>
              ))}
              {setFlag("anchor", "P2A anchor output")}
              {mock.anchor && (
                <label className="field">
                  Mock anchor satoshis
                  <input className="control" inputMode="numeric" value={mock.anchorSats}
                    onChange={(event) => edit((draft) => { draft.anchorSats = event.target.value; })} />
                </label>
              )}
              {setFlag("extension", "Extension output")}
              {mock.extension && (
                <label className="field">
                  Mock extension satoshis
                  <input className="control" inputMode="numeric" value={mock.extensionSats}
                    onChange={(event) => edit((draft) => { draft.extensionSats = event.target.value; })} />
                </label>
              )}
              {setFlag("assetPacket", "Asset packet")}
              {mock.assetPacket && setFlag("localAssetInputs", "Local asset input records")}
              {mock.assetPacket && setFlag("existingAssets", "Existing asset groups")}
            </div>
          </details>
        </fieldset>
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
    </>
  );
}

function ExitForm({ graph, actor }: { graph: GraphIR; actor: GraphIR["actors"][number] }) {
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

  return (
    <>
      <form onSubmit={(event) => { event.preventDefault(); setResult(simulateExit(graph, actor.exit.id, mock)); }}>
        <div className="inspector-section simulation-section">
          <div className="simulation-section-heading">Exit witness</div>
          <label className="field">
            Seconds since mock confirmation
            <input className="control" inputMode="numeric" value={mock.elapsedSeconds}
              onChange={(event) => update("elapsedSeconds", event.target.value)} />
          </label>
          {operatorDelay && (
            <label className="field">
              Mock operator CSV delay in seconds
              <input className="control" inputMode="numeric" value={mock.operatorDelaySeconds}
                onChange={(event) => update("operatorDelaySeconds", event.target.value)} />
            </label>
          )}
          <label className="simulation-toggle">
            <input type="checkbox" checked={mock.signature}
              onChange={(event) => update("signature", event.target.checked)} />
            <span>{actor.exit.key} <small>Mock owner signature</small></span>
          </label>
        </div>
        <div className="inspector-section simulation-actions">
          <button className="button primary" type="submit"><Play size={14} aria-hidden="true" />Run simulation</button>
          {result && <SimulationOutcome result={result} />}
        </div>
      </form>
      {result && <CheckList result={result} />}
    </>
  );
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
      {prepared.edge && <SimulationForm key={`${transitionId}:${prepared.key}`} graph={graph} edge={prepared.edge} />}
      {prepared.actor && <ExitForm key={`${transitionId}:${prepared.key}`} graph={graph} actor={prepared.actor} />}
      {prepared.error && <p className="inspector-section inline-issue" role="alert">{prepared.error}</p>}
    </div>
  );
}
