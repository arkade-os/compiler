import { useRef, useState } from "react";
import { advanceBlocks, publish, type TimelineEvent } from "./engine/timeline.ts";
import { defaultBatchLifetime, newScenario, stamp, type StudioDoc } from "./engine/plan.ts";
import { NumberField } from "./inspector/common";
import type { Selection } from "./model";

interface Props {
  doc: StudioDoc;
  events: readonly TimelineEvent[];
  update(change: (draft: StudioDoc) => void): void;
  select(selection: Selection): void;
  selected?: string;
  /** The plan or asset check a step fails, if any: such a step does not run in the scenario. */
  refusal(stepId: string): string | undefined;
  onRefuse(text: string): void;
}

const statusText = { done: "done", ready: "ready", blocked: "blocked", upcoming: "upcoming" } as const;
const statusTone = { done: "set", ready: "planned", blocked: "unresolved", upcoming: "neutral" } as const;
const basisNote = {
  observed: "Observed: copied from a snapshot you entered.",
  simulated: "Simulated: produced by this scenario's mock chain and settings.",
  estimated: "Estimated: projected from the block-interval assumption.",
} as const;

function Lane({ title, note, events, selected, onSelect, onAction }: {
  title: string; note: string; events: readonly TimelineEvent[]; selected?: string;
  onSelect(event: TimelineEvent): void; onAction(event: TimelineEvent): void;
}) {
  return <section className="timeline-lane" aria-label={`${title} lane`}>
    <header><h3>{title}</h3><p className="muted">{note}</p></header>
    <ol>
      {events.map((event) => (
        <li key={event.id} className={`timeline-event is-${event.status} ${selected === event.target.id ? "is-selected" : ""}`} data-status={event.status} data-event={event.id}>
          <div className="timeline-event__head">
            <button type="button" className="link" onClick={() => onSelect(event)}>{event.title}</button>
            <span className={`chip chip--${statusTone[event.status]}`}>{statusText[event.status]}</span>
            <span className="chip chip--neutral" title={basisNote[event.basis]}>{event.basis}</span>
          </div>
          <p>{event.detail}</p>
          {event.waits.map((wait, index) => <dl className="timeline-wait" key={index}>
            <div><dt>Waiting for</dt><dd>{wait.what}</dd></div>
            <div><dt>Counts from</dt><dd>{wait.since}</dd></div>
            <div><dt>Clock</dt><dd>{wait.clock}</dd></div>
            {wait.progress && <div><dt>Progress</dt><dd>{wait.progress}</dd></div>}
          </dl>)}
          {event.cleared.map((wait, index) => <p className="timeline-cleared" key={index}>Passed: {wait.what}, counted from {wait.since}{wait.progress ? ` (${wait.progress})` : ""}.</p>)}
          {event.action && <button type="button" className="button inspector-add" onClick={() => onAction(event)}>{event.action.label}</button>}
        </li>
      ))}
      {!events.length && <li className="muted">Nothing happens in this scope in this scenario.</li>}
    </ol>
  </section>;
}

export function Timeline({ doc, events, update, select, selected, refusal, onRefuse }: Props) {
  const [focus, setFocus] = useState<"both" | "bitcoin" | "arkade">("both");
  const { scenario } = doc;
  const edit = (change: (target: StudioDoc["scenario"]) => void) => update((draft) => change(draft.scenario));
  const lanes = useRef<HTMLDivElement>(null);
  const act = ({ id, title, action }: TimelineEvent) => {
    if (!action) return;
    const failing = action.kind === "run" ? refusal(action.id) : undefined;
    if (failing) return onRefuse(`${title} did not run. It fails a check that needs no witness: ${failing}`);
    // The button goes once its event is done, so focus moves to that event's title.
    requestAnimationFrame(() => lanes.current?.querySelector<HTMLElement>(`[data-event="${CSS.escape(id)}"] .link`)?.focus());
    edit((target) => {
      if (action.kind === "start-exit") return publish(target, action.id);
      // A transaction that confirms on Bitcoin takes a block to do it.
      if (action.mines) advanceBlocks(target, 1);
      const mark = { height: target.height, time: target.now };
      if (action.kind === "sweep") target.swept = { ...target.swept, [action.id]: mark };
      else target.executed[action.id] = mark;
    });
  };
  const ready = events.filter(({ status, action }) => status === "ready" && action);
  const blocked = events.find(({ status }) => status === "blocked");
  const upcoming = ready.length ? `Next eligible: ${ready.map(({ title }) => title).join("; ")}.`
    : blocked ? `Nothing is ready. ${blocked.title} waits for ${blocked.waits[0]?.what ?? "an earlier step"}.` : "Nothing is pending in this scenario.";
  const number = (label: string, value: number, apply: (target: StudioDoc["scenario"], next: number) => void, min = 0) =>
    <NumberField className="timeline-setting" label={label} value={value} min={min} onChange={(next) => edit((target) => apply(target, next))} />;
  return <div className="timeline" aria-label="Timeline">
    <div className="timeline-controls" role="group" aria-label="Scenario clock">
      <div>
        <div className="timeline-clock" role="status" aria-label="Scenario clocks">
          <span><strong>Bitcoin</strong> height {scenario.height} · tip time {stamp(scenario.tipTime)}</span>
          <span><strong>Operator clock</strong> {stamp(scenario.now)} ({scenario.now})</span>
          <span className="timeline-next">{upcoming}</span>
        </div>
        <p className="muted timeline-note">Mock chain. Median time past is approximated by the tip's time.</p>
      </div>
      <div className="next-actions">
        <button type="button" className="button" onClick={() => edit((target) => advanceBlocks(target, 1))}>+1 block</button>
        <button type="button" className="button" onClick={() => edit((target) => advanceBlocks(target, 6))}>+6 blocks</button>
        <button type="button" className="button" onClick={() => edit((target) => advanceBlocks(target, 144))}>+144 blocks</button>
        <button type="button" className="button" onClick={() => edit((target) => { target.now += 3600; })}>+1 hour, no block</button>
        <label className="simulation-toggle">
          <input type="checkbox" checked={scenario.operatorAvailable} onChange={(event) => edit((target) => { target.operatorAvailable = event.target.checked; })} />
          Operator available
        </label>
        <button type="button" className="button" onClick={() => update((draft) => { draft.scenario = newScenario(); })}>Reset scenario</button>
      </div>
      <div className="next-actions">
        {number("Confirmations before boarding (assumption)", scenario.confirmations, (target, next) => { target.confirmations = next; })}
        {number("Block interval in seconds (assumption)", scenario.blockSeconds, (target, next) => { target.blockSeconds = next; }, 1)}
        {number("Operator exit delay in seconds", scenario.exitDelay, (target, next) => { target.exitDelay = next; }, 512)}
        {number("Batch lifetime in seconds (operator setting)", scenario.batchLifetime ?? defaultBatchLifetime, (target, next) => { target.batchLifetime = next; }, 512)}
        <div className="timeline-focus" role="group" aria-label="Scope">
          {(["both", "bitcoin", "arkade"] as const).map((scope) => (
            <button type="button" key={scope} className={`button ${focus === scope ? "primary" : ""}`} aria-pressed={focus === scope} onClick={() => setFocus(scope)}>
              {scope === "both" ? "Both scopes" : scope === "bitcoin" ? "Bitcoin" : "Arkade"}</button>
          ))}
        </div>
      </div>
    </div>
    <p className="muted timeline-legend">{Object.values(basisNote).join(" ")}</p>
    <div ref={lanes} className={`timeline-lanes timeline-lanes--${focus}`}>
      {focus !== "arkade" && <Lane title="Bitcoin" note="Enforced by Bitcoin consensus. Clocks: block height and median time past." events={events.filter(({ lane }) => lane === "bitcoin")}
        selected={selected} onSelect={(event) => select(event.target)} onAction={act} />}
      {focus !== "bitcoin" && <Lane title="Arkade" note="Enforced by the operator. Clock: the operator's clock." events={events.filter(({ lane }) => lane === "arkade")}
        selected={selected} onSelect={(event) => select(event.target)} onAction={act} />}
    </div>
  </div>;
}
