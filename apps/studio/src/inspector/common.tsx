import { useId, useState, type MouseEvent, type ReactNode } from "react";
import { Plus, Trash2 } from "lucide-react";
import type { CanvasAction } from "../Canvas";
import { unused, type Allocation, type StudioDoc } from "../engine/plan.ts";
import type { Definitions } from "../engine/simulate.ts";
import type { TimelineEvent } from "../engine/timeline.ts";
import type { StudioIssue } from "../model";
import type { Workspace } from "../useWorkspace";
import type { Selection } from "../model";

export type Update = (change: (draft: StudioDoc) => void) => void;

export interface InspectorContext {
  doc: StudioDoc;
  workspace: Workspace;
  definitions: Definitions;
  update: Update;
  select(selection: Selection | null): void;
  revealSource(path: string, line?: number): void;
  usePath(cardId: string, path: string | undefined): void;
  remove(id: string): void;
  /** Adds `card:<id>` or `funding:<id>` as a further input of a step. */
  addInput(stepId: string, ref: string): void;
  board(fundingId: string): void;
  /** Routes an output to a new contract or recipient created for it. */
  routeToNew(stepId: string, index: number, kind: "graph" | "successor" | "recipient"): void;
  routeToSame(stepId: string, index: number, cardId: string): void;
  /** Opens the contract picker, whose contract becomes the output's target. */
  routeToPicked(stepId: string, index: number): void;
  /** Says a result through the one live region, so a message that appears already filled is still announced. */
  announce(text: string): void;
  /** The scenario's timeline, where a step reads when it becomes available. */
  events: readonly TimelineEvent[];
}

/**
 * Moves focus after a button's action removed the button or disabled it: to the last match of the first
 * selector that finds anything in the button's section. Call it before the action unmounts the button.
 */
export function refocus(from: Element, ...selectors: string[]) {
  const scope = from.closest("section");
  requestAnimationFrame(() => {
    for (const selector of selectors) {
      const found = [...(scope?.querySelectorAll<HTMLElement>(selector) ?? [])].at(-1);
      if (found) return found.focus();
    }
  });
}

type Option = { value: string; label: string };

export function Field({ label, inputLabel, value, onChange, multiline, numeric, placeholder, readOnly, invalid, describedBy }: {
  label: ReactNode; value: string | number; onChange?: (value: string) => void;
  multiline?: boolean; numeric?: boolean; inputLabel?: string; placeholder?: string; readOnly?: boolean;
  invalid?: boolean; describedBy?: string;
}) {
  const Control = multiline ? "textarea" : "input";
  return <label className="field">
    <span>{label}</span>
    <Control className="control" value={value} rows={multiline ? 2 : undefined} aria-label={inputLabel} placeholder={placeholder}
      inputMode={numeric ? "numeric" : undefined} autoComplete="off" spellCheck={false} readOnly={readOnly}
      aria-invalid={invalid || undefined} aria-describedby={describedBy}
      onChange={(event) => {
        const draft = event.target.value;
        if (!numeric || /^\d*$/.test(draft)) onChange?.(draft);
      }} />
  </label>;
}

/** Text that is valid only as a whole, such as hex bytes. A partial entry stays in the field with the reason, and the last valid value stays in use. */
export function DraftField({ label, inputLabel, value, multiline, check, onChange, resetKey }: {
  label: ReactNode; inputLabel?: string; value: string; multiline?: boolean;
  /** Why the text cannot be used yet. */
  check(text: string): string | undefined; onChange(value: string): void;
  /** Changes when the field comes to edit another item. */
  resetKey?: unknown;
}) {
  const scope = JSON.stringify([value, resetKey]);
  const [entry, setEntry] = useState<{ text: string; scope: string }>();
  // An unfinished entry belongs to one value of one item. It is discarded here, during render, so it cannot come back when the earlier value does.
  if (entry && entry.scope !== scope) setEntry(undefined);
  const draft = entry?.scope === scope ? entry.text : undefined;
  const id = useId();
  const problem = draft === undefined ? undefined : check(draft);
  return <>
    <Field label={label} inputLabel={inputLabel} multiline={multiline} value={draft ?? value} invalid={Boolean(problem)} describedBy={problem ? id : undefined}
      onChange={(text) => { const refused = check(text); setEntry(refused ? { text, scope } : undefined); if (!refused) onChange(text); }} />
    {problem && <small id={id} className="field-problem">{problem}</small>}
  </>;
}

/** A whole number with a floor. An entry below it stays in the field with the reason, and the last valid value stays in use. */
export function NumberField({ label, value, min = 0, onChange, className = "" }: {
  label: string; value: number; min?: number; onChange(value: number): void; className?: string;
}) {
  const [draft, setDraft] = useState<string>();
  const id = useId();
  const problem = draft === undefined ? undefined : draft === "" ? "Enter a whole number." : `Enter ${Number.isSafeInteger(Number(draft)) ? `${min} or more` : "a smaller number"}.`;
  return <label className={`field ${className}`}>
    <span>{label}</span>
    <input className="control" inputMode="numeric" autoComplete="off" aria-label={label} value={draft ?? value}
      aria-invalid={problem ? true : undefined} aria-describedby={problem ? id : undefined}
      onChange={(event) => {
        const next = event.target.value;
        if (!/^\d*$/.test(next)) return;
        const valid = next !== "" && Number(next) >= min && Number.isSafeInteger(Number(next));
        setDraft(valid ? undefined : next);
        if (valid) onChange(Number(next));
      }} onBlur={() => setDraft(undefined)} />
    {problem && <small id={id} className="field-problem">{problem} {value} stays in use.</small>}
  </label>;
}

export function Pick({ label, value, values, onChange, disabled }: {
  label: string; value: string; values: readonly (Option | string)[];
  onChange: (value: string) => void; disabled?: boolean;
}) {
  const options = values.map((option) => (typeof option === "string" ? { value: option, label: option } : option));
  if (!options.some((option) => option.value === value)) options.unshift({ value, label: value || "Choose…" });
  return <label className="field">
    <span>{label}</span>
    <select className="control" aria-label={label} value={value} disabled={disabled} onChange={(event) => onChange(event.target.value)}>
      {options.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
    </select>
  </label>;
}

export function Add({ children, onClick, disabled }: { children: ReactNode; onClick: () => void; disabled?: boolean }) {
  return <button className="button inspector-add" type="button" onClick={onClick} disabled={disabled}>
    <Plus size={13} aria-hidden="true" />{children}
  </button>;
}

export function Remove({ label, onClick, disabled }: { label: string; onClick: (event: MouseEvent<HTMLButtonElement>) => void; disabled?: boolean }) {
  return <button className="button inspector-remove" type="button" aria-label={label} title={label} onClick={onClick} disabled={disabled}>
    <Trash2 size={14} aria-hidden="true" />
  </button>;
}

export function Section({ title, children, action, label }: { title: string; children: ReactNode; action?: ReactNode; label?: string }) {
  return <section className="inspector-section" aria-label={label ?? title}>
    <div className="inspector-section-title"><h3>{title}</h3>{action}</div>
    {children}
  </section>;
}

export function Chip({ tone, children }: { tone: "operator" | "bitcoin" | "planned" | "enforced" | "unresolved" | "pending" | "set" | "neutral"; children: ReactNode }) {
  return <span className={`chip chip--${tone}`}>{children}</span>;
}

/** The same three zones for every selection: what this is, what to do next, then its sections. */
export function Frame({ kind, title, lines, actions, issues, children }: {
  kind: string; title: string; lines: ReactNode[]; actions: readonly CanvasAction[]; issues: readonly StudioIssue[]; children: ReactNode;
}) {
  return <div className="inspector">
    <header className="inspector-header" aria-label="What this is">
      <span className="inspector-kind">{kind}</span>
      <h2>{title}</h2>
      {lines.map((line, index) => <p className="inspector-line" key={index}>{line}</p>)}
    </header>
    {issues.length > 0 && <div className="inspector-issues">
      {issues.map((issue, index) => <div className="inline-issue" data-severity={issue.severity} key={index}><span>{issue.message}</span></div>)}
    </div>}
    {actions.length > 0 && <section className="inspector-section inspector-next" aria-label="Next">
      <h3>Next</h3>
      <div className="next-actions">
        {actions.map(({ label, shortcut, run, disabled, primary }) =>
          <button key={shortcut} type="button" className={`button ${primary ? "primary" : ""}`} disabled={disabled} onClick={run}>{label}</button>)}
      </div>
    </section>}
    {children}
  </div>;
}

export function Allocations({ doc, label, assets, onChange, update, remaining }: {
  doc: StudioDoc; label: string; assets: Allocation[]; onChange: (value: Allocation[]) => void; update: Update;
  /** Units of an asset the step still has to place; a new allocation starts from them. */
  remaining?: (asset: string) => string | undefined;
}) {
  const free = doc.assets.filter(({ id }) => !assets.some(({ asset }) => asset === id));
  const unusedAsset = free.find(({ id }) => remaining?.(id)) ?? free[0];
  const patch = (index: number, change: Partial<Allocation>) => onChange(assets.map((entry, i) => (i === index ? { ...entry, ...change } : entry)));
  return <div className="inspector-subsection">
    {assets.map((entry, index) => <div className="field-row" key={index}>
      <Pick label={`${label} asset ${index + 1}`} value={entry.asset} values={doc.assets.map(({ id, label: name }) => ({ value: id, label: name }))}
        onChange={(asset) => { if (!assets.some((other, at) => at !== index && other.asset === asset)) patch(index, { asset }); }} />
      <Field label="Units" inputLabel={`${label} asset ${index + 1} units`} value={entry.amount} numeric onChange={(amount) => patch(index, { amount })} />
      <Remove label={`Remove ${label.toLowerCase()} asset ${index + 1}`} onClick={() => onChange(assets.filter((_, i) => i !== index))} />
    </div>)}
    {assets.map(({ asset }, index) => {
      const at = doc.assets.findIndex(({ id }) => id === asset);
      return doc.assets[at]?.origin.kind === "external" && assets.findIndex((entry) => entry.asset === asset) === index
        ? <Field key={asset} label={`${label} asset ${index + 1} label`} value={doc.assets[at].label} onChange={(name) => update((draft) => { draft.assets[at].label = name; })} /> : null;
    })}
    <div className="next-actions">
      {unusedAsset && <Add onClick={() => onChange([...assets, { asset: unusedAsset.id, amount: remaining?.(unusedAsset.id) ?? "1" }])}>Add asset units</Add>}
      <Add onClick={() => update((draft) => {
        const id = unused("asset-", draft.assets.map((asset) => asset.id));
        const txid = Array.from(crypto.getRandomValues(new Uint8Array(32)), (byte) => byte.toString(16).padStart(2, "0")).join("");
        draft.assets.push({ id, label: unused("ASSET", draft.assets.map((asset) => asset.label)), origin: { kind: "external", txid, gidx: 0 } });
      })}>New external asset</Add>
    </div>
  </div>;
}
