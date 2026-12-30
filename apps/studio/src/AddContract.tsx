import { useEffect, useRef, useState } from "react";
import { X } from "lucide-react";
import type { Value } from "./engine/instantiate.ts";
import { structsOf } from "./engine/instantiate.ts";
import { ValuesForm } from "./inspector/CardInspector";
import type { ExplorerSources, StudioCompilerSettings } from "./model";
import { compileEntry, type Compiled } from "./useWorkspace";

interface Props {
  explorer: ExplorerSources;
  compiler: StudioCompilerSettings | null;
  initialEntry?: string;
  assets: readonly { id: string; label: string }[];
  onPlace(entry: string, bindings: Record<string, Value>): void;
  onNew(): void;
  onClose(): void;
  /** Says that a file compiled: its summary appears already filled, which a screen reader may not read. */
  announce(text: string): void;
}

/** One picker for both origins: an Explorer file, or a new definition authored on the graph. */
export function AddContract({ explorer, compiler, initialEntry, assets, onPlace, onNew, onClose, announce }: Props) {
  const [entry, setEntry] = useState(initialEntry && explorer.entries.includes(initialEntry) ? initialEntry : "");
  const [loaded, setLoaded] = useState<{ entry: string; files: object; compiler: object; result: Compiled }>();
  const section = useRef<HTMLElement>(null);
  const opener = useRef<HTMLElement | null>(null);
  useEffect(() => {
    const scope = section.current?.getRootNode();
    opener.current = (scope instanceof ShadowRoot ? scope.activeElement : document.activeElement) as HTMLElement | null;
    section.current?.querySelector("select")?.focus();
  }, []);
  // Closing without placing returns focus to whatever opened the picker.
  const dismiss = () => { onClose(); opener.current?.focus(); };
  const available = Boolean(entry && Object.hasOwn(explorer.files, entry));

  useEffect(() => {
    if (!compiler || !available) return;
    let cancelled = false;
    void compileEntry(compiler, entry, explorer.files).then((result) => {
      if (cancelled) return;
      setLoaded({ entry, files: explorer.files, compiler, result });
      const { artifact: compiled } = result;
      if (compiled) announce(`${compiled.contractName} compiled: ${compiled.functions.length} spend path(s), ${compiled.constructorInputs.length} constructor value(s).`);
    });
    return () => { cancelled = true; };
  }, [entry, explorer.files, compiler, available]);

  // A result is for one file set and one compiler: after the version or Optimize changes, the old one places nothing.
  const current = loaded?.entry === entry && loaded.files === explorer.files && loaded.compiler === compiler ? loaded.result : undefined;
  const artifact = current?.artifact;
  const problem = current && !artifact
    ? current.error ?? current.diagnostics.find(({ severity }) => severity === "error")?.message ?? "Choose a file that defines a contract."
    : undefined;
  return <section ref={section} className="actor-picker" aria-label="Add contract" onKeyDown={(event) => {
    if (event.key !== "Escape" || event.defaultPrevented) return;
    event.preventDefault();
    event.stopPropagation();
    dismiss();
  }}>
    <div className="inspector-section-title">
      <h2>Add contract</h2>
      <button className="icon-button" type="button" aria-label="Close contract picker" onClick={dismiss}><X size={16} aria-hidden /></button>
    </div>
    <label className="field">Explorer contract
      <select className="control" aria-label="Explorer contract" value={entry} onChange={(event) => setEntry(event.target.value)}>
        <option value="">Choose a contract file…</option>
        {explorer.entries.map((path) => <option key={path}>{path}</option>)}
      </select>
    </label>
    {available && !current && <p>{compiler ? "Compiling contract…" : "Waiting for the compiler…"}</p>}
    {problem && <p className="inline-issue" role="alert">{problem}</p>}
    {artifact && <>
      <p className="muted"><strong>{artifact.contractName}</strong> · {artifact.functions.length} spend path{artifact.functions.length === 1 ? "" : "s"}: {artifact.functions.map(({ name }) => name).join(", ")}</p>
      <ValuesForm key={entry} fields={artifact.constructorInputs} structs={structsOf(artifact)} bindings={{}} assets={assets} submit="Place contract"
        onSave={(bindings) => onPlace(entry, bindings)} />
      {artifact.constructorInputs.length === 0 && <button className="button primary" type="button" onClick={() => onPlace(entry, {})}>Place contract</button>}
    </>}
    <div className="picker-divider"><span>or</span></div>
    <button className="button" type="button" onClick={onNew}>New graph-authored contract</button>
    <p className="muted">A graph-authored contract has no source file yet. You define its paths by adding transaction steps, and Studio generates the <code>.ark</code>.</p>
  </section>;
}
