import { useEffect, useRef, useState } from "react";
import type { ChangeEvent } from "react";
import type { CompileResult } from "@arkade-os/compiler";
import type { SourceProjectInput, StudioHost } from "./model";

interface Props {
  project: SourceProjectInput | null;
  host: StudioHost;
  open(project: SourceProjectInput): void;
  close(): void;
}

export function SourceProject({ project, host, open, close }: Props) {
  const [picked, setPicked] = useState("");
  const [error, setError] = useState("");
  const [loaded, setLoaded] = useState<{ project: SourceProjectInput; entry: string; compiler: StudioHost["compiler"]; result: CompileResult }>();
  const filesInput = useRef<HTMLInputElement>(null);
  const folderInput = useRef<HTMLInputElement>(null);
  const reading = useRef(0);
  const compiler = host.compiler;
  const entry = project?.entries.includes(picked) ? picked : project?.entry;
  const current = loaded?.project === project && loaded?.entry === entry && loaded.compiler === compiler ? loaded.result : undefined;

  useEffect(() => () => { reading.current++; }, []);
  useEffect(() => {
    if (!project || !entry || !compiler) return;
    let cancelled = false;
    setLoaded(undefined);
    setError("");
    void import(/* @vite-ignore */ compiler.url).then((engine: typeof import("@arkade-os/compiler")) =>
      engine.compile({ entry, files: project.files }, { debug: false, optimize: compiler.optimize }),
    ).then((result) => {
      if (!cancelled) setLoaded({ project, entry, compiler, result });
    }).catch((failure) => {
      if (!cancelled) setError(String(failure));
    });
    return () => { cancelled = true; };
  }, [project, entry, compiler]);

  async function read(event: ChangeEvent<HTMLInputElement>) {
    const id = ++reading.current;
    const files = [...(event.target.files ?? [])].filter(({ name }) => name.endsWith(".ark"));
    event.target.value = "";
    try {
      if (!files.length || files.reduce((size, file) => size + file.size, 0) > 4 * 1024 * 1024) {
        throw Error("Choose .ark sources totaling up to 4 MiB.");
      }
      const sources = await Promise.all(files.map(async (file) => {
        const name = file.webkitRelativePath || file.name;
        if (/[<>"'&\\:\u0000-\u001f]/.test(name) || name.split("/").some((part) => !part || part === "." || part === "..")) {
          throw Error(`Unsupported source path ${name}.`);
        }
        return [name, await file.text()] as const;
      }));
      const entries = [...new Set(sources.map(([name]) => name))].sort();
      if (entries.length !== files.length) throw Error("Use Open folder to preserve paths when files have the same name.");
      if (id === reading.current) {
        setError("");
        setPicked("");
        open({ entry: entries[0], entries, files: Object.fromEntries(sources) });
      }
    } catch (failure) {
      if (id === reading.current) setError(failure instanceof Error ? failure.message : String(failure));
    }
  }

  const artifact = current?.artifact;
  return <section className="source-project inspector" aria-label="Source project">
    <header className="inspector-header"><h2>Source project</h2>
      <p className="muted">Inspect the contract state and spend paths compiled from your Arkade files.</p></header>
    <div className="inspector-section source-actions">
      <button className="button primary" onClick={() => filesInput.current?.click()}>Open .ark files</button>
      <button className="button" onClick={() => folderInput.current?.click()}>Open folder</button>
      <button className="button" onClick={close}>Graph designer</button>
      {project && entry && <button className="button" onClick={() => host.openInEditor({ entry, files: project.files })}>Open in source editor</button>}
      <input ref={filesInput} type="file" accept=".ark" aria-label="Arkade files" multiple hidden onChange={read} />
      <input ref={(input) => { folderInput.current = input; input?.setAttribute("webkitdirectory", ""); }}
        type="file" aria-label="Arkade project folder" multiple hidden onChange={read} />
    </div>
    {project && <div className="inspector-section">
      <label className="field">Entry file<select className="control" value={entry} onChange={(event) => setPicked(event.target.value)}>
        {project.entries.map((path) => <option key={path}>{path}</option>)}
      </select></label>
      {!current && !error && <p role="status">Compiling source…</p>}
      {artifact && <>
        <h3>{artifact.contractName}</h3>
        {artifact.constructorInputs.length > 0 && <p>Constructor state <code>
          {artifact.constructorInputs.map(({ type, name }) => `${type} ${name}`).join(", ")}
        </code></p>}
        <ul>{artifact.functions.map(({ name, arkade, leaves }) => <li className="source-spend" key={name}>
          <strong>{name}</strong> · {arkade ? "Operator-enforced Arkade spend" : "Bitcoin tapscript"}
          {leaves.length > 0 && <p className="muted">Tapscript leaves <code>{leaves.map(({ name }) => name).join(", ")}</code></p>}
        </li>)}</ul>
      </>}
      {current?.diagnostics.map(({ file, start, message }, index) =>
        <p key={index} className="inline-issue">{file}{start ? `:${start.line}` : ""} · {message}</p>)}
    </div>}
    {error && <p role="alert" className="inspector-section inline-issue">{error}</p>}
  </section>;
}
