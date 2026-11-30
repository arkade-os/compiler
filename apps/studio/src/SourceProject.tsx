import { useEffect, useRef, useState } from "react";
import type { ChangeEvent } from "react";
import type { CompileResult } from "@arkade-os/compiler";
import { ActorPicker } from "./ActorPicker";
import type { SourceActor, SourceOutputRoute, SourceProjectInput, StudioHost } from "./model";
import { SourcePaths } from "./SourcePaths";
import { compileStudioSource, permitsBuilderOutput } from "./sourceCompiler";
import { constructorABI, SourceRouteEditor } from "./SourceRouteEditor";

interface Props {
  project: SourceProjectInput | null;
  host: StudioHost;
  compilerError?: string;
  open(project: SourceProjectInput): void;
  close(): void;
  openWalkthrough(): void;
}

export function SourceProject({ project, host, compilerError, open, close, openWalkthrough }: Props) {
  const [picked, setPicked] = useState("");
  const [path, setPath] = useState<string | null>(null);
  const [actorId, setActorId] = useState<string>();
  const [localActors, setLocalActors] = useState<SourceActor[]>([]);
  const [actorPicker, setActorPicker] = useState<"new" | SourceActor>();
  const [plans, setPlans] = useState(() => new Map<string, Map<string, SourceOutputRoute>>());
  const [error, setError] = useState("");
  const [loaded, setLoaded] = useState<{ project: SourceProjectInput; entry: string; compiler: StudioHost["compiler"]; result: CompileResult }>();
  const filesInput = useRef<HTMLInputElement>(null);
  const folderInput = useRef<HTMLInputElement>(null);
  const reading = useRef(0);
  const compiler = host.compiler;
  const entries = project?.availableEntries ?? project?.entries ?? [];
  const actors = (project?.fromEditor ? host.sourceActors : localActors).filter((actor) => entries.includes(actor.entry));
  const activeActor = actors.find(({ id }) => id === actorId);
  const entry = activeActor?.entry ?? (entries.includes(picked) ? picked : project?.entry);
  const current = loaded?.project === project && loaded?.entry === entry && loaded.compiler === compiler ? loaded.result : undefined;

  useEffect(() => () => { reading.current++; }, []);
  useEffect(() => {
    if (!project || !entry || !compiler) return;
    let cancelled = false;
    setError("");
    void compileStudioSource(project, entry, compiler).then((result) => {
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
      if (id === reading.current) open({ entry: entries[0], entries, files: Object.fromEntries(sources) });
    } catch (failure) {
      if (id === reading.current) setError(failure instanceof Error ? failure.message : String(failure));
    }
  }

  const artifact = current?.artifact;
  const diagram = artifact ?? (!current && !error && !compilerError && loaded?.entry === entry ? loaded?.result.artifact : undefined);
  const group = artifact?.functions.find(({ name }) => name === path);
  const actorParameters = diagram?.constructorInputs.map(({ name }) => name) ?? Object.keys(activeActor?.arguments ?? {});
  const routeOwner = activeActor ? `actor:${activeActor.id}` : `file:${entry}`;
  const routes = plans.get(routeOwner);
  const visibleRoutes = (diagram?.functions ?? []).flatMap((spend) => {
    const route = routes?.get(spend.name);
    if (!route || !permitsBuilderOutput(spend)) return [];
    if (route.actorId) {
      const target = actors.find(({ id }) => id === route.actorId);
      return target ? [[spend.name, { ...route, entry: target.entry, contract: target.contract, arguments: target.arguments }] as const] : [];
    }
    return entries.includes(route.entry) ? [[spend.name, route] as const] : [];
  });
  function openEntry(next: string, instance?: string) {
    setPicked(next);
    setPath(null);
    setActorId(instance);
  }
  function addActor(actor: SourceActor) {
    if (project?.fromEditor) host.addSourceActor(actor);
    else setLocalActors((current) => [...current.filter(({ id }) => id !== actor.id), actor]);
    openEntry(actor.entry, actor.id);
    setActorPicker(undefined);
  }
  function setRoute(spend: string, route: SourceOutputRoute | undefined) {
    if (!entry) return;
    setPlans((current) => {
      const updated = new Map(current.get(routeOwner));
      if (route) updated.set(spend, route);
      else updated.delete(spend);
      return new Map(current).set(routeOwner, updated);
    });
  }
  function edit() {
    if (!project || !entry || (project.fromEditor && host.revealSource(entry))) return;
    host.openInEditor({ entry, files: project.files });
  }

  return <section className="source-project inspector" aria-label="Source project">
    <header className="inspector-header"><h2>{project ? project.explorer ? "Explorer sources" : "Source project" : "Open an Arkade project"}</h2>
      <p className="muted">{project?.explorer ? "Choose an entry file from the Explorer to see its spend paths. Use Edit source to open that file."
        : project ? "Select a path to see its witnesses and compiled script. Edit the contract in the source editor."
        : "Choose a contract or a folder to see its spend paths."}</p></header>
    <div className="inspector-section source-actions">
      {project && <button className="button primary" onClick={edit}>Edit source</button>}
      {project && <button className="button" onClick={() => setActorPicker("new")}>Add actor</button>}
      <button className={`button ${project ? "" : "primary"}`} onClick={() => filesInput.current?.click()}>Open .ark files</button>
      <button className="button" onClick={() => folderInput.current?.click()}>Open folder</button>
      <button className="button" onClick={close}>Back to graph draft</button>
      <button className="button" onClick={openWalkthrough}>Walkthrough</button>
      <input ref={filesInput} type="file" accept=".ark" aria-label="Arkade files" multiple hidden onChange={read} />
      <input ref={(input) => { folderInput.current = input; input?.setAttribute("webkitdirectory", ""); }}
        type="file" aria-label="Arkade project folder" multiple hidden onChange={read} />
    </div>
    {project && <div className="inspector-section source-entry">
      <label className="field">Entry file<select className="control" aria-label="Entry file" value={entry} onChange={(event) => openEntry(event.target.value)}>
        {entries.map((path) => <option key={path}>{path}</option>)}
      </select></label>
      {!current && !error && !compilerError && <p role="status">Compiling source…</p>}
    </div>}
    {project && (diagram || actors.length > 0 || actorPicker) && <div className="source-layout">
      <div className="source-canvas-area">
        <SourcePaths key={entry} artifact={diagram ?? undefined} selection={path} onSelect={setPath}
          routes={Object.fromEntries(visibleRoutes)} actors={actors} activeActor={activeActor} onOpenEntry={openEntry} />
        {actorPicker && <ActorPicker project={project} compiler={compiler} initialEntry={entry}
          value={actorPicker === "new" ? undefined : actorPicker}
          onAdd={addActor} onClose={() => setActorPicker(undefined)} />}
      </div>
      <aside className="source-details" aria-label="Source inspector">
        <header className="inspector-header"><h3>{group?.name ?? diagram?.contractName ?? activeActor?.contract ?? "Source inspector"}</h3></header>
        {activeActor && <section className="inspector-section">
          <h3>{activeActor.parametersPending ? "Actor setup" : "Configured actor"}</h3>
          {activeActor.parametersPending && <p className="muted">Parameters pending</p>}
          {artifact && constructorABI(artifact) !== activeActor.abi &&
            <p className="inline-issue" role="status">Constructor fields changed. Update actor setup.</p>}
          {actorParameters.map((name) => {
            const value = Object.hasOwn(activeActor.arguments, name) ? activeActor.arguments[name] : "Unset";
            return <p key={name}>{name} <code>{typeof value === "string" ? value : JSON.stringify(value)}</code></p>;
          })}
          <button className="button" onClick={() => setActorPicker(activeActor)}>Edit actor setup</button>
        </section>}
        {group ? <>
          {group.arkade && project && compiler && (permitsBuilderOutput(group)
            ? <SourceRouteEditor key={JSON.stringify([routeOwner, group.name])} project={project} entries={entries} compiler={compiler} actors={actors}
                value={routes?.get(group.name)} onChange={(route) => setRoute(group.name, route)} />
            : <section className="inspector-section">
                <h3>Transaction output</h3>
                <p className="muted">Review the compiled script for the spending transaction’s output rules.</p>
              </section>)}
          {group.arkade && <section className="inspector-section">
            <h3>Arkade Script</h3>
            <p>Witness <code>{group.arkade.inputs.map(({ type, name }) => `${type} ${name}`).join(", ") || "None"}</code></p>
            <pre>{group.arkade.asm.join(" ")}</pre>
          </section>}
          {group.leaves.map(({ name, witness, asm }) => <section className="inspector-section" key={name}>
            <h3>Tapscript leaf <code>{name}</code></h3>
            <p>Witness <code>{witness.map(({ type, name }) => `${type} ${name}`).join(", ") || "None"}</code></p>
            <pre>{asm.join(" ")}</pre>
          </section>)}
        </> : artifact && <section className="inspector-section">
          <h3>Constructor state</h3>
          <p><code>{artifact.constructorInputs.map(({ type, name }) => `${type} ${name}`).join(", ") || "None"}</code></p>
          <p className="muted">Select a spend path on the canvas to inspect it.</p>
        </section>}
      </aside>
    </div>}
    {current?.diagnostics.map(({ severity, file, start, message }, index) =>
      <p key={index} className="inline-issue" data-severity={severity}>{file}{start ? `:${start.line}` : ""} · {message}</p>)}
    {error && <p role="alert" className="inspector-section inline-issue">{error}</p>}
    {project && compilerError && <p role="alert" className="inspector-section inline-issue">{compilerError}</p>}
  </section>;
}
