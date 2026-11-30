import { useEffect, useState } from "react";
import type { CompileResult } from "@arkade-os/compiler";
import { constructorABI, SourceRouteEditor } from "./SourceRouteEditor";
import { compileStudioSource, permitsBuilderOutput } from "./sourceCompiler";
import type { SourceActor, SourceActorRoute, SourceOutputRoute, SourceProjectInput, StudioCompilerSettings } from "./model";

interface Props {
  actor: SourceActor;
  actors: readonly SourceActor[];
  project: SourceProjectInput;
  compiler: StudioCompilerSettings | null;
  routes: readonly SourceActorRoute[];
  onRoute(spend: string, route: SourceOutputRoute | undefined): void;
  onEdit(): void;
  onEditSource(): void;
  onRemove(): void;
}

export function SourceActorInspector({ actor, actors, project, compiler, routes, onRoute, onEdit, onEditSource, onRemove }: Props) {
  const { entry } = actor;
  const available = Object.hasOwn(project.files, entry);
  const [path, setPath] = useState("");
  const [loaded, setLoaded] = useState<{
    project: SourceProjectInput;
    entry: string;
    compiler: StudioCompilerSettings;
    result?: CompileResult;
    error?: string;
  }>();

  useEffect(() => {
    if (!compiler || !available) return;
    let cancelled = false;
    void compileStudioSource(project, entry, compiler).then((result) => {
      if (!cancelled) setLoaded({ project, entry, compiler, result });
    }).catch((failure: unknown) => {
      if (!cancelled) setLoaded({ project, entry, compiler, error: String(failure) });
    });
    return () => { cancelled = true; };
  }, [project, entry, compiler, available]);

  const current = loaded?.project === project && loaded?.entry === entry && loaded.compiler === compiler ? loaded : undefined;
  const artifact = current?.result?.artifact;
  const parameters = artifact?.constructorInputs.map(({ name }) => name) ?? Object.keys(actor.arguments);
  const changed = Boolean(artifact && constructorABI(artifact) !== actor.abi);
  const group = artifact?.functions.find(({ name }) => name === path) ?? artifact?.functions[0];
  const recipients = actors.filter(({ id }) => id !== actor.id);

  return <aside className="inspector" aria-label="Source actor inspector">
    <header className="inspector-header">
      <h2>{artifact?.contractName ?? actor.contract}</h2>
      <span className="muted">Imported contract instance</span>
      <code>{entry}</code>
    </header>
    {!available && <p className="inspector-section inline-issue" role="alert">Source file is unavailable.</p>}
    {available && !current && <p className="inspector-section" role="status">{compiler ? "Compiling source…" : "Waiting for the compiler…"}</p>}
    {current?.error && <p className="inspector-section inline-issue" role="alert">{current.error}</p>}
    {current?.result?.diagnostics.map(({ severity, file, start, message }, index) =>
      <p key={index} className="inline-issue" data-severity={severity}>{file}{start ? `:${start.line}` : ""} · {message}</p>)}
    {artifact && group && <section className="inspector-section">
      <label className="field">Source spend path
        <select className="control" aria-label="Source spend path" value={group.name} onChange={(event) => setPath(event.target.value)}>
          {artifact.functions.map(({ name }) => <option key={name}>{name}</option>)}
        </select>
      </label>
      <p className="muted">{group.arkade ? "Arkade Script" : "Bitcoin tapscript"}. Use Edit source to add or change a path.</p>
    </section>}
    <section className="inspector-section">
      <h3>Actor setup</h3>
      {actor.parametersPending && <p className="muted">Parameters pending</p>}
      {changed && <p className="inline-issue" role="status">Constructor fields changed. Update actor setup.</p>}
      {parameters.map((name) => {
        const value = Object.hasOwn(actor.arguments, name) ? actor.arguments[name] : "Unset";
        return <p key={name}>{name} <code style={{ overflowWrap: "anywhere" }}>{typeof value === "string" ? value : JSON.stringify(value)}</code></p>;
      })}
      <div className="source-actions">
        <button className="button" onClick={onEdit} disabled={!available}>Edit actor setup</button>
        <button className="button" onClick={onEditSource} disabled={!available}>Edit source</button>
        <button className="button" onClick={onRemove}>Remove source actor</button>
      </div>
    </section>
    {group?.arkade && compiler && !changed && (permitsBuilderOutput(group)
      ? recipients.length > 0
        ? <SourceRouteEditor key={JSON.stringify([actor.id, group.name])} project={project} entries={[]} compiler={compiler} actors={recipients}
            value={routes.find(({ sourceId, spend }) => sourceId === actor.id && spend === group.name)?.route}
            onChange={(route) => onRoute(group.name, route)} />
        : <p className="inspector-section muted">Add another source actor to route this spend.</p>
      : <p className="inspector-section muted">{group.arkade.asm.some((op) => op.startsWith("OP_INSPECTOUTPUT"))
        ? "This spend checks its outputs. Edit source to change its payout rules."
        : "Studio offers output planning for spend paths it recognizes as leaving outputs open."}</p>)}
  </aside>;
}
