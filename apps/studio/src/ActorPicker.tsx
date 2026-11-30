import { X } from "lucide-react";
import { SourceContractForm } from "./SourceRouteEditor";
import type { SourceActor, SourceProjectInput, StudioCompilerSettings } from "./model";

interface Props {
  project: SourceProjectInput;
  compiler: StudioCompilerSettings | null;
  initialEntry?: string;
  value?: SourceActor;
  onAdd(actor: SourceActor): void;
  onClose(): void;
  onNew?(): void;
}

export function ActorPicker({ project, compiler, initialEntry, value, onAdd, onClose, onNew }: Props) {
  return <section className="actor-picker" aria-label="Add actor" onKeyDown={(event) => {
    if (event.key === "Escape" && !event.defaultPrevented) {
      event.preventDefault();
      event.stopPropagation();
      onClose();
    }
  }}>
    <div className="inspector-section-title">
      <h2>{value ? "Configure actor" : "Add actor"}</h2>
      <button className="icon-button" type="button" aria-label="Close actor picker" autoFocus={Boolean(value)}
        onClick={onClose}><X size={16} aria-hidden /></button>
    </div>
    <SourceContractForm key={value?.id ?? "new"} project={project} entries={project.availableEntries ?? project.entries}
      compiler={compiler} value={value} initialEntry={initialEntry} fileLabel="Contract file"
      submitLabel={value ? "Save actor" : "Add actor"} focusFile={!value} lockFile={Boolean(value)} allowPlaceholders={!value}
      submitWithPlaceholders={Boolean(value)}
      footer={onNew && <button className="button" type="button" onClick={onNew}>New contract</button>}
      onCommit={({ entry, contract, arguments: args, abi, parametersPending }) =>
        onAdd({ id: value?.id ?? crypto.randomUUID(), entry, contract, arguments: args, abi, parametersPending })} />
  </section>;
}
