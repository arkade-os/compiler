import { useEffect, useState, type ReactNode } from "react";
import type { CompileResult, CompilerArtifact, StructDefinition } from "@arkade-os/compiler";
import { maxInt, renderValue } from "@arkade-os/compiler-ir";
import { Field } from "./Inspector";
import { compileStudioSource } from "./sourceCompiler";
import type { SourceActor, SourceConstructorValue, SourceOutputRoute, SourceProjectInput, StudioCompilerSettings } from "./model";

interface Props {
  project: SourceProjectInput;
  entries: readonly string[];
  compiler: StudioCompilerSettings;
  value?: SourceOutputRoute;
  actors?: readonly SourceActor[];
  onChange(route: SourceOutputRoute | undefined): void;
}

type ContractSetup = Omit<SourceActor, "id"> & { actorId?: string };
type ContractDraft = Pick<ContractSetup, "entry" | "arguments" | "actorId">;

interface ContractFormProps {
  project: SourceProjectInput;
  entries: readonly string[];
  compiler: StudioCompilerSettings | null;
  value?: ContractDraft;
  initialEntry?: string;
  actors?: readonly SourceActor[];
  fileLabel: string;
  submitLabel: string;
  focusFile?: boolean;
  lockFile?: boolean;
  allowPlaceholders?: boolean;
  submitWithPlaceholders?: boolean;
  outputAmount?: (clearError: () => void) => ReactNode;
  footer?: ReactNode;
  onCommit(contract: ContractSetup): void;
}

type Structs = ReadonlyMap<string, StructDefinition["fields"]>;
const noStructs: Structs = new Map();
const assetIdFields = [{ name: "txid", type: "bytes32" }, { name: "gidx", type: "int" }];
const maxSatoshis = 2_100_000_000_000_000n;

export function constructorABI(artifact: CompilerArtifact) {
  const structs = new Map(artifact.structs?.map(({ name, fields }) => [name, fields]));
  const used = new Map<string, StructDefinition["fields"]>();
  const visit = (type: string) => {
    const name = type.split("[", 1)[0];
    const fields = structs.get(name);
    if (!fields || used.has(name)) return;
    used.set(name, fields.map(({ name, type }) => ({ name, type })));
    fields.forEach(({ type }) => visit(type));
  };
  const inputs = artifact.constructorInputs.map(({ name, type }) => ({ name, type }));
  inputs.forEach(({ type }) => visit(type));
  return JSON.stringify([inputs, [...used]]);
}

function draftArguments(route?: ContractDraft) {
  return Object.fromEntries(Object.entries(route?.arguments ?? {}).map(([name, value]) =>
    [name, typeof value === "object" ? JSON.stringify(value) : String(value === "" ? "0x" : value)],
  ));
}

function constructorValue(raw: unknown, type: string, structs: Structs): SourceConstructorValue {
  const array = /^([^\[]+)\[([1-9]\d*)\](.*)$/.exec(type);
  if (array) {
    const [, element, length, dimensions] = array;
    if (!Array.isArray(raw) || raw.length !== Number(length)) throw new Error(`Expected ${length} array elements for ${type}.`);
    return raw.map((value) => constructorValue(value, element + dimensions, structs));
  }

  const fields = structs.get(type);
  if (fields) {
    if (typeof raw !== "object" || raw === null || Array.isArray(raw) ||
        Object.keys(raw).length !== fields.length || fields.some(({ name }) => !Object.hasOwn(raw, name))) {
      throw new Error(`Expected an object with fields ${fields.map(({ name }) => name).join(", ")}.`);
    }
    const values = Object.fromEntries(fields.map(({ name, type }) =>
      [name, constructorValue((raw as Record<string, unknown>)[name], type, structs)],
    ));
    if (type === "AssetId") {
      const index = BigInt(String(values.gidx));
      if (index < 0n || index > 65_535n) throw new Error("Asset group index must be from 0 to 65,535.");
    }
    return values;
  }

  let literal = typeof raw === "string" ? raw.trim() : raw;
  if (type === "int" && typeof literal === "number" && Number.isSafeInteger(literal)) literal = String(literal);
  if (type === "bool" && (literal === "true" || literal === "false")) literal = literal === "true";
  if ((type === "pubkey" || type.startsWith("bytes")) && typeof literal === "string") {
    literal = literal.replace(/^0x/i, "").toLowerCase();
  }
  if (typeof literal !== "string" && typeof literal !== "boolean") throw new Error(`Expected a ${type} value.`);
  if (type === "int" && typeof literal === "string" && /^-[1-9]\d{0,18}$/.test(literal) && BigInt(literal) >= -maxInt) {
    return literal;
  }
  renderValue({ kind: "literal", value: literal }, type, [], noStructs);
  return literal;
}

export function SourceContractForm({
  project, entries, compiler, value, initialEntry, actors = [], fileLabel, submitLabel,
  focusFile, lockFile, allowPlaceholders, submitWithPlaceholders, outputAmount, footer, onCommit,
}: ContractFormProps) {
  const [choice, setChoice] = useState(value?.actorId ? `actor:${value.actorId}` : value?.entry ?? initialEntry ?? "");
  const [argumentsDraft, setArgumentsDraft] = useState(() => draftArguments(value));
  const [inputError, setInputError] = useState("");
  const [loaded, setLoaded] = useState<{
    entry: string;
    project: SourceProjectInput;
    compiler: StudioCompilerSettings;
    artifact: CompileResult["artifact"];
    error: string;
  }>();

  const actorId = choice.startsWith("actor:") ? choice.slice(6) : undefined;
  const actor = actorId ? actors.find(({ id }) => id === actorId) : undefined;
  const entry = actorId ? actor?.entry ?? "" : choice;
  const hasEntry = Boolean(entry && Object.hasOwn(project.files, entry));

  useEffect(() => {
    if (!compiler || !hasEntry) return;
    let cancelled = false;
    void compileStudioSource(project, entry, compiler).then(({ artifact, diagnostics }) => {
      if (cancelled) return;
      const error = artifact ? "" : diagnostics.find(({ severity }) => severity === "error")?.message ?? "Choose a file that defines a contract.";
      setLoaded({ entry, project, compiler, artifact, error });
    }).catch((error: unknown) => {
      if (!cancelled) setLoaded({ entry, project, compiler, artifact: null, error: String(error) });
    });
    return () => { cancelled = true; };
  }, [entry, project, compiler, hasEntry]);

  const current = loaded?.entry === entry && loaded.project === project && loaded.compiler === compiler ? loaded : undefined;
  const artifact = current?.artifact;
  const abi = artifact ? constructorABI(artifact) : "";
  const staleActor = Boolean(actor && artifact && actor.abi !== abi);
  const structs = new Map(artifact?.structs?.map(({ name, fields }) => [name, fields]));
  // The compiler artifact omits native struct declarations.
  structs.set("AssetId", assetIdFields);
  structs.set("ScriptPubKey", [{ name: "program", type: "bytes" }, { name: "version", type: "int" }]);
  const compound = (type: string) => type.includes("[") || structs.has(type);
  const displayed = actor ? draftArguments(actor) : argumentsDraft;
  const hasValue = (name: string) => Object.hasOwn(displayed, name);
  const draftValue = (name: string) => hasValue(name) ? displayed[name] : "";

  function connect(withPlaceholders = false) {
    if (!artifact || staleActor) return;
    setInputError("");
    try {
      const inputs = artifact.constructorInputs;
      const args = Object.fromEntries(inputs.flatMap(({ name, type }) => {
        const field = draftValue(name);
        const unset = actor ? actor.parametersPending && !hasValue(name) : withPlaceholders && !field.trim();
        if (unset) return [];
        try {
          return [[name, constructorValue(compound(type) ? JSON.parse(field) : field, type, structs)] as const];
        } catch (error) {
          if (error instanceof SyntaxError) throw new Error(`${name} (${type}). Enter ${type} as JSON.`);
          const message = error instanceof Error ? error.message : String(error);
          throw new Error(`${name} (${type}). ${message}`);
        }
      }));
      onCommit({ entry, contract: artifact.contractName, arguments: args, abi, actorId,
        parametersPending: Object.keys(args).length < inputs.length });
    } catch (error) {
      setInputError(error instanceof Error ? error.message : String(error));
    }
  }

  return <form onSubmit={(event) => { event.preventDefault(); connect(submitWithPlaceholders); }}>
    <label className="field">{fileLabel}
      <select className="control" aria-label={fileLabel} value={choice} autoFocus={focusFile} disabled={lockFile} onChange={(event) => {
        const next = event.target.value;
        setChoice(next);
        setArgumentsDraft(next === value?.entry && !value.actorId ? draftArguments(value) : {});
        setInputError("");
      }}>
        <option value="">Choose a contract…</option>
        {actorId && !actor && <option value={choice}>Unavailable actor</option>}
        {!actorId && choice && !entries.includes(choice) && <option value={choice}>{choice}</option>}
        {actors.length > 0 && <optgroup label="Source actors">
          {actors.map(({ id, contract, entry, parametersPending }, index) =>
            <option key={id} value={`actor:${id}`}>{contract} ({entry}, actor {index + 1}){parametersPending ? " · parameters pending" : ""}</option>)}
        </optgroup>}
        {entries.map((path) => <option key={path}>{path}</option>)}
      </select>
    </label>
    {choice && !hasEntry && <p className="inline-issue" role="alert">Choose an available contract file.</p>}
    {hasEntry && !current && <p role="status">{compiler ? "Compiling contract…" : "Waiting for the compiler…"}</p>}
    {current?.error && <p className="inline-issue" role="alert">{current.error}</p>}
    {staleActor && <p className="inline-issue" role="alert">Review this actor’s constructor values before routing an output to it.</p>}
    {artifact && <>
      {outputAmount?.(() => setInputError(""))}
      {submitWithPlaceholders && artifact.constructorInputs.length > 0 &&
        <p className="muted">Leave any field blank to fill it in later.</p>}
      {!actor && artifact.constructorInputs.some(({ type }) => compound(type)) &&
        <p className="muted">Enter structs and arrays as JSON. Use strings for large integers.</p>}
      {artifact.constructorInputs.map(({ name, type }) => actor
        ? <label className="field" key={name}><span>{name} ({type})</span>
            <input className="control" aria-label={name} value={hasValue(name) ? draftValue(name) : "Unset"} readOnly />
          </label>
        : <Field key={name} label={`${name} (${type})`}
            inputLabel={name} multiline={compound(type)} value={draftValue(name)}
            onChange={(next) => { setArgumentsDraft((fields) => ({ ...fields, [name]: next })); setInputError(""); }} />)}
    </>}
    {inputError && <p className="inline-issue" role="alert">{inputError}</p>}
    <div className="source-actions">
      <button className="button primary" type="submit" disabled={!artifact || staleActor}>{submitLabel}</button>
      {allowPlaceholders && Boolean(artifact?.constructorInputs.length) &&
        <button className="button" type="button" onClick={() => connect(true)}>Add with placeholders</button>}
      {footer}
    </div>
  </form>;
}

export function SourceRouteEditor({ project, entries, compiler, value, actors, onChange }: Props) {
  const [sats, setSats] = useState(value?.sats ?? "330");
  return <section className="inspector-section" aria-label="Planned output">
    <h3>Planned output</h3>
    <p className="muted">Choose the next contract and its constructor values.</p>
    <SourceContractForm project={project} entries={entries} compiler={compiler} value={value} actors={actors}
      fileLabel="Recipient contract" submitLabel={value ? "Update output route" : "Connect output"}
      outputAmount={(clearError) => <Field label="Output satoshis" value={sats} numeric onChange={(next) => {
        setSats(next);
        clearError();
      }} />}
      footer={value && <button className="button" type="button" onClick={() => onChange(undefined)}>Remove output route</button>}
      onCommit={({ entry, contract, arguments: args, actorId }) => {
        const amount = sats.trim();
        if (!/^[1-9]\d{0,15}$/.test(amount) || BigInt(amount) < 330n || BigInt(amount) > maxSatoshis) {
          throw new Error("Enter an output amount from 330 to 2,100,000,000,000,000 sats.");
        }
        onChange({ entry, contract, sats: amount, arguments: args, ...(actorId ? { actorId } : {}) });
      }} />
  </section>;
}
