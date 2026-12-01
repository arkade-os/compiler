import type { CompilerArtifact, Parameter } from "@arkade-os/compiler";
import { concat, empty, encodeNum, reversed, sha256, unhex, utf8, type Bytes } from "./bytes.ts";
import type { Item, Script } from "./vm.ts";

/** Ints are decimal strings and bytes are hex without a prefix, as Studio stores constructor values. */
export type Value = string | boolean | Value[] | { [field: string]: Value };
export type Bindings = Readonly<Record<string, Value>>;

/** An `AssetId` field bound to an asset of the plan, `{ "$asset": id }`, so it follows that asset's ID. */
export const assetRef = (value: Value | undefined): string | undefined =>
  (value !== null && typeof value === "object" && !Array.isArray(value) && Object.keys(value).length === 1 && typeof value.$asset === "string" ? value.$asset : undefined);
type Structs = ReadonlyMap<string, readonly Parameter[]>;

export interface Assumption { path: string; type: string; value: string }

export interface Environment {
  operatorKey: Bytes;
  /** BIP68 sequence that `<OPERATOR_EXIT_DELAY>` resolves to. */
  exitSequence: bigint;
}

const nativeStructs: [string, Parameter[]][] = [
  ["AssetId", [{ name: "txid", type: "bytes32" }, { name: "gidx", type: "int" }]],
  ["ScriptPubKey", [{ name: "program", type: "bytes" }, { name: "version", type: "int" }]],
];

export function structsOf(artifact: CompilerArtifact): Structs {
  return new Map([...nativeStructs, ...(artifact.structs ?? []).map(({ name, fields }) => [name, fields] as [string, Parameter[]])]);
}

const arrayType = (type: string) => /^(.+?)\[(\d+)\]((?:\[\d+\])*)$/.exec(type);

/** Scalar leaves of a type in the compiler's flattening order, as `[path, type]`. */
export function leaves(name: string, type: string, structs: Structs): [string, string][] {
  const array = arrayType(type);
  if (array) {
    return Array.from({ length: Number(array[2]) }, (_, i) => leaves(`${name}.${i}`, array[1] + array[3], structs)).flat();
  }
  const fields = structs.get(type);
  return fields ? fields.flatMap((field) => leaves(`${name}.${field.name}`, field.type, structs)) : [[name, type]];
}

/** Leaves that hold an asset ID's txid. Studio stores and shows a txid in display byte order; a script holds it reversed. */
export function txidLeaves(name: string, type: string, structs: Structs): string[] {
  const array = arrayType(type);
  if (array) return Array.from({ length: Number(array[2]) }, (_, i) => txidLeaves(`${name}.${i}`, array[1] + array[3], structs)).flat();
  if (type === "AssetId") return [`${name}.txid`];
  return (structs.get(type) ?? []).flatMap((field) => txidLeaves(`${name}.${field.name}`, field.type, structs));
}

export function lookup(bindings: Bindings, path: string): Value | undefined {
  let value: Value | undefined = bindings[path.split(".")[0]];
  for (const part of path.split(".").slice(1)) {
    if (value === undefined || value === null || typeof value !== "object") return undefined;
    value = Array.isArray(value) ? value[Number(part)] : value[part];
  }
  return value;
}

export function encodeScalar(value: Value, type: string): Bytes {
  if (type === "bool") return value === true || value === "true" ? Uint8Array.of(1) : empty;
  if (typeof value !== "string") throw new Error(`Expected a ${type} value`);
  // An AssetGroup value is the group's position in the asset packet.
  return type === "int" || type === "AssetGroup" ? encodeNum(BigInt(value)) : unhex(value);
}

/**
 * A stand-in for a value the plan leaves pending. It depends on the field's name alone, so contracts
 * spent together agree on a pending field they share, as their real values would have to.
 */
export function assumedScalar(path: string, type: string): Bytes {
  if (type === "int") return encodeNum(1n);
  if (type === "bool") return empty;
  const digest = sha256(utf8(`arkade-studio/assumed/${path}`));
  return type === "bytes20" ? digest.slice(0, 20) : digest;
}

/** A mock approval: valid for whichever key and message a script checks it against. */
export const signed: Bytes = new Uint8Array(64).fill(0x53);
export const badSignature: Bytes = new Uint8Array(64).fill(0xff);

/**
 * Studio's stand-in for a contract's Taproot output key. The real key also commits to the
 * operator key and the leaf tree, which a plan does not have.
 */
export function mockScript(codeHash: string, scalars: readonly Bytes[]): Script {
  // A fixed-width length frames each scalar, so two different argument lists never share their bytes.
  const framed = scalars.flatMap((scalar) => [new Uint8Array(new Uint32Array([scalar.length]).buffer), scalar]);
  return { program: sha256(concat(utf8(`arkade-studio/mock-script/${codeHash}/`), ...framed)), version: 1 };
}

export interface Instance {
  artifact: CompilerArtifact;
  bindings: Bindings;
  /** Scalars fixed by the transaction that creates this instance; they win over its own bindings. */
  inherit?(path: string): Bytes | undefined;
}

export class Resolver {
  readonly assumptions: Assumption[] = [];
  private readonly structs: Structs;
  private readonly types: Map<string, string>;
  private readonly txids: Set<string>;
  private readonly instance: Instance;
  private readonly environment: Environment;

  constructor(instance: Instance, environment: Environment) {
    this.instance = instance;
    this.environment = environment;
    this.structs = structsOf(instance.artifact);
    this.types = new Map(instance.artifact.constructorInputs.flatMap(({ name, type }) => leaves(name, type, this.structs)));
    this.txids = new Set(instance.artifact.constructorInputs.flatMap(({ name, type }) => txidLeaves(name, type, this.structs)));
  }

  scalar(path: string): Bytes {
    const type = this.types.get(path);
    if (!type) throw new Error(`Unknown constructor value <${path}>`);
    const inherited = this.instance.inherit?.(path);
    if (inherited) return inherited;
    const bound = lookup(this.instance.bindings, path);
    if (bound !== undefined && bound !== "") return this.txids.has(path) ? reversed(encodeScalar(bound, type)) : encodeScalar(bound, type);
    const value = assumedScalar(path, type);
    if (!this.assumptions.some((entry) => entry.path === path)) {
      this.assumptions.push({ path, type, value: type === "int" ? "1" : type === "bool" ? "false" : "mock bytes" });
    }
    return value;
  }

  /** Scalars of a whole parameter or of one leaf, in flattening order. */
  expand(path: string): Bytes[] {
    const paths = [...this.types.keys()].filter((leaf) => leaf === path || leaf.startsWith(`${path}.`));
    if (!paths.length) throw new Error(`Unknown constructor value <${path}>`);
    return paths.map((leaf) => this.scalar(leaf));
  }

  get leaves(): string[] { return [...this.types.keys()]; }

  typeOf(path: string): string | undefined { return this.types.get(path); }

  /** The scalars a `<CONTRACT:Name(...)>` token passes to the child's constructor, in order. */
  contractArguments(token: string): Bytes[] {
    const inner = /^<CONTRACT:[A-Za-z0-9_]+\((.*)\)>$/.exec(token)?.[1] ?? "";
    return inner ? inner.split(",").flatMap((arg) => {
      const text = arg.trim();
      const path = /^<(.+)>$/.exec(text);
      return path ? this.expand(path[1]) : [(this.item(text) as { push: Bytes }).push];
    }) : [];
  }

  script(): Script {
    const { artifact } = this.instance;
    return mockScript(artifact.codeHash ?? artifact.contractName, [...this.types.keys()].map((leaf) => this.scalar(leaf)));
  }

  key(token: string): Bytes {
    const [, base, fn] = /^<(?:TWEAK:([^:>]+):|OPERATOR_KEY:?)([^>]*)>$/.exec(token) ?? [];
    const key = base ? this.scalar(base) : this.environment.operatorKey;
    return fn ? sha256(concat(utf8(`arkade-studio/mock-tweak/${fn}/`), key)) : key;
  }

  item(token: string): Item {
    if (token.startsWith("OP_")) {
      const small = /^OP_(\d+)$/.exec(token);
      if (small) return { push: encodeNum(BigInt(small[1])) };
      if (token === "OP_FALSE") return { push: empty };
      if (token === "OP_TRUE") return { push: Uint8Array.of(1) };
      if (token === "OP_1NEGATE") return { push: encodeNum(-1n) };
      return { op: token };
    }
    if (/^-?\d+$/.test(token)) return { push: encodeNum(BigInt(token)) };
    if (token.startsWith("0x")) return { push: unhex(token) };
    if (token === "<OPERATOR_EXIT_DELAY>") return { push: encodeNum(this.environment.exitSequence), label: token };
    if (/^<(?:OPERATOR_KEY|TWEAK:)/.test(token)) return { push: this.key(token), label: token };
    const child = /^<CONTRACT:([A-Za-z0-9_]+)\(/.exec(token);
    if (child) {
      const codeHash = this.instance.artifact.contracts?.[child[1]] ?? child[1];
      return { push: mockScript(codeHash, this.contractArguments(token)).program, label: token };
    }
    const path = /^<([A-Za-z_][A-Za-z0-9_.]*)>$/.exec(token);
    if (path) return { push: this.scalar(path[1]), label: token };
    throw new Error(`Studio cannot resolve the token ${token}`);
  }
}
