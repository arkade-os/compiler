import { asBool, concat, decodeNum, empty, encodeNum, equal, hex, isMinimalNum, reversed, ripemd160, sha256, utf8, type Bytes } from "./bytes.ts";

export interface Script { program: Bytes; version: number }
/** `txid` is in internal byte order, as the VM pushes it. */
export interface AssetId { txid: Bytes; gidx: number }
export interface GroupInput { type: 1 | 2; index: number; amount: bigint; txid?: Bytes }
export interface GroupOutput { index: number; amount: bigint }
export interface AssetGroup {
  assetId?: AssetId;
  control?: { assetId: AssetId } | { group: number };
  metadataHash?: Bytes;
  /** The group carries metadata. This mock does not build its Merkle root. */
  metadata?: boolean;
  inputs: GroupInput[];
  outputs: GroupOutput[];
}
export interface TxInput {
  value: bigint;
  script: Script;
  /** Packets of the transaction that created this output; absent when that transaction is unknown. */
  prevPackets?: ReadonlyMap<number, Bytes>;
  sequence?: number;
}
export interface TxOutput { value: bigint; script: Script }
export interface MockTx {
  id: Bytes;
  inputs: TxInput[];
  outputs: TxOutput[];
  packets: ReadonlyMap<number, Bytes>;
  /** The asset packet's groups; absent when the transaction carries no asset packet. */
  groups?: AssetGroup[];
  locktime?: number;
}

export interface RunContext {
  tx: MockTx;
  inputIndex: number;
  /** Operator clock in Unix seconds, read by OP_CHECKTIME. */
  now: bigint;
  /** Unix expiry of the virtual output being spent, read by OP_PUSHEXPIRY. */
  expiry?: bigint;
  /** Canonical JSON of the message a registration proof commits to; absent outside a proof. */
  intentMessage?: string;
  checkSig(signature: Bytes, key: Bytes): boolean;
  checkSigFromStack(signature: Bytes, key: Bytes, message: Bytes): boolean;
  /** Bitcoin-enforced locks; return a reason when the lock is not satisfied. */
  relativeLock?(sequence: bigint): string | undefined;
  absoluteLock?(locktime: bigint): string | undefined;
}

export type Item = { push: Bytes; label?: string } | { op: string };
export interface Read { at: number; what: string; value: string }
export interface Failure { at: number; error: string }
export interface RunResult {
  ok: boolean;
  /** The first failure, which is where the emulator stops. */
  error?: string;
  /** Index of the item that failed first, or `items.length` for the final stack check. */
  failedAt?: number;
  /** Set when execution stopped at an opcode this mock VM does not implement. */
  unsupported?: string;
  reads: Read[];
  /** Every failed check in survey mode; at most one otherwise. */
  failures: Failure[];
  /** Which items ran. Items in a branch not taken, or after a stop, did not. */
  ran: boolean[];
  /** Index where execution could not continue, when it did not reach the end. */
  stoppedAt?: number;
}

class ScriptFailure extends Error {
  unsupported?: string;
  constructor(message: string, unsupported?: string) {
    super(message);
    this.unsupported = unsupported;
  }
}
const fail = (message: string): never => { throw new ScriptFailure(message); };
const maxElement = 520;

/** A JSON number's exact integer value, or undefined when it is not an integer (emulator `parseJSONInteger`). */
function jsonInteger(raw: string): bigint | undefined {
  const match = /^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(raw);
  if (!match) return undefined;
  const [, sign, whole, fraction = "", exponent = "0"] = match;
  const digits = (whole + fraction).replace(/^0+/, "");
  if (!digits) return 0n;
  const scale = Number(exponent) - fraction.length;
  if (digits.length + scale > 1255) fail("intent message number exceeds the BigNum range");
  if (scale >= 0) return BigInt(sign + digits + "0".repeat(scale));
  const kept = digits.length + scale;
  return kept > 0 && /^0+$/.test(digits.slice(kept)) ? BigInt(sign + digits.slice(0, kept)) : undefined;
}

/** A JSON number kept as its source text, so an integer is read exactly. */
class JsonNumber {
  readonly source: string;
  constructor(source: string) { this.source = source; }
  toJSON() { return Number(this.source); }
}

function parseMessage(text: string): unknown {
  type Reviver = (key: string, value: unknown, context?: { source?: string }) => unknown;
  // ponytail: a runtime without source access in the reviver falls back to the parsed number's own text.
  const reviver: Reviver = (_key, value, context) => (typeof value === "number" ? new JsonNumber(context?.source ?? String(value)) : value);
  return (JSON.parse as (text: string, reviver: Reviver) => unknown)(text, reviver);
}
const maxSats = 2_100_000_000_000_000n;

/**
 * Runs a script. In survey mode a failed check is recorded and execution continues, so every
 * assertion reports a result; the first failure is still what the emulator would return.
 */
export function run(items: readonly Item[], witness: readonly Bytes[], ctx: RunContext, survey = false): RunResult {
  const stack: Bytes[] = [...witness];
  const alt: Bytes[] = [];
  const conditions: boolean[] = [];
  const reads: Read[] = [];
  const failures: Failure[] = [];
  const ran: boolean[] = items.map(() => false);
  let at = 0;
  const { tx } = ctx;
  // A check whose stack effect is complete can be noted and passed over; anything else stops the run.
  const soft = (message: string) => {
    if (!survey) fail(message);
    failures.push({ at, error: message });
  };

  const pop = () => stack.pop() ?? fail(`index 0 is invalid for stack size 0`);
  const peek = (depth = 0) => stack[stack.length - 1 - depth] ?? fail(`index ${depth} is invalid for stack size ${stack.length}`);
  const push = (item: Bytes) => {
    if (item.length > maxElement) fail(`element size ${item.length} exceeds max allowed size ${maxElement}`);
    stack.push(item);
  };
  const num = (bytes: Bytes, limit = maxElement) => {
    if (bytes.length > limit) fail(`numeric value encoded as ${hex(bytes)} is ${bytes.length} bytes which exceeds the max allowed of ${limit}`);
    if (!isMinimalNum(bytes)) fail(`numeric value encoded as ${hex(bytes)} is not minimally encoded`);
    return decodeNum(bytes);
  };
  const popNum = () => num(pop());
  const popInt = () => Number(num(pop(), 4));
  const pushNum = (value: bigint | number) => push(encodeNum(BigInt(value)));
  const pushBool = (value: boolean) => push(value ? Uint8Array.of(1) : empty);
  const read = (what: string, value: string) => { reads.push({ at, what, value }); };
  const verify = (name: string) => { if (!asBool(pop())) soft(`${name} failed`); };
  const input = (index: number) => {
    if (index < 0) fail("input index cannot be negative");
    return tx.inputs[index] ?? fail("input index out of range");
  };
  const output = (index: number) => {
    if (index < 0) fail("output index cannot be negative");
    return tx.outputs[index] ?? fail("output index out of range");
  };
  const pushScript = (what: string, { program, version }: Script) => {
    read(what, `v${version} ${hex(program)}`);
    push(program);
    pushNum(version);
  };
  const pushValue = (what: string, value: bigint) => {
    if (value < 0n || value > maxSats) fail("value out of range");
    read(what, `${value} sats`);
    pushNum(value);
  };
  const groups = () => tx.groups ?? fail("no asset packet");
  const group = (k: number) => groups()[k] ?? fail("group index out of range");
  const groupId = (k: number): AssetId => {
    const { assetId } = group(k);
    if (!assetId) return { txid: tx.id, gidx: k };
    if (equal(assetId.txid, tx.id)) fail("explicit asset id collides with fresh issuance identity");
    return assetId;
  };
  // Display byte order, as asset IDs read everywhere else.
  const assetLabel = ({ txid, gidx }: AssetId) => `${hex(reversed(txid)).slice(0, 8)}…:${gidx}`;
  const popAssetId = (): AssetId => {
    const gidx = popInt();
    const txid = pop();
    if (txid.length !== 32) fail("invalid asset_txid length");
    if (gidx < 0 || gidx > 65_535) fail("asset_gidx out of range");
    return { txid, gidx };
  };
  const sameAsset = (a: AssetId, b: AssetId) => a.gidx === b.gidx && equal(a.txid, b.txid);
  const pushAssetId = ({ txid, gidx }: AssetId) => { push(txid); pushNum(gidx); };
  const sum = (records: readonly { amount: bigint }[]) => records.reduce((total, { amount }) => total + amount, 0n);
  const packet = (what: string, found: Bytes | undefined) => {
    if (found && found.length > maxElement) fail(`packet content size ${found.length} exceeds max allowed size ${maxElement}`);
    read(what, found ? `0x${hex(found)}` : "absent");
    push(found ?? empty);
    pushNum(found ? 1 : 0);
  };
  const packetType = (type: number) => (type < 0 || type > 255 ? fail("packet type out of range") : type);
  const compare = (test: (a: bigint, b: bigint) => boolean) => { const b = popNum(); const a = popNum(); pushBool(test(a, b)); };
  const arith = (apply: (a: bigint, b: bigint) => bigint) => { const b = popNum(); const a = popNum(); pushNum(apply(a, b)); };
  const pick = (remove: boolean) => {
    const depth = popInt();
    if (depth < 0 || depth >= stack.length) fail(`index ${depth} is invalid for stack size ${stack.length}`);
    const index = stack.length - 1 - depth;
    push(remove ? stack.splice(index, 1)[0] : stack[index]);
  };
  const checkSig = () => {
    const key = pop();
    const signature = pop();
    if (!key.length) fail("public key is empty");
    if (!signature.length) return push(empty);
    const valid = ctx.checkSig(signature, key);
    read(`signature for ${hex(key).slice(0, 8)}…`, valid ? "valid (mock)" : "invalid (mock)");
    if (!valid) soft("signature not empty on failed checksig");
    pushBool(valid);
  };

  const ops: Record<string, () => void> = {
    OP_NOP: () => {},
    OP_VERIFY: () => verify("OP_VERIFY"),
    OP_RETURN: () => fail("script returned early"),
    OP_TOALTSTACK: () => alt.push(pop()),
    OP_FROMALTSTACK: () => push(alt.pop() ?? fail("index 0 is invalid for stack size 0")),
    OP_DROP: () => { pop(); },
    OP_2DROP: () => { pop(); pop(); },
    OP_DUP: () => push(peek()),
    OP_2DUP: () => { const a = peek(1); const b = peek(); push(a); push(b); },
    OP_3DUP: () => { const a = peek(2); const b = peek(1); const c = peek(); push(a); push(b); push(c); },
    OP_IFDUP: () => { if (asBool(peek())) push(peek()); },
    OP_DEPTH: () => pushNum(stack.length),
    OP_NIP: () => { const top = pop(); pop(); push(top); },
    OP_OVER: () => push(peek(1)),
    OP_2OVER: () => { const a = peek(3); const b = peek(2); push(a); push(b); },
    OP_PICK: () => pick(false),
    OP_ROLL: () => pick(true),
    OP_ROT: () => { const c = pop(); const b = pop(); const a = pop(); push(b); push(c); push(a); },
    OP_2ROT: () => { const moved = stack.splice(stack.length - 6, 2); if (moved.length < 2) fail("index 5 is invalid for stack size"); stack.push(...moved); },
    OP_SWAP: () => { const b = pop(); const a = pop(); push(b); push(a); },
    OP_2SWAP: () => { const d = pop(); const c = pop(); const b = pop(); const a = pop(); push(c); push(d); push(a); push(b); },
    OP_TUCK: () => { const b = pop(); const a = pop(); push(b); push(a); push(b); },
    OP_CAT: () => { const b = pop(); const a = pop(); push(concat(a, b)); },
    OP_SIZE: () => pushNum(peek().length),
    OP_EQUAL: () => pushBool(equal(pop(), pop())),
    OP_EQUALVERIFY: () => { pushBool(equal(pop(), pop())); verify("OP_EQUALVERIFY"); },
    OP_1ADD: () => pushNum(popNum() + 1n),
    OP_1SUB: () => pushNum(popNum() - 1n),
    OP_NEGATE: () => pushNum(-popNum()),
    OP_ABS: () => { const n = popNum(); pushNum(n < 0n ? -n : n); },
    OP_NOT: () => pushNum(popNum() === 0n ? 1 : 0),
    OP_0NOTEQUAL: () => pushNum(popNum() === 0n ? 0 : 1),
    OP_ADD: () => arith((a, b) => a + b),
    OP_SUB: () => arith((a, b) => a - b),
    OP_MUL: () => arith((a, b) => a * b),
    OP_DIV: () => arith((a, b) => (b === 0n ? fail("division by zero") : a / b)),
    OP_MOD: () => arith((a, b) => (b === 0n ? fail("division by zero") : a % b)),
    OP_MIN: () => arith((a, b) => (a < b ? a : b)),
    OP_MAX: () => arith((a, b) => (a > b ? a : b)),
    OP_BOOLAND: () => compare((a, b) => a !== 0n && b !== 0n),
    OP_BOOLOR: () => compare((a, b) => a !== 0n || b !== 0n),
    OP_NUMEQUAL: () => compare((a, b) => a === b),
    OP_NUMEQUALVERIFY: () => { compare((a, b) => a === b); verify("OP_NUMEQUALVERIFY"); },
    OP_NUMNOTEQUAL: () => compare((a, b) => a !== b),
    OP_LESSTHAN: () => compare((a, b) => a < b),
    OP_GREATERTHAN: () => compare((a, b) => a > b),
    OP_LESSTHANOREQUAL: () => compare((a, b) => a <= b),
    OP_GREATERTHANOREQUAL: () => compare((a, b) => a >= b),
    OP_WITHIN: () => { const max = popNum(); const min = popNum(); const x = popNum(); pushBool(x >= min && x < max); },
    OP_BIN2NUM: () => { const bytes = pop(); push(encodeNum(decodeNum(bytes))); },
    OP_SHA256: () => push(sha256(pop())),
    OP_HASH256: () => push(sha256(sha256(pop()))),
    OP_RIPEMD160: () => push(ripemd160(pop())),
    OP_HASH160: () => push(ripemd160(sha256(pop()))),
    OP_CHECKSIG: checkSig,
    OP_CHECKSIGVERIFY: () => { checkSig(); verify("OP_CHECKSIGVERIFY"); },
    OP_CHECKSIGADD: () => {
      const key = pop(); const count = popNum(); const signature = pop();
      if (!signature.length) return pushNum(count);
      const valid = ctx.checkSig(signature, key);
      if (!valid) soft("signature not empty on failed checksig");
      pushNum(valid ? count + 1n : count);
    },
    OP_CHECKSIGFROMSTACK: () => {
      const key = pop(); const message = pop(); const signature = pop();
      if (!signature.length) return push(empty);
      const valid = ctx.checkSigFromStack(signature, key, message);
      read(`signature over 0x${hex(message).slice(0, 8)}… for ${hex(key).slice(0, 8)}…`, valid ? "valid (mock)" : "invalid (mock)");
      if (!valid) soft("signature verification failed");
      push(valid ? Uint8Array.of(1) : empty);
    },
    OP_CHECKSEQUENCEVERIFY: () => {
      const sequence = num(peek());
      if (sequence < 0n) fail(`negative sequence: ${sequence}`);
      const reason = ctx.relativeLock ? ctx.relativeLock(sequence) : "relative locks are Bitcoin-enforced and need a chain context";
      read("relative lock (BIP68 sequence)", String(sequence));
      if (reason) soft(reason);
    },
    OP_CHECKLOCKTIMEVERIFY: () => {
      const locktime = num(peek());
      if (locktime < 0n) fail(`negative lock time: ${locktime}`);
      const reason = ctx.absoluteLock ? ctx.absoluteLock(locktime) : "absolute locks are Bitcoin-enforced and need a chain context";
      read("absolute lock (nLockTime)", String(locktime));
      if (reason) soft(reason);
    },
    OP_CHECKTIME: () => {
      const timestamp = popNum();
      if (timestamp < 0n) fail(`negative timestamp: ${timestamp}`);
      read("operator clock", `${ctx.now} (needs ${timestamp})`);
      pushBool(timestamp <= ctx.now);
    },
    OP_PUSHEXPIRY: () => {
      if (ctx.expiry === undefined) fail("OP_PUSHEXPIRY expiry not set");
      read("this.expiry", String(ctx.expiry));
      pushNum(ctx.expiry!);
    },
    // Emulator `opcodeInspectIntentMessage`: the presence flag is pushed last.
    OP_INSPECTINTENTMESSAGE: () => {
      const path = new TextDecoder().decode(pop());
      const miss = () => { read(`tx.proof.field("${path}")`, "absent"); push(empty); pushBool(false); };
      const found = (value: Bytes, shown: string) => {
        if (value.length > maxElement) fail(`intent message result size ${value.length} exceeds max allowed size ${maxElement}`);
        read(`tx.proof.field("${path}")`, shown);
        push(value);
        pushBool(true);
      };
      if (ctx.intentMessage === undefined) return miss();
      const segments = path.split(".");
      if (!segments.every((segment) => /^(?:0|[1-9]\d*|[a-z_][a-z0-9_]*)$/.test(segment))) fail(`invalid intent message path "${path}"`);
      let value: unknown = parseMessage(ctx.intentMessage);
      for (const segment of segments) {
        value = value !== null && typeof value === "object" && !(value instanceof JsonNumber) && Object.hasOwn(value, segment) ? (value as Record<string, unknown>)[segment] : undefined;
      }
      if (value === undefined || value === null) return miss();
      if (typeof value === "string") return found(utf8(value), JSON.stringify(value));
      if (typeof value === "boolean") return found(value ? Uint8Array.of(1) : empty, String(value));
      if (value instanceof JsonNumber) {
        const integer = jsonInteger(value.source);
        return integer === undefined ? miss() : found(encodeNum(integer), value.source);
      }
      // ponytail: a nested value is re-serialized, which equals its source text only for compact JSON, as `json.Marshal` writes it.
      const raw = JSON.stringify(value);
      found(utf8(raw), raw);
    },
    // Emulator `opcodeTunnel`: the output must continue the spent output's script, value and assets, as the flags select.
    OP_TUNNEL: () => {
      const count = popInt();
      if (count < 0 || stack.length < 2 || count > (stack.length - 2) / 2) fail("invalid asset exception count");
      const exceptions = Array.from({ length: count }, () => popAssetId());
      const flags = popInt();
      if (flags <= 0 || flags & ~7) fail("invalid tunnel flags");
      if (!(flags & 4) && exceptions.length) fail("asset exceptions require asset tunneling");
      const index = popInt();
      if (index < 0 || index >= tx.outputs.length) fail("output index out of range");
      const [source, target] = [input(ctx.inputIndex), tx.outputs[index]];
      read(`this.tunnel(${index})`, `output ${index} against input ${ctx.inputIndex}`);
      if (flags & 1 && !(source.script.version === target.script.version && equal(source.script.program, target.script.program))) {
        fail("selected output does not preserve source script");
      }
      if (flags & 2 && source.value !== target.value) fail("selected output does not preserve source value");
      if (flags & 4) {
        const held = (side: "inputs" | "outputs", slot: number) => (tx.groups ?? []).flatMap((entry, k) => {
          const id = groupId(k);
          const amount = sum(entry[side].filter((record) => record.index === slot && (side === "outputs" || (record as GroupInput).type === 1)));
          return amount && !exceptions.some((exception) => sameAsset(exception, id)) ? [`${hex(id.txid)}:${id.gidx}=${amount}`] : [];
        }).sort().join();
        if (held("inputs", ctx.inputIndex) !== held("outputs", index)) fail("selected output does not preserve source assets");
      }
      pushBool(true);
    },
    OP_PUSHCURRENTINPUTINDEX: () => pushNum(ctx.inputIndex),
    OP_INSPECTNUMINPUTS: () => { read("tx.numInputs", String(tx.inputs.length)); pushNum(tx.inputs.length); },
    OP_INSPECTNUMOUTPUTS: () => { read("tx.numOutputs", String(tx.outputs.length)); pushNum(tx.outputs.length); },
    OP_INSPECTLOCKTIME: () => pushNum(tx.locktime ?? 0),
    OP_TXID: () => push(tx.id),
    OP_INSPECTINPUTVALUE: () => { const i = popInt(); pushValue(`tx.inputs[${i}].value`, input(i).value); },
    OP_INSPECTOUTPUTVALUE: () => { const o = popInt(); pushValue(`tx.outputs[${o}].value`, output(o).value); },
    OP_INSPECTINPUTSCRIPTPUBKEY: () => { const i = popInt(); pushScript(`tx.inputs[${i}].script`, input(i).script); },
    OP_INSPECTOUTPUTSCRIPTPUBKEY: () => { const o = popInt(); pushScript(`tx.outputs[${o}].script`, output(o).script); },
    OP_INSPECTINPUTSEQUENCE: () => { const i = popInt(); pushNum(input(i).sequence ?? 0xffffffff); },
    OP_INSPECTPACKET: () => { const type = packetType(popInt()); packet(`tx.packet(${type})`, tx.packets.get(type)); },
    OP_INSPECTINPUTPACKET: () => {
      const i = popInt();
      const type = packetType(popInt());
      const prev = input(i).prevPackets ?? fail(`prevout tx not available for input ${i}`);
      packet(`tx.inputs[${i}].packet(${type})`, prev.get(type));
    },
    OP_INSPECTNUMASSETGROUPS: () => { read("tx.assetGroups.length", String(groups().length)); pushNum(groups().length); },
    OP_INSPECTASSETGROUPASSETID: () => pushAssetId(groupId(popInt())),
    OP_INSPECTASSETGROUPCTRL: () => {
      const k = popInt();
      const { control } = group(k);
      if (!control) { push(empty); pushNum(0); return pushNum(0); }
      const id = "assetId" in control ? control.assetId
        : control.group < groups().length ? groupId(control.group) : fail("control asset group index out of range");
      read(`tx.assetGroups[${k}].controlAssetId`, assetLabel(id));
      pushAssetId(id);
      pushNum(1);
    },
    OP_FINDASSETGROUPBYASSETID: () => {
      const id = popAssetId();
      const k = groups().findIndex((_, index) => sameAsset(groupId(index), id));
      read(`tx.assetGroups.lookup(${assetLabel(id)})`, k < 0 ? "absent" : `group ${k}`);
      pushNum(Math.max(k, 0));
      pushNum(k < 0 ? 0 : 1);
    },
    OP_INSPECTASSETGROUPMETADATAHASH: () => {
      const { metadataHash, metadata } = group(popInt());
      // The root of no metadata is 32 zero bytes (emulator `computeMetadataMerkleRoot`). A real root is reported as unsupported, never guessed.
      if (metadata && !metadataHash) throw new ScriptFailure("OP_INSPECTASSETGROUPMETADATAHASH needs the metadata root, which Studio's mock VM does not compute", "OP_INSPECTASSETGROUPMETADATAHASH");
      push(metadataHash ?? new Uint8Array(32));
    },
    OP_INSPECTASSETGROUPNUM: () => {
      const side = popInt(); const k = popInt(); const g = group(k);
      if (side < 0 || side > 2) fail("invalid source value");
      if (side !== 1) { read(`tx.assetGroups[${k}].inputs.length`, String(g.inputs.length)); pushNum(g.inputs.length); }
      if (side !== 0) { read(`tx.assetGroups[${k}].outputs.length`, String(g.outputs.length)); pushNum(g.outputs.length); }
    },
    OP_INSPECTASSETGROUP: () => {
      const side = popInt(); const j = popInt(); const k = popInt();
      const g = group(k);
      if (side === 0) {
        const record = g.inputs[j] ?? fail("input index out of range");
        read(`tx.assetGroups[${k}].inputs[${j}]`, `type ${record.type}, vin ${record.index}, ${record.amount} units`);
        pushNum(record.type);
        if (record.type === 2) push(record.txid ?? new Uint8Array(32));
        pushNum(record.index);
        return pushNum(record.amount);
      }
      if (side !== 1) fail("invalid source value");
      const record = g.outputs[j] ?? fail("output index out of range");
      read(`tx.assetGroups[${k}].outputs[${j}]`, `vout ${record.index}, ${record.amount} units`);
      pushNum(1); pushNum(record.index); pushNum(record.amount);
    },
    OP_INSPECTASSETGROUPSUM: () => {
      const side = popInt(); const k = popInt(); const g = group(k);
      if (side < 0 || side > 2) fail("invalid source value");
      if (side !== 1) { read(`tx.assetGroups[${k}].sumInputs`, String(sum(g.inputs))); pushNum(sum(g.inputs)); }
      if (side !== 0) { read(`tx.assetGroups[${k}].sumOutputs`, String(sum(g.outputs))); pushNum(sum(g.outputs)); }
    },
  };

  for (const [name, side] of [["OUT", "outputs"], ["IN", "inputs"]] as const) {
    const slots = (index: number) => groups().flatMap((g, k) =>
      g[side].filter((record) => record.index === index)
        .map(({ amount }) => ({ id: groupId(k), amount })));
    ops[`OP_INSPECT${name}ASSETCOUNT`] = () => {
      const index = popInt();
      read(`tx.${side}[${index}].assets.length`, String(slots(index).length));
      pushNum(slots(index).length);
    };
    ops[`OP_INSPECT${name}ASSETAT`] = () => {
      const t = popInt(); const index = popInt();
      const entry = (t >= 0 ? slots(index)[t] : undefined) ?? fail("asset index out of range");
      read(`tx.${side}[${index}].assets[${t}]`, `${entry.amount} of ${assetLabel(entry.id)}`);
      pushAssetId(entry.id);
      pushNum(entry.amount);
    };
    ops[`OP_INSPECT${name}ASSETLOOKUP`] = () => {
      const id = popAssetId(); const index = popInt();
      const entry = slots(index).find((candidate) => sameAsset(candidate.id, id));
      read(`tx.${side}[${index}].assets.lookup(${assetLabel(id)})`, entry ? `${entry.amount} units` : "absent");
      pushNum(entry?.amount ?? 0n);
      pushNum(entry ? 1 : 0);
    };
  }

  try {
    for (; at < items.length; at++) {
      const item = items[at];
      const active = conditions.every(Boolean);
      if ("push" in item) {
        if (active) { push(item.push); ran[at] = true; }
        continue;
      }
      const { op } = item;
      if (op === "OP_IF" || op === "OP_NOTIF") {
        conditions.push(active ? asBool(pop()) === (op === "OP_IF") : false);
      } else if (op === "OP_ELSE") {
        if (!conditions.length) fail("encountered opcode OP_ELSE with no matching opcode to begin conditional execution");
        if (conditions.slice(0, -1).every(Boolean)) conditions[conditions.length - 1] = !conditions[conditions.length - 1];
      } else if (op === "OP_ENDIF") {
        if (conditions.pop() === undefined) fail("encountered opcode OP_ENDIF with no matching opcode to begin conditional execution");
      } else if (active) {
        const execute = ops[op];
        if (!execute) throw new ScriptFailure(`${op} is not supported by Studio's mock VM`, op);
        ran[at] = true;
        execute();
      }
    }
    if (conditions.length) fail("end of script reached in conditional execution");
    if (stack.length !== 1) soft(`stack must contain exactly one item (contains ${stack.length})`);
    else if (!asBool(stack[0])) soft("false stack entry at end of script execution");
  } catch (error) {
    if (!(error instanceof ScriptFailure)) throw error;
    failures.push({ at, error: error.message });
    const first = failures.reduce((a, b) => (b.at < a.at ? b : a));
    return { ok: false, error: first.error, failedAt: first.at, unsupported: error.unsupported, reads, failures, ran, stoppedAt: at };
  }
  const first = failures[0];
  return { ok: !first, error: first?.error, failedAt: first?.at, reads, failures, ran };
}
