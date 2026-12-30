import type { CompilerArtifact, DebugInfo, Parameter, SpendGroup, WitnessElement } from "@arkade-os/compiler";

export type SlotRef = { kind: "index"; index: number } | { kind: "active"; offset: number } | { kind: "computed" };
export type ScriptRule =
  | { kind: "contract"; token: string; contract: string }
  | { kind: "parameter"; name: string }
  | { kind: "input"; slot: SlotRef }
  | { kind: "literal"; program: string }
  | { kind: "custom" };
export interface OutputRule { slot: SlotRef; subject: "script" | "value" | "assets"; script?: ScriptRule }
export const comparison = /\.value\s*(>=|==|<=|>|<)\s*([^,)]+)/;
export type Topic = "outputs" | "inputs" | "signature" | "time" | "assets" | "packets" | "proof";

export interface StatementInfo {
  line: number;
  text: string;
  message?: string;
  asm: [number, number];
  rules: OutputRule[];
  topics: Topic[];
  /** The condition of the `if` this statement sits in. */
  when?: string;
}

export interface LeafInfo {
  name: string;
  witness: WitnessElement[];
  asm: string[];
  signers: string[];
  operator: boolean;
  csv?: string;
  cltv?: string;
  hash?: string;
}

export interface PathInfo {
  name: string;
  /** `operator`: an Arkade Script the operator evaluates. `bitcoin`: tapscript leaves only. */
  enforcement: "operator" | "bitcoin";
  /** A Bitcoin path the owner can use without the operator, after a relative delay. */
  exit: boolean;
  inputs: Parameter[];
  asm: string[];
  statements: StatementInfo[];
  /** False when the compiler returned no source map, so results cannot be split by statement. */
  mapped: boolean;
  leaves: LeafInfo[];
  outputs: "open" | "constrained" | "unknown";
  timeGates: string[];
  /** Windows, in seconds before the spent output's batch expiry, at which the path opens. */
  expiryGates: string[];
  /** The path reads a registration proof's message, so it runs only when its output moves into a new batch. */
  proof: boolean;
  signers: string[];
  /** Packets the script requires by a constant type: of this transaction, or of the one that created an input. */
  packets: { type: number; input?: SlotRef }[];
}

const outputOps = /^OP_(?:INSPECTOUTPUT|INSPECTOUTASSET|INSPECTNUMOUTPUTS|TUNNEL|INSPECTASSETGROUP|FINDASSETGROUP|INSPECTNUMASSETGROUPS)/;
// A path leaves its outputs open only when every instruction is known to read none of them.
// A signature still commits to the outputs through its sighash; the signer is who chooses them.
const nonIntrospectingOps = new Set([
  "OP_CHECKSIG", "OP_CHECKSIGVERIFY", "OP_CHECKSIGADD", "OP_CHECKSIGFROMSTACK", "OP_CHECKSIGFROMSTACKVERIFY",
  "OP_CHECKLOCKTIMEVERIFY", "OP_CHECKSEQUENCEVERIFY", "OP_CHECKTIME", "OP_TRUE", "OP_FALSE", "OP_VERIFY",
  "OP_IF", "OP_NOTIF", "OP_ELSE", "OP_ENDIF", "OP_EQUAL", "OP_EQUALVERIFY", "OP_NUMEQUAL", "OP_NUMEQUALVERIFY",
  "OP_HASH160", "OP_HASH256", "OP_SHA256", "OP_SHA1", "OP_RIPEMD160", "OP_SIZE",
  "OP_DROP", "OP_2DROP", "OP_NIP", "OP_SWAP", "OP_ROT", "OP_DUP", "OP_2DUP", "OP_OVER", "OP_PICK", "OP_ROLL", "OP_TUCK",
  "OP_TOALTSTACK", "OP_FROMALTSTACK", "OP_NOT", "OP_BOOLAND", "OP_BOOLOR", "OP_ADD", "OP_SUB", "OP_1ADD", "OP_1SUB",
  "OP_LESSTHAN", "OP_GREATERTHAN", "OP_LESSTHANOREQUAL", "OP_GREATERTHANOREQUAL", "OP_BIN2NUM",
  "OP_PUSHCURRENTINPUTINDEX", "OP_INSPECTNUMINPUTS", "OP_INSPECTINPUTVALUE", "OP_INSPECTINPUTSCRIPTPUBKEY",
  "OP_INSPECTPACKET", "OP_INSPECTINPUTPACKET", "OP_PUSHEXPIRY", "OP_INSPECTINTENTMESSAGE",
]);
const isOp = (token: string) => /^OP_[A-Z]/.test(token) && !/^OP_(?:\d+|1NEGATE)$/.test(token);

function slotBefore(tokens: readonly string[], index: number): SlotRef {
  const previous = tokens[index - 1] ?? "";
  if (/^\d+$/.test(previous)) return { kind: "index", index: Number(previous) };
  const small = /^OP_(\d+)$/.exec(previous);
  if (small) return { kind: "index", index: Number(small[1]) };
  if (previous === "OP_PUSHCURRENTINPUTINDEX") return { kind: "active", offset: 0 };
  if (previous === "OP_1SUB" && tokens[index - 2] === "OP_PUSHCURRENTINPUTINDEX") return { kind: "active", offset: -1 };
  if (previous === "OP_1ADD" && tokens[index - 2] === "OP_PUSHCURRENTINPUTINDEX") return { kind: "active", offset: 1 };
  if ((previous === "OP_SUB" || previous === "OP_ADD") && /^\d+$/.test(tokens[index - 2] ?? "") && tokens[index - 3] === "OP_PUSHCURRENTINPUTINDEX") {
    return { kind: "active", offset: Number(tokens[index - 2]) * (previous === "OP_SUB" ? -1 : 1) };
  }
  return { kind: "computed" };
}

function scriptRule(tokens: readonly string[]): ScriptRule {
  const contract = tokens.find((token) => token.startsWith("<CONTRACT:"));
  if (contract) return { kind: "contract", token: contract, contract: /^<CONTRACT:([^(]+)/.exec(contract)![1] };
  const program = tokens.map((token) => /^<(.+)\.program>$/.exec(token)?.[1]).find(Boolean);
  if (program) return { kind: "parameter", name: program };
  const input = tokens.indexOf("OP_INSPECTINPUTSCRIPTPUBKEY");
  if (input >= 0) return { kind: "input", slot: slotBefore(tokens, input) };
  const literal = tokens.find((token) => /^0x[0-9a-f]{4,}$/i.test(token));
  return literal ? { kind: "literal", program: literal.slice(2) } : { kind: "custom" };
}

function statementOf(tokens: readonly string[]): Pick<StatementInfo, "rules" | "topics"> {
  const rules: OutputRule[] = [];
  const topics = new Set<Topic>();
  tokens.forEach((token, index) => {
    if (token === "OP_INSPECTOUTPUTSCRIPTPUBKEY") rules.push({ slot: slotBefore(tokens, index), subject: "script", script: scriptRule(tokens) });
    else if (token === "OP_INSPECTOUTPUTVALUE") rules.push({ slot: slotBefore(tokens, index), subject: "value" });
    else if (token === "OP_INSPECTOUTASSETCOUNT") rules.push({ slot: slotBefore(tokens, index), subject: "assets" });
    else if (token === "OP_INSPECTOUTASSETLOOKUP" || token === "OP_INSPECTOUTASSETAT") {
      rules.push({ slot: /^\d+$/.test(tokens[0]) ? { kind: "index", index: Number(tokens[0]) } : { kind: "computed" }, subject: "assets" });
    } else if (token === "OP_TUNNEL") {
      // Operands: output index, policy flags, then the asset exceptions and their count. Without exceptions the first two are constants.
      const flags = tokens[index - 1] === "0" ? Number(tokens[index - 2]) : NaN;
      const slot: SlotRef = Number.isNaN(flags) ? { kind: "computed" } : slotBefore(tokens, index - 2);
      if (Number.isNaN(flags) || flags & 1) rules.push({ slot, subject: "script", script: { kind: "input", slot: { kind: "active", offset: 0 } } });
      if (flags & 2) rules.push({ slot, subject: "value" });
      if (Number.isNaN(flags) || flags & 4) rules.push({ slot, subject: "assets" });
    }
    if (outputOps.test(token) && !/ASSETGROUP|NUMASSETGROUPS/.test(token)) topics.add("outputs");
    if (/^OP_INSPECT(?:INPUT(?!PACKET)|INASSET|NUMINPUTS)/.test(token)) topics.add("inputs");
    if (/^OP_CHECKSIG/.test(token)) topics.add("signature");
    if (/^OP_(?:CHECKTIME|PUSHEXPIRY|INSPECTLOCKTIME)/.test(token)) topics.add("time");
    if (token === "OP_INSPECTINTENTMESSAGE") topics.add("proof");
    if (/ASSET/.test(token)) topics.add("assets");
    if (/PACKET/.test(token)) topics.add("packets");
  });
  // The tokens of one statement say which script it compares with, not for which output, so two outputs checked together keep neither.
  const scripted = rules.filter(({ subject, script }) => subject === "script" && script?.kind !== "input");
  if (scripted.length > 1) for (const rule of scripted) rule.script = { kind: "custom" };
  return { rules, topics: [...topics] };
}

function leafOf({ name, witness, asm }: SpendGroup["leaves"][number]): LeafInfo {
  const before = (op: string) => { const index = asm.indexOf(op); return index > 0 ? asm[index - 1] : undefined; };
  const hash = asm.findIndex((token) => /^OP_(?:HASH160|HASH256|SHA256|RIPEMD160)$/.test(token));
  return {
    name, witness, asm,
    signers: asm.filter((token, index) => /^</.test(token) && /^OP_CHECKSIG/.test(asm[index + 1] ?? "")),
    operator: asm.some((token) => token.startsWith("<OPERATOR_KEY")),
    csv: before("OP_CHECKSEQUENCEVERIFY"),
    cltv: before("OP_CHECKLOCKTIMEVERIFY"),
    ...(hash >= 0 ? { hash: `${asm[hash].slice(3).toLowerCase()}(…) == ${asm[hash + 1]}` } : {}),
  };
}

export function inspectArtifact(artifact: CompilerArtifact, debug: DebugInfo | null): PathInfo[] {
  const source = artifact.source?.files[artifact.source.entry]?.split(/\r?\n/) ?? [];
  const textOf = (start: [number, number], end: [number, number]) => {
    const lines = source.slice(start[0] - 1, end[0]);
    if (!lines.length) return "";
    lines[lines.length - 1] = lines[lines.length - 1].slice(0, end[1] - 1);
    lines[0] = lines[0].slice(start[1] - 1);
    return lines.join(" ").replace(/\s+/g, " ").trim();
  };
  return artifact.functions.map((group) => {
    const asm = group.arkade?.asm ?? [];
    const map = debug?.functions[group.name]?.sourceMap;
    const leaves = group.leaves.map(leafOf);
    const ops = asm.filter(isOp);
    return {
      name: group.name,
      enforcement: group.arkade ? "operator" : "bitcoin",
      exit: !group.arkade && leaves.length > 0 && leaves.every((leaf) => leaf.csv !== undefined && !leaf.operator),
      inputs: group.arkade?.inputs ?? [],
      asm,
      mapped: Boolean(map) || !group.arkade,
      statements: (map ?? []).map(({ asm: range, start, end, message }) => {
        // An unclosed OP_IF before the statement means it runs only under that `if`, whose own range holds the condition.
        const open: { at: number; otherwise: boolean }[] = [];
        asm.slice(0, range[0]).forEach((token, at) => {
          if (token === "OP_IF" || token === "OP_NOTIF") open.push({ at, otherwise: false });
          else if (token === "OP_ELSE" && open.length) open.at(-1)!.otherwise = !open.at(-1)!.otherwise;
          else if (token === "OP_ENDIF") open.pop();
        });
        const branch = open.at(-1);
        const guard = branch && (map ?? []).find(({ asm: [from, to] }) => from <= branch.at && branch.at < to);
        // A source `if` ends its condition's first entry with OP_IF. The wrapper the compiler adds after an early return does not, and names no condition.
        const written = guard && guard.asm[1] - 1 === branch!.at && (map ?? []).find((entry) => entry.start[0] === guard.start[0] && entry.start[1] === guard.start[1]) === guard;
        const condition = written && (guard.start[0] !== start[0] || guard.start[1] !== start[1]) ? textOf(guard.start, guard.end) : undefined;
        return {
          line: start[0], text: textOf(start, end), ...(message ? { message } : {}), asm: range,
          ...(condition ? { when: branch!.otherwise ? `not (${condition})` : condition } : {}),
          ...statementOf(asm.slice(range[0], range[1])),
        };
      }),
      leaves,
      outputs: ops.some((token) => outputOps.test(token)) ? "constrained"
        : ops.every((token) => nonIntrospectingOps.has(token)) ? "open" : "unknown",
      timeGates: asm.flatMap((token, index) => (token === "OP_CHECKTIME" && !isOp(asm[index - 1] ?? "") ? [asm[index - 1]] : [])),
      // `checkTime(this.expiry - window)` compiles to OP_PUSHEXPIRY <window> OP_SUB OP_CHECKTIME.
      expiryGates: asm.flatMap((token, index) =>
        (token === "OP_CHECKTIME" && asm[index - 1] === "OP_SUB" && asm[index - 3] === "OP_PUSHEXPIRY" ? [asm[index - 2]] : [])),
      proof: asm.includes("OP_INSPECTINTENTMESSAGE"),
      signers: asm.filter((token, index) => /^</.test(token) && /^OP_CHECKSIG/.test(asm[index + 1] ?? "")),
      packets: asm.flatMap((token, index) => {
        const own = token === "OP_INSPECTPACKET";
        // `packet(t)` verifies the found flag at once; `packet.has(t)` only tests it, so it requires nothing.
        if ((!own && token !== "OP_INSPECTINPUTPACKET") || asm[index + 1] !== "OP_VERIFY") return [];
        const type = slotBefore(asm, own ? index : index - 1);
        return type.kind === "index" ? [own ? { type: type.index } : { type: type.index, input: slotBefore(asm, index) }] : [];
      }),
    };
  });
}

export const slotIndex = (slot: SlotRef, activeInput: number): number | undefined =>
  slot.kind === "index" ? slot.index : slot.kind === "active" ? activeInput + slot.offset : undefined;

/** Output indexes a path constrains when it is spent at `activeInput`, with the rules for each. */
export function outputRules(path: PathInfo, activeInput: number): Map<number, { statement: StatementInfo; rule: OutputRule }[]> {
  const byIndex = new Map<number, { statement: StatementInfo; rule: OutputRule }[]>();
  for (const statement of path.statements) for (const rule of statement.rules) {
    const index = slotIndex(rule.slot, activeInput);
    if (index === undefined || index < 0) continue;
    byIndex.set(index, [...(byIndex.get(index) ?? []), { statement, rule }]);
  }
  return byIndex;
}
