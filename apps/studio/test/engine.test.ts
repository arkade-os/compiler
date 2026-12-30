import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { compile, type CompilerArtifact } from "@arkade-os/compiler";
import { GraphIRSchema, lowerGraphToArk } from "@arkade-os/compiler-ir";
import { encodeAssetPacket } from "../src/engine/assets.ts";
import { encodeNum, hex, reversed, ripemd160, sha256, unhex, utf8, type Bytes } from "../src/engine/bytes.ts";
import { inspectArtifact } from "../src/engine/inspect.ts";
import { mockScript, Resolver, signed, type Bindings, type Environment } from "../src/engine/instantiate.ts";
import { checkPackets, encodeFields, formatOf } from "../src/engine/packets.ts";
import { relativeLock, timeSequence } from "../src/engine/simulate.ts";
import { run, type AssetGroup, type MockTx, type RunContext, type Script } from "../src/engine/vm.ts";

const repo = new URL("../../../", import.meta.url);
const source = (path: string) => readFileSync(new URL(path, repo), "utf8");
const environment: Environment = { operatorKey: sha256(utf8("operator")), exitSequence: 4194306n };
const signatures: Pick<RunContext, "checkSig" | "checkSigFromStack"> = {
  checkSig: (signature) => hex(signature) === hex(signed),
  checkSigFromStack: (signature) => hex(signature) === hex(signed),
};

async function artifactOf(entry: string, files: Record<string, string>): Promise<CompilerArtifact> {
  const { artifact, diagnostics } = await compile({ entry, files }, { optimize: true, debug: true });
  assert.ok(artifact, diagnostics.map(({ message }) => message).join("\n"));
  return artifact;
}

function execute(artifact: CompilerArtifact, bindings: Bindings, path: string, witness: Bytes[], context: Omit<RunContext, "checkSig" | "checkSigFromStack">) {
  const resolver = new Resolver({ artifact, bindings }, environment);
  const script = artifact.functions.find(({ name }) => name === path)!.arkade!;
  return run(script.asm.map((token) => resolver.item(token)), [...witness].reverse(), { ...context, ...signatures });
}

test("hashes match Node's implementations", () => {
  for (const text of ["", "abc", "a".repeat(55), "a".repeat(56), "a".repeat(200)]) {
    assert.equal(hex(sha256(utf8(text))), createHash("sha256").update(text).digest("hex"));
    assert.equal(hex(ripemd160(utf8(text))), createHash("ripemd160").update(text).digest("hex"));
  }
});

test("script numbers use minimal sign-magnitude encoding", () => {
  assert.deepEqual([0n, 1n, -1n, 127n, 128n, -128n, 20_000n].map((n) => hex(encodeNum(n))), ["", "01", "81", "7f", "8000", "8080", "204e"]);
});

// Outcomes and failing opcodes mirror tests/e2e/counter_test.go, which runs the real emulator.
test("the packet counter passes and fails where the emulator does", async () => {
  const artifact = await artifactOf("counter.ark", {
    "counter.ark": source("tests/e2e/contracts/counter.ark"),
    "counter_rules.ark": source("tests/e2e/contracts/counter_rules.ark"),
  });
  const counter = new Resolver({ artifact, bindings: {} }, environment).script();
  const other: Script = { program: sha256(utf8("other")), version: 1 };
  const spend = (previous: number, next: number | undefined, script = counter, value = 20_000n) => execute(artifact, {}, "increment", [], {
    inputIndex: 0,
    now: 0n,
    tx: {
      id: sha256(utf8(`spend-${previous}`)),
      inputs: [{ value: 20_000n, script: counter, prevPackets: new Map([[2, encodeNum(BigInt(previous))]]) }],
      outputs: [{ value, script }],
      packets: new Map(next === undefined ? [] : [[2, encodeNum(BigInt(next))]]),
    },
  });

  assert.equal(spend(1, 2).ok, true);
  assert.equal(spend(2, 3).ok, true);
  assert.equal(spend(1, 3).error, "OP_NUMEQUALVERIFY failed");
  assert.equal(spend(2, 3, other).error, "OP_EQUALVERIFY failed");
  assert.equal(spend(2, 3, counter, 19_999n).error, "false stack entry at end of script execution");

  const missing = spend(1, undefined);
  assert.equal(missing.error, "OP_VERIFY failed");
  assert.deepEqual(missing.reads.map(({ what, value }) => [what, value]), [["tx.inputs[0].packet(2)", "0x01"], ["tx.packet(2)", "absent"]]);
});

const hash = (first: number) => { const bytes = new Uint8Array(32); bytes[0] = first; return bytes; };
const spendOne = (groups: AssetGroup[]): MockTx => ({
  id: sha256(utf8("spend")), inputs: [{ value: 10_000n, script: { program: hash(1), version: 1 } }],
  outputs: [{ value: 10_000n, script: { program: hash(1), version: 1 } }], packets: new Map([[0, new Uint8Array(1)]]), groups,
});

// Cases and failing opcodes mirror tests/e2e/group_control_test.go, which runs the real Arkade VM.
test("a group's control asset resolves by ID and by group position, as on the Arkade VM", async () => {
  const artifact = await artifactOf("group_control.ark", { "group_control.ark": `
contract GroupControl() {
    function spend(AssetGroup g, AssetId ctrl) {
        AssetId control = g.controlAssetId;
        require(control.txid == ctrl.txid);
        require(control.gidx == ctrl.gidx);
        require(g.delta == 5);
    }
}` });
  const [controlId, otherId] = [{ txid: hash(9), gidx: 2 }, { txid: hash(4), gidx: 3 }];
  const issuance = (control?: AssetGroup["control"]): AssetGroup => ({ control, inputs: [], outputs: [{ index: 0, amount: 5n }] });
  const transfer: AssetGroup = { assetId: otherId, inputs: [{ type: 1, index: 0, amount: 7n }], outputs: [{ index: 0, amount: 7n }] };
  const spend = (groups: AssetGroup[], want: typeof controlId) =>
    execute(artifact, {}, "spend", [encodeNum(0n), want.txid, encodeNum(BigInt(want.gidx))], { tx: spendOne(groups), inputIndex: 0, now: 0n });

  assert.equal(spend([issuance({ assetId: controlId })], controlId).ok, true);
  assert.equal(spend([issuance({ group: 1 }), transfer], otherId).ok, true);
  assert.equal(spend([issuance({ assetId: controlId })], otherId).error, "OP_EQUALVERIFY failed");
  assert.equal(spend([issuance()], controlId).error, "OP_VERIFY failed");
});

// Cases and failing opcodes mirror tests/e2e/group_records_test.go.
test("the metadata root is zero without metadata and unsupported with it, never a guess", () => {
  const tx = (group: AssetGroup): MockTx => ({
    id: new Uint8Array(32), outputs: [], packets: new Map(), groups: [group],
    inputs: [{ value: 1000n, script: { program: new Uint8Array(32), version: 1 }, sequence: 0 }],
  });
  const items = [{ push: encodeNum(0n) }, { op: "OP_INSPECTASSETGROUPMETADATAHASH" }, { push: new Uint8Array(32) }, { op: "OP_EQUAL" }];
  const read = (group: AssetGroup) => run(items, [], { tx: tx(group), inputIndex: 0, now: 0n, ...signatures });
  assert.equal(read({ inputs: [], outputs: [] }).ok, true);
  assert.equal(read({ inputs: [], outputs: [], metadata: true }).unsupported, "OP_INSPECTASSETGROUPMETADATAHASH");
});

test("OP_2ROT moves the fifth and sixth items to the top and fails on fewer than six", () => {
  const tx: MockTx = { id: new Uint8Array(32), outputs: [], packets: new Map(), groups: [], inputs: [{ value: 1000n, script: { program: new Uint8Array(32), version: 1 }, sequence: 0 }] };
  const pushes = (count: number) => Array.from({ length: count }, (_, at) => ({ push: encodeNum(BigInt(at + 1)) }));
  const rotate = (count: number, rest: Parameters<typeof run>[0] = []) => run([...pushes(count), { op: "OP_2ROT" }, ...rest], [], { tx, inputIndex: 0, now: 0n, ...signatures });
  const top = (value: bigint) => [{ push: encodeNum(value) }, { op: "OP_EQUALVERIFY" }];
  assert.equal(rotate(6, [...top(2n), ...top(1n), ...top(6n), { op: "OP_2DROP" }, { op: "OP_DROP" }, { push: encodeNum(1n) }]).ok, true);
  for (const count of [2, 4, 5]) assert.equal(rotate(count).error, `index 5 is invalid for stack size ${count}`);
});

test("mock script identities frame their arguments, and opaque packets hold any bytes", () => {
  const zeros = new Uint8Array(507);
  const first = [Uint8Array.of(0x00, 0xfd, 0x01, 0xff, ...zeros), new Uint8Array(0), new Uint8Array(0)];
  const second = [new Uint8Array(0), Uint8Array.of(0x00), Uint8Array.of(...zeros, 0xff, 0xff)];
  assert.notEqual(hex(mockScript("code", first).program), hex(mockScript("code", second).program));
  assert.equal(hex(mockScript("code", first).program), hex(mockScript("code", first.map((scalar) => Uint8Array.from(scalar))).program));

  assert.deepEqual(checkPackets("step", "step", [{ type: 2, format: "raw", hex: "ab" }, { type: 3, format: "no-such-format", hex: "0102" }]), []);
  assert.deepEqual(checkPackets("step", "step", [{ type: 2, format: "counter", hex: "0100" }]).map(({ code }) => code), ["packet-encoding"]);

  const endpoint = formatOf("layerzero-endpoint-state");
  const fields = Object.fromEntries(endpoint.fields.map(({ name, kind, size }) => [name, kind === "bytes" ? "00".repeat(size ?? 0) : "1"]));
  assert.equal(encodeFields(endpoint, fields).length > 0, true);
  assert.throws(() => encodeFields(endpoint, { ...fields, dvn0: "00".repeat(31) }), /dvn0 takes 32 bytes/);
  assert.throws(() => encodeFields(endpoint, { ...fields, version: "257" }), /version is out of range/);
  // A relative delay past what BIP68 can hold stays the longest lock, not a zero one.
  assert.deepEqual(relativeLock(timeSequence(40_000_000)), { kind: "seconds", amount: 0xffff * 512 });
});

test("group input and output records read as on the Arkade VM", async () => {
  const artifact = await artifactOf("group_records.ark", { "group_records.ark": `
contract GroupRecords() {
    function spend(AssetGroup g, int j, int amount, int kind, int index) {
        require(g.inputs[j].amount == amount);
        require(g.inputs[j].type == kind);
        require(g.inputs[j].index == index);
        require(g.outputs[0].index == 1);
        require(g.outputs[0].type == 1);
        require(g.outputs[0].amount == amount);
    }
    function bound(AssetGroup g, int j, int amount, int kind, int index) {
        let record = g.inputs[j];
        let out = g.outputs[0];
        require(record.amount == amount);
        require(record.type == kind);
        require(record.index == index);
        require(out.index == 1);
        require(out.type == 1);
        require(out.amount == amount);
        require(record == g.inputs[j]);
    }
    function source(AssetGroup g, bytes32 txid) {
        require(g.inputs[0].txid == txid);
    }
    function guarded(AssetGroup g, bytes32 txid) {
        require(g.inputs[0].type == 1 || g.inputs[0].txid == txid);
    }
}` });
  const tx = spendOne([
    { assetId: { txid: hash(4), gidx: 3 }, inputs: [{ type: 1, index: 0, amount: 7n }], outputs: [{ index: 1, amount: 7n }] },
    { assetId: { txid: hash(5), gidx: 0 }, inputs: [{ type: 2, txid: hash(8), index: 3, amount: 11n }], outputs: [{ index: 1, amount: 11n }] },
  ]);
  const call = (name: string, witness: (bigint | Bytes)[]) =>
    execute(artifact, {}, name, witness.map((value) => (typeof value === "bigint" ? encodeNum(value) : value)), { tx, inputIndex: 0, now: 0n });
  const outcome = ({ ok, error }: ReturnType<typeof call>) => (ok ? "" : error);

  assert.deepEqual([[1n, hash(8)], [1n, hash(9)], [0n, hash(8)]].map((witness) => outcome(call("source", witness))),
    ["", "false stack entry at end of script execution", "OP_EQUALVERIFY failed"]);
  assert.deepEqual([[0n, hash(0)], [1n, hash(8)], [1n, hash(9)]].map((witness) => outcome(call("guarded", witness))),
    ["", "", "false stack entry at end of script execution"]);
  for (const name of ["spend", "bound"]) {
    assert.deepEqual([[0n, 0n, 7n, 1n, 0n], [1n, 0n, 11n, 2n, 3n], [1n, 0n, 7n, 2n, 3n], [0n, 0n, 7n, 2n, 0n], [1n, 0n, 11n, 2n, 0n], [0n, 1n, 7n, 1n, 0n]]
      .map((witness) => outcome(call(name, witness))),
    ["", "", "OP_NUMEQUALVERIFY failed", "OP_NUMEQUALVERIFY failed", "OP_NUMEQUALVERIFY failed", "input index out of range"], name);
  }
});

// The same contract, cases and failing opcodes as tests/e2e/generated_supply_test.go, which runs the real Arkade VM
// on the Graph IR lowering's reviewed output.
test("generated supply paths pass and fail where the Arkade VM does", async () => {
  const minter = "packages/compiler-ir/test/golden/mint/Minter.ark";
  const { artifact, debug } = await compile({ entry: "Minter.ark", files: { "Minter.ark": source(minter).replaceAll("\r\n", "\n") } }, { optimize: true, debug: true });
  assert.ok(artifact);
  const paths = inspectArtifact(artifact, debug);
  const bindings = { issuer: hex(sha256(utf8("issuer"))) };
  const self = new Resolver({ artifact, bindings }, environment).script();
  const holder: Script = { program: unhex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"), version: 1 };
  const id = (display: string, gidx: number) => ({ txid: reversed(unhex(display)), gidx });
  const [ctrl, old, other] = [id("0123456789abcdef".repeat(4), 0), id("fedcba9876543210".repeat(4), 3), { txid: hash(7), gidx: 1 }];
  const keptCtrl: AssetGroup = { assetId: ctrl, inputs: [{ type: 1, index: 0, amount: 1n }], outputs: [{ index: 0, amount: 1n }] };
  const issue = (control: AssetGroup["control"], index: number, amount: bigint): AssetGroup => ({ control, inputs: [], outputs: [{ index, amount }] });
  const moved = (assetId: typeof ctrl, held: bigint, index: number, amount: bigint): AssetGroup =>
    ({ assetId, inputs: held ? [{ type: 1, index: 0, amount: held }] : [], outputs: [{ index, amount }] });
  const spend = (name: string, kept: bigint, paid: number, groups: AssetGroup[], positions: number[] = []) => {
    const result = execute(artifact, bindings, name, [signed, ...positions.map((position) => encodeNum(BigInt(position)))], {
      inputIndex: 0, now: 0n,
      tx: {
        id: sha256(utf8(name)), inputs: [{ value: 10_000n, script: self }], packets: new Map([[0, new Uint8Array(1)]]), groups,
        outputs: [
          { value: kept, script: self }, ...Array.from({ length: paid }, () => ({ value: 330n, script: holder })),
          { value: 0n, script: { program: sha256(utf8("extension")), version: -1 } }, { value: 0n, script: { program: unhex("4e73"), version: 1 } },
        ],
      },
    });
    const statement = paths.find((path) => path.name === name)!.statements.find(({ asm }) => asm[0] <= result.failedAt! && result.failedAt! < asm[1]);
    return result.ok ? "" : `${result.error}${statement ? ` in ${statement.text}` : ""}`;
  };
  const byControl = { assetId: ctrl };

  assert.deepEqual([
    spend("mint", 9670n, 1, [keptCtrl, issue(byControl, 1, 1000n)], [1]),
    spend("mint", 9670n, 1, [issue(byControl, 1, 1000n), keptCtrl], [0]),
    spend("mint", 9670n, 1, [keptCtrl, issue(byControl, 1, 1000n)], [0]),
    spend("mint", 9670n, 1, [keptCtrl, issue(byControl, 1, 999n)], [1]),
    spend("mint", 9670n, 1, [keptCtrl, issue({ assetId: other }, 1, 1000n)], [1]),
    spend("mint", 9670n, 1, [keptCtrl, issue(undefined, 1, 1000n)], [1]),
    spend("mint", 9670n, 1, [keptCtrl, moved(other, 0n, 1, 1000n)], [1]),
    spend("mint", 9670n, 1, [keptCtrl, issue(byControl, 1, 1000n), issue(undefined, 1, 5n)], [1]),
  ], [
    "", "",
    "OP_VERIFY failed in require(tx.outputs[1].assets.lookup(studioIssue0.assetId) == 1000);",
    "OP_NUMEQUALVERIFY failed in require(tx.outputs[1].assets.lookup(studioIssue0.assetId) == 1000);",
    "false stack entry at end of script execution", "false stack entry at end of script execution",
    "OP_EQUALVERIFY failed in require(studioIssue0.isFresh);",
    "OP_NUMEQUALVERIFY failed in require(tx.outputs[1].assets.length == 1);",
  ]);
  assert.deepEqual([600n, 1000n, 599n].map((amount) => spend("burn", 10_000n, 0, [moved(old, 1000n, 0, amount)]).split(" in ")[0]),
    ["", "OP_NUMEQUALVERIFY failed", "OP_NUMEQUALVERIFY failed"]);
  assert.deepEqual([
    spend("reissue", 9670n, 1, [keptCtrl, moved(old, 0n, 1, 500n)]),
    spend("reissue", 9670n, 1, [keptCtrl, moved(old, 0n, 1, 501n)]).split(" in ")[0],
    spend("reissue", 9670n, 1, [keptCtrl, issue(byControl, 1, 500n)]).split(" in ")[0],
  ], ["", "OP_NUMEQUALVERIFY failed", "OP_VERIFY failed"]);
  assert.deepEqual([
    spend("pair", 9340n, 2, [issue(undefined, 1, 1n), issue({ group: 0 }, 2, 21n)], [0, 1]),
    spend("pair", 9340n, 2, [issue(undefined, 1, 1n), issue({ group: 0 }, 2, 21n)], [0, 0]).split(" in ")[0],
    spend("pair", 9340n, 2, [issue(undefined, 1, 1n), issue({ assetId: other }, 2, 21n)], [0, 1]),
    spend("pair", 9340n, 2, [issue({ assetId: other }, 1, 1n), issue({ group: 0 }, 2, 21n)], [0, 1]),
  ], ["", "OP_VERIFY failed", "OP_VERIFY failed in require(studioIssue1.controlIs(studioIssue0.assetId));", "OP_VERIFY failed in require(!studioIssue0.hasControl);"]);
});

// Cases and errors mirror tests/e2e/new_opcodes_test.go and proof_path_test.go, which run the real Arkade VM.
test("tunnel, expiry, the operator clock and proof fields behave as on the Arkade VM", async () => {
  // The functions of tests/e2e/contracts/new_opcodes.ark, with requireRenewal written as the four statements it
  // compiles to (docs/language/builtins.md), which the published compiler these tests load also accepts.
  const artifact = await artifactOf("continuation.ark", { "continuation.ark": `
contract Continuation() {
    private function identity(AssetId id) AssetId { return id; }
    function expiry(int expected) { require(this.expiry == expected); }
    function clock(int deadline) {
        require(checkTime(deadline));
        require(!checkTime(9223372036854775807));
    }
    function proof() {
        require(tx.proof.field("type") == "register");
        require(bytes2int(tx.proof.field("expire_at")) == 0);
        require(tx.proof.has("enabled"));
        require(tx.proof.field("enabled") == "");
        require(tx.proof.has("empty"));
        require(tx.proof.field("empty") == "");
        require(!tx.proof.has("missing"));
        require(bytes2int(tx.proof.field("items.0")) == 7);
    }
    function noProof() { require(!tx.proof.has("type")); }
    function all(int outputIndex) { require(this.tunnel(outputIndex)); }
    function except(int outputIndex, AssetId exception) {
        require(this.tunnel(outputIndex, { script: true, value: true, assets: true }, [exception, identity(exception)]));
        require(outputIndex == 0);
    }
    function native(int outputIndex) {
        require(this.tunnel(outputIndex, { script: true, value: true, assets: true }, [tx.inputs[0].assets[0].assetId]));
    }
    function renew() {
        require(checkTime(this.expiry - 86400));
        require(tx.proof.field("type") == "register");
        require(tx.proof.field("onchain_output_indexes") == "[]");
        require(this.tunnel(this.activeInputIndex - 1));
    }
    function renewForFee() {
        require(checkTime(this.expiry - 7200));
        require(tx.proof.field("type") == "register");
        require(tx.proof.field("onchain_output_indexes") == "[]");
        require(this.tunnel(this.activeInputIndex - 1, { script: true, value: false, assets: true }));
        require(tx.outputs[this.activeInputIndex - 1].value + 100 >= tx.input.current.value);
    }
}` });
  const own: Script = { program: hash(1), version: 1 };
  const elsewhere: Script = { program: hash(2), version: 1 };
  const asset = { txid: hash(4), gidx: 3 };
  const outcome = ({ ok, error }: ReturnType<typeof execute>) => (ok ? "" : error);
  const number = (value: bigint | number) => encodeNum(BigInt(value));

  const tunnel = (name: string, amount: bigint, units: bigint, witness: Bytes[], script = own) => outcome(execute(artifact, {}, name, witness, {
    inputIndex: 0, now: 0n,
    tx: {
      id: sha256(utf8("tunnel")), inputs: [{ value: 10_000n, script: own }], outputs: [{ value: amount, script }], packets: new Map([[0, new Uint8Array(1)]]),
      groups: [{ assetId: asset, inputs: [{ type: 1, index: 0, amount: 7n }], outputs: [{ index: 0, amount: units }] }],
    },
  }));
  assert.deepEqual([
    tunnel("all", 10_000n, 7n, [number(0)]),
    tunnel("all", 9_999n, 7n, [number(0)]),
    tunnel("all", 10_000n, 6n, [number(0)]),
    tunnel("all", 10_000n, 7n, [number(0)], elsewhere),
    tunnel("all", 10_000n, 7n, [number(-1)]),
    tunnel("except", 10_000n, 6n, [number(0), asset.txid, number(3)]),
    tunnel("except", 10_000n, 6n, [number(0), asset.txid, number(2)]),
    tunnel("native", 10_000n, 6n, [number(0)]),
  ], [
    "", "selected output does not preserve source value", "selected output does not preserve source assets",
    "selected output does not preserve source script", "output index out of range", "",
    "selected output does not preserve source assets", "",
  ]);

  const plain = (name: string, witness: Bytes[], context: { expiry?: bigint; intentMessage?: string } = {}) => outcome(execute(artifact, {}, name, witness, {
    inputIndex: 0, now: 1_800_000_000n, ...context,
    tx: { id: sha256(utf8("plain")), inputs: [{ value: 10_000n, script: own }], outputs: [{ value: 10_000n, script: own }], packets: new Map() },
  }));
  const message = '{"type":"register","expire_at":0,"enabled":false,"empty":"","items":[7]}';
  assert.deepEqual([
    plain("expiry", [number(123456)], { expiry: 123456n }),
    plain("expiry", [number(123456)]),
    plain("clock", [number(0)]),
    plain("clock", [number(9223372036854775807n)]),
    plain("clock", [number(-1)]),
    plain("proof", [], { intentMessage: message }),
    plain("proof", []),
    plain("proof", [], { intentMessage: '{"type":"register"}' }),
    plain("proof", [], { intentMessage: '{"type":"register","expire_at":0.5}' }),
    plain("proof", [], { intentMessage: '{"type":"register","expire_at":null}' }),
    plain("noProof", []),
    plain("noProof", [], { intentMessage: message }),
  ], [
    "", "OP_PUSHEXPIRY expiry not set", "", "OP_VERIFY failed", "negative timestamp: -1", "", "OP_VERIFY failed", "OP_VERIFY failed",
    "OP_VERIFY failed", "OP_VERIFY failed", "", "false stack entry at end of script execution",
  ]);

  // The window before the first expiry opened in 1970; the one before the second never does.
  const [open, never] = [86_400n, 9223372036854775807n];
  const register = '{"type":"register","onchain_output_indexes":[]}';
  const renew = (name: string, vin: number, amount: bigint, expiry: bigint, intentMessage: string | undefined, script = own) => outcome(execute(artifact, {}, name, [], {
    inputIndex: vin, now: 1_800_000_000n, expiry, intentMessage,
    tx: {
      id: sha256(utf8("renew")), packets: new Map(), outputs: [{ value: amount, script }],
      inputs: [...Array.from({ length: vin }, () => ({ value: 1_000n, script: elsewhere })), { value: 10_000n, script: own }],
    },
  }));
  assert.deepEqual([
    renew("renew", 1, 10_000n, open, register),
    renew("renew", 1, 10_000n, never, register),
    renew("renew", 1, 10_000n, open, '{"type":"delete","onchain_output_indexes":[]}'),
    renew("renew", 1, 10_000n, open, '{"type":"register","onchain_output_indexes":[0]}'),
    renew("renew", 1, 10_000n, open, '{"type":"register"}'),
    renew("renew", 1, 10_000n, open, undefined),
    renew("renew", 1, 9_999n, open, register),
    renew("renew", 1, 10_000n, open, register, elsewhere),
    renew("renew", 0, 10_000n, open, register),
    renew("renewForFee", 1, 9_900n, open, register),
    renew("renewForFee", 1, 9_899n, open, register),
  ], [
    "", "OP_VERIFY failed", "OP_EQUALVERIFY failed", "OP_EQUALVERIFY failed", "OP_VERIFY failed", "OP_VERIFY failed",
    "selected output does not preserve source value", "selected output does not preserve source script", "output index out of range",
    "", "false stack entry at end of script execution",
  ]);

  const paths = await artifactOf("proof.ark", { "proof.ark": `
contract ProofPath() {
    function spend(bytes path, bytes expected, int present) {
        require(tx.proof.has(path) == (present == 1));
        if (present == 1) {
            require(tx.proof.field(path) == expected);
        }
    }
    function read(bytes path, bytes expected) {
        require(tx.proof.field(path) == expected);
    }
}` });
  const field = (name: string, at: string, expected: string, present?: number) => outcome(execute(paths, {}, name,
    [utf8(at), utf8(expected), ...(present === undefined ? [] : [number(present)])], {
      inputIndex: 0, now: 0n, intentMessage: '{"type":"register","owner":{"name":"alice"}}',
      tx: { id: sha256(utf8("proof")), inputs: [{ value: 10_000n, script: own }], outputs: [{ value: 10_000n, script: own }], packets: new Map() },
    }));
  assert.deepEqual([
    field("spend", "type", "register", 1), field("spend", "owner.name", "alice", 1), field("spend", "fee", "", 0),
    field("spend", "type", "redeem", 1), field("spend", "Type", "", 0), field("read", "Type", ""),
  ], ["", "", "", "OP_EQUALVERIFY failed", 'invalid intent message path "Type"', 'invalid intent message path "Type"']);
});

test("the generated atomic fill passes on both inputs and rejects a changed allocation", async () => {
  const graph = GraphIRSchema.parse(JSON.parse(source("packages/compiler-ir/examples/escrow-orderbook.json")));
  const { files } = lowerGraphToArk(graph);
  const escrow = await artifactOf("Escrow.ark", files);
  const orderBook = await artifactOf("OrderBook.ark", files);
  const filled = await artifactOf("FilledEscrow.ark", files);

  const key = (name: string) => hex(sha256(utf8(name)));
  const preimage = utf8("arkade");
  const escrowBindings = { maker: key("maker"), settlementKey: key("settlement"), swapDigest: hex(sha256(preimage)) };
  const orderBindings = { taker: key("taker"), settlementKey: key("settlement") };
  const scriptOf = (artifact: CompilerArtifact, bindings: Bindings) =>
    new Resolver({ artifact, bindings }, environment).script();
  const asset = (id: string) => {
    const { txid, gidx } = graph.assets.find((entry) => entry.id === id)!;
    return { txid: reversed(unhex(txid)), gidx };
  };
  const groups = (offered: bigint): AssetGroup[] => [
    { assetId: asset("offered-asset"), inputs: [{ type: 1, index: 0, amount: offered }], outputs: [{ index: 1, amount: offered }] },
    { assetId: asset("bid-asset"), inputs: [{ type: 1, index: 1, amount: 9n }], outputs: [{ index: 0, amount: 9n }] },
  ];
  const tx = (offered = 12n): MockTx => ({
    id: sha256(utf8("fill")),
    inputs: [
      { value: 1200n, script: scriptOf(escrow, escrowBindings) },
      { value: 4000n, script: scriptOf(orderBook, orderBindings) },
    ],
    outputs: [
      { value: 4000n, script: scriptOf(filled, { owner: key("settlement") }) },
      { value: 1200n, script: { program: unhex(graph.destinations[0].outputKey), version: 1 } },
      { value: 0n, script: { program: sha256(utf8("extension")), version: -1 } },
      { value: 0n, script: { program: unhex("4e73"), version: 1 } },
    ],
    packets: new Map([[0, new Uint8Array(1)]]),
    groups: groups(offered),
  });
  const makerWitness = [signed, preimage];
  const takerWitness = [signed];

  const maker = execute(escrow, escrowBindings, "fill", makerWitness, { tx: tx(), inputIndex: 0, now: 0n });
  assert.deepEqual([maker.ok, maker.error], [true, undefined]);
  const taker = execute(orderBook, orderBindings, "fill", takerWitness, { tx: tx(), inputIndex: 1, now: 0n });
  assert.deepEqual([taker.ok, taker.error], [true, undefined]);

  const short = execute(escrow, escrowBindings, "fill", makerWitness, { tx: tx(11n), inputIndex: 0, now: 0n });
  assert.equal(short.error, "OP_NUMEQUALVERIFY failed");
  assert.equal(short.reads.at(-1)?.what.startsWith("tx.inputs[0].assets.lookup("), true);
  assert.equal(short.reads.at(-1)?.value, "11 units");

  const unsigned = execute(escrow, escrowBindings, "fill", [new Uint8Array(0), preimage], { tx: tx(), inputIndex: 0, now: 0n });
  assert.equal(unsigned.error, "OP_CHECKSIGVERIFY failed");
});

// Vectors from ark-lib `asset/testdata/packet_fixtures.json` (valid.newPacket).
test("the asset packet preview matches ark-lib's serialization", () => {
  const output = (index: number, amount: bigint) => ({ index, amount });
  const controlled = (index: number, amount: bigint) => ({ control: { group: 3 }, inputs: [], outputs: [output(index, amount)] });
  assert.equal(hex(encodeAssetPacket(
    [controlled(1, 100n), controlled(1, 300n), controlled(0, 2100n), { inputs: [], outputs: [output(2, 1n)] }],
    [{ ticker: "TEST" }, { ticker: "TEST2" }, { ticker: "TEST3" }, { ticker: "TEST3", desc: "control_asset" }],
  )), "040602030001067469636b657204544553540001010100640602030001067469636b65720554455354320001010100ac020602030001067469636b6572055445535433"
    + "0001010000b4100402067469636b657205544553543304646573630d636f6e74726f6c5f6173736574000101020001");
  assert.equal(hex(encodeAssetPacket([{ control: { group: 0 }, inputs: [], outputs: [output(0, 21_000_000n)] }])), "01020200000001010000c0de810a");
});
