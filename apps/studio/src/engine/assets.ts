import { concat, reversed, utf8, type Bytes } from "./bytes.ts";
import { uvarint } from "./packets.ts";
import { batchFlows, inputHolding, stepTitle, type PlanAsset, type PlanIssue, type Step, type StudioDoc } from "./plan.ts";
import type { AssetGroup, AssetId } from "./vm.ts";

export interface AssetFlow {
  asset: string;
  label: string;
  /** Issued for the first time by this step, so the group carries no asset ID. */
  fresh: boolean;
  control?: string;
  inputs: { index: number; amount: bigint }[];
  outputs: { index: number; amount: bigint }[];
  in: bigint;
  out: bigint;
  issued: bigint;
  burned: bigint;
}

const units = (text: string) => (/^\d+$/.test(text) ? BigInt(text) : 0n);
const total = (records: readonly { amount: bigint }[]) => records.reduce((sum, { amount }) => sum + amount, 0n);

/** Per asset: which slots carry it and what the step declares it issues or burns. Groups follow this order. */
export function assetFlows(doc: StudioDoc, step: Step): AssetFlow[] {
  const flows = new Map<string, AssetFlow>();
  const flow = (asset: string) => {
    let entry = flows.get(asset);
    if (!entry) {
      const known = doc.assets.find(({ id }) => id === asset);
      entry = {
        asset, label: known?.label ?? asset, control: known?.control,
        fresh: known?.origin.kind === "issued" && known.origin.step === step.id,
        inputs: [], outputs: [], in: 0n, out: 0n, issued: 0n, burned: 0n,
      };
      flows.set(asset, entry);
    }
    return entry;
  };
  step.inputs.forEach((input, index) => {
    for (const { asset, amount } of inputHolding(doc, input).assets) flow(asset).inputs.push({ index, amount: units(amount) });
  });
  step.outputs.forEach(({ assets }, index) => {
    for (const { asset, amount } of assets) flow(asset).outputs.push({ index, amount: units(amount) });
  });
  for (const { asset, kind, amount } of step.ops) {
    if (kind === "burn") flow(asset).burned += units(amount); else flow(asset).issued += units(amount);
  }
  const order = doc.assets.map(({ id }) => id);
  return [...flows.values()].map((entry) => ({ ...entry, in: total(entry.inputs), out: total(entry.outputs) }))
    .sort((a, b) => (order.indexOf(a.asset) + 1 || order.length + 1) - (order.indexOf(b.asset) + 1 || order.length + 1));
}

/** What the step does to an asset: what it declares, else what its amounts imply. */
export const flowKind = ({ fresh, in: input, out, issued, burned }: AssetFlow) =>
  fresh ? "issue" : issued > 0n ? "reissue" : burned > 0n ? "burn" : out > input ? "reissue" : out < input ? "burn" : "transfer";

/** Plan checks: every unit entering or leaving an asset's supply has a declared operation. */
export function checkAssets(doc: StudioDoc, step: Step): PlanIssue[] {
  const issues: PlanIssue[] = [];
  const flag = (severity: PlanIssue["severity"], code: string, message: string) => issues.push({ severity, code, message: `${stepTitle(doc, step)}: ${message}`, ids: [step.id] });
  for (const entry of assetFlows(doc, step)) {
    const { label } = entry;
    if (!doc.assets.some(({ id }) => id === entry.asset)) { flag("error", "unknown-asset", `asset ${label} is not defined in this plan.`); continue; }
    if (entry.fresh && entry.in > 0n) flag("error", "asset-order", `${label} is issued by this step, so no input can already hold it.`);
    if (!entry.fresh && entry.issued > 0n && !entry.control) flag("error", "fixed-supply", `${label} has no control asset, so its supply is fixed and it cannot be reissued.`);
    const delta = entry.out - entry.in;
    if (delta > 0n && entry.issued !== delta) {
      flag("error", "asset-imbalance", entry.issued === 0n
        ? `${delta} unit(s) of ${label} leave in outputs, but no input carries them. Fund them, or declare an issue or reissue.`
        : `outputs hold ${delta} more ${label} than the inputs, but the step declares ${entry.issued} issued.`);
    } else if (delta <= 0n && entry.issued > 0n) {
      flag("error", "asset-imbalance", `the step declares ${entry.issued} ${label} issued, but the outputs do not hold them.`);
    }
    // Assets are not tracked across boarding or an exit, so only an Arkade transaction or a renewal can lose units; no scope can create them.
    if (delta < 0n && entry.burned !== -delta && (step.scope === "arkade" || batchFlows(doc, step).some((flow) => flow !== "boarding"))) {
      flag("error", "asset-loss", entry.burned === 0n
        ? `${-delta} unit(s) of ${label} are spent but not allocated to any output. They would be lost. Allocate them, or declare a burn.`
        : `inputs hold ${-delta} more ${label} than the outputs, but the step declares ${entry.burned} burned.`);
    } else if (delta >= 0n && entry.burned > 0n) {
      flag("error", "asset-imbalance", `the step declares ${entry.burned} ${label} burned, but the outputs still hold them.`);
    }
  }
  return issues;
}

export function buildGroups(flows: readonly AssetFlow[], idOf: (asset: string) => AssetId | undefined): AssetGroup[] {
  const missing: AssetId = { txid: new Uint8Array(32), gidx: 0 };
  return flows.map((entry): AssetGroup => {
    const outputs = entry.outputs.map(({ index, amount }) => ({ index, amount }));
    if (!entry.fresh) {
      return { assetId: idOf(entry.asset) ?? missing, inputs: entry.inputs.map(({ index, amount }) => ({ type: 1, index, amount })), outputs };
    }
    const controlGroup = flows.findIndex((other) => other.asset === entry.control && other.fresh);
    const control = entry.control === undefined ? undefined
      : controlGroup >= 0 ? { group: controlGroup } : { assetId: idOf(entry.control) ?? missing };
    return { ...(control ? { control } : {}), inputs: [], outputs };
  });
}

export interface AssetVerdict { passed: boolean; label: string; detail: string; asset?: string }

/** The operator's asset validation, as read from ark-lib `asset/tx_validation.go` and `asset_group.go`. */
export function validateAssets(flows: readonly AssetFlow[], assets: readonly PlanAsset[]): AssetVerdict[] {
  const verdicts: AssetVerdict[] = [];
  const add = (passed: boolean, label: string, detail: string, asset?: string) => verdicts.push({ passed, label, detail, asset });
  // Assets the step declares an operation on come first: their verdicts answer what the user asked for.
  const declared = (entry: AssetFlow) => entry.fresh || entry.issued > 0n || entry.burned > 0n;
  for (const entry of [...flows.filter(declared), ...flows.filter((entry) => !declared(entry))]) {
    const { label } = entry;
    if (entry.fresh) {
      add(entry.outputs.length > 0, `Issue ${label}`, entry.outputs.length ? `A fresh group with ${entry.out} unit(s) and no asset ID. Its ID becomes this transaction's ID and its group index.` : "empty asset group", entry.asset);
      if (entry.inputs.length) add(false, `Issue ${label}`, "issuance must have no inputs", entry.asset);
      const control = assets.find(({ id }) => id === entry.control);
      if (control) {
        const sameStep = flows.some((other) => other.asset === control.id && other.fresh);
        add(true, `Control asset of ${label}`, sameStep ? `${control.label}, issued in this transaction and referenced by group index.` : `${control.label}, referenced by asset ID. It must already exist.`, entry.asset);
      }
      continue;
    }
    add(true, `Inputs of ${label} listed`, `${entry.inputs.length} input record(s) with exact amounts, as the packet must list every asset an input holds.`, entry.asset);
    if (entry.out > entry.in) {
      const control = assets.find(({ id }) => id === entry.control);
      const controlFlow = control && flows.find((other) => other.asset === control.id);
      // The protocol reads any excess of outputs over inputs as a reissue, declared or not.
      const reissue = entry.issued > 0n ? `Reissue ${label}` : `Outputs exceed inputs: ${label}`;
      if (!control) add(false, reissue, `${entry.issued > 0n ? "" : `${entry.out - entry.in} unit(s) have no source, which the protocol treats as a reissue: `}asset ${label} does not have a control asset`, entry.asset);
      else if (!controlFlow) add(false, reissue, `control asset ${control.label} not found in the packet`, entry.asset);
      else if (!controlFlow.inputs.length) add(false, reissue, `control asset ${control.label} is not spent in the tx`, entry.asset);
      else {
        add(true, reissue, `+${entry.out - entry.in} unit(s). Control asset ${control.label} is spent by input ${controlFlow.inputs.map(({ index }) => index).join(", ")}${
          controlFlow.out > 0n ? ` and continues to output ${controlFlow.outputs.map(({ index }) => index).join(", ")}.` : ". It is not output again, so this supply can never grow after this transaction."}`, entry.asset);
      }
    } else if (entry.out < entry.in) {
      add(true, `Burn ${label}`, `${entry.in - entry.out} unit(s) leave the supply. The asset protocol accepts outputs below inputs; Studio asks for the burn to be declared.`, entry.asset);
    } else {
      add(true, `Transfer ${label}`, `${entry.in} unit(s) in, ${entry.out} out.`, entry.asset);
    }
  }
  return verdicts;
}

const u16 = (value: number) => Uint8Array.of(value & 0xff, value >> 8);
const idBytes = ({ txid, gidx }: AssetId) => concat(reversed(txid), u16(gidx));

/** Asset packet bytes: a group count, then each group as ark-lib `AssetGroup.serialize` writes it. */
export function encodeAssetPacket(groups: readonly AssetGroup[], metadata: readonly (Readonly<Record<string, string>> | undefined)[] = []): Bytes {
  return concat(uvarint(groups.length), ...groups.map((group, index) => {
    const entries = Object.entries(metadata[index] ?? {});
    const presence = (group.assetId ? 1 : 0) | (group.control ? 2 : 0) | (entries.length ? 4 : 0);
    const text = (value: string) => { const bytes = utf8(value); return concat(uvarint(bytes.length), bytes); };
    return concat(
      Uint8Array.of(presence),
      group.assetId ? idBytes(group.assetId) : new Uint8Array(0),
      !group.control ? new Uint8Array(0) : "assetId" in group.control ? concat(Uint8Array.of(1), idBytes(group.control.assetId)) : concat(Uint8Array.of(2), u16(group.control.group)),
      entries.length ? concat(uvarint(entries.length), ...entries.flatMap(([key, value]) => [text(key), text(value)])) : new Uint8Array(0),
      uvarint(group.inputs.length), ...group.inputs.map(({ index, amount }) => concat(Uint8Array.of(1), u16(index), uvarint(amount))),
      uvarint(group.outputs.length), ...group.outputs.map(({ index, amount }) => concat(Uint8Array.of(1), u16(index), uvarint(amount))),
    );
  }));
}
