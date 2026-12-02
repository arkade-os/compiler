import { z } from "zod";
import { stamp, unused, type FundingInput, type PlanAsset, type Scenario } from "./plan.ts";

const txid = z.string().regex(/^[0-9a-f]{64}$/i, "expected a 64-character hex transaction ID");
const index = z.number().int().min(0);
// The operator's REST gateway writes 64-bit numbers as JSON strings; a plain number is read too.
const count = z.union([z.string().regex(/^\d{1,19}$/, "expected a whole number"), z.number().int().min(0)]).transform(String);
// An asset ID's string form is its 32-byte txid in display order, then its group index as two little-endian bytes (ark-lib `AssetId.String`).
const assetId = z.string().regex(/^[0-9a-f]{68}$/i, "expected a 68-character hex asset ID");
const heldAssets = z.array(z.object({ assetId, amount: count })).optional();
const state = { isSpent: z.boolean().optional(), isSwept: z.boolean().optional(), isUnrolled: z.boolean().optional() };

/** `IndexerVtxo` as the operator's `GET /v1/indexer/vtxos` returns it (arkd `api-spec`, `indexer.proto`). */
const indexerOutput = z.object({
  outpoint: z.object({ txid, vout: index }), amount: count, expiresAt: count.optional(), script: z.string().regex(/^(?:[0-9a-f]{2})+$/i),
  assets: heldAssets, ...state,
});
/** `VirtualCoin` of `@arkade-os/sdk` after `JSON.stringify`, which writes its dates as ISO strings. */
const sdkOutput = z.object({
  txid, vout: index, value: z.number().int().min(0), script: z.string(), expiresAt: z.iso.datetime().optional(), expiresAtHeight: z.number().optional(),
  assets: z.array(z.unknown()).optional(), ...state,
});
/** One item of an Esplora `GET /address/:address/utxo` response. */
const bitcoinOutput = z.object({
  txid, vout: index, value: z.number().int().min(0),
  status: z.object({ confirmed: z.boolean(), block_height: z.number().int().nullish() }),
});

/** What the operator does with an output in each state a source can report (arkd `service.go`). */
export const reported: Record<NonNullable<FundingInput["state"]>, string> = {
  spent: "The source reports this output as spent: nothing can spend it again.",
  unrolled: "The source reports this output as unrolled onto Bitcoin: no offchain Arkade transaction can spend it.",
  swept: "The source reports this output as swept: only a renewal in a new batch can recover it.",
};

export interface Snapshot {
  funding: Pick<FundingInput, "kind" | "origin" | "sats" | "assets" | "note"> & Partial<Pick<FundingInput, "expiresAt" | "confirmedAt" | "state" | "outpoint">>;
  /** Assets the plan did not know, to add with it. */
  assets: PlanAsset[];
  format: string;
  /** What the snapshot says that Studio does not model, for the reader to see. */
  remarks: string[];
}

// Below this, a wire expiry is a block height rather than Unix seconds.
const firstTimestamp = Date.UTC(2025, 0, 1) / 1000;

/**
 * Reads one output a developer pasted. Nothing is fetched: the text is all Studio sees.
 * The scenario keeps its own chain and clock, so the output is placed on them: a confirmed Bitcoin
 * output at the tip, and a virtual output with the time it had left when it was observed.
 */
export function readSnapshot(text: string, known: readonly PlanAsset[], clock: Pick<Scenario, "height" | "now">, observed = new Date()): Snapshot {
  let json: unknown;
  try { json = JSON.parse(text); } catch { throw new Error("That is not JSON. Paste one output as the indexer, the SDK or an Esplora API returns it."); }
  const remarks: string[] = [];
  const list = Array.isArray(json) ? json : Array.isArray((json as { vtxos?: unknown } | null)?.vtxos) ? (json as { vtxos: unknown[] }).vtxos : undefined;
  if (list) {
    if (!list.length) throw new Error("The list is empty.");
    if (list.length > 1) remarks.push(`The first of ${list.length} outputs was read.`);
    json = list[0];
  }
  if (json === null || typeof json !== "object") throw new Error("Expected one output object.");
  const explain = (error: z.ZodError) => { const [issue] = error.issues; return new Error(`${issue.path.join(".") || "output"}: ${issue.message}`); };
  const at = `observed ${observed.toISOString().slice(0, 16)}Z`;
  // The operator checks them in this order (arkd `service.go`), so the first that holds decides what can still spend the output.
  const flags = ({ isSpent, isSwept, isUnrolled }: { isSpent?: boolean; isSwept?: boolean; isUnrolled?: boolean }): Pick<Snapshot["funding"], "state"> => {
    const state = isSpent ? "spent" : isUnrolled ? "unrolled" : isSwept ? "swept" : undefined;
    if (state) remarks.push(reported[state]);
    return state ? { state } : {};
  };
  const assets: PlanAsset[] = [];
  const allocate = (held: readonly { assetId: string; amount: string }[]) => held.map(({ assetId: id, amount }) => {
    const [hash, gidx] = [id.slice(0, 64).toLowerCase(), parseInt(id.slice(66, 68) + id.slice(64, 66), 16)];
    const same = [...known, ...assets].find(({ origin }) => origin.kind === "external" && origin.txid.toLowerCase() === hash && origin.gidx === gidx);
    if (same) return { asset: same.id, amount };
    const taken = [...known, ...assets];
    const asset: PlanAsset = { id: unused("asset-", taken.map((entry) => entry.id)), label: unused("ASSET", taken.map((entry) => entry.label)), origin: { kind: "external", txid: hash, gidx } };
    assets.push(asset);
    return { asset: asset.id, amount };
  });
  const seen = Math.floor(observed.getTime() / 1000);
  const expiry = (seconds: number | undefined, blocks?: number): { expiresAt?: number; real?: string } => {
    if (blocks !== undefined || (seconds !== undefined && seconds > 0 && seconds < firstTimestamp)) {
      remarks.push(`Its expiry is block height ${blocks ?? seconds}, which Studio does not model, so its expiry is assumed.`);
      return {};
    }
    if (!seconds) return {};
    if (!(seconds <= 8_640_000_000_000)) throw new Error("expiresAt: expected a Unix time in seconds");
    const expiresAt = clock.now + seconds - seen;
    remarks.push(`Its batch expires ${stamp(seconds)}, ${seconds < seen ? `${seen - seconds} s before` : `${seconds - seen} s after`} it was observed. `
      + `The scenario keeps its own clock, where that is ${stamp(expiresAt)}.`);
    return { expiresAt, real: `, expiring ${stamp(seconds)}` };
  };

  if ("outpoint" in json) {
    const parsed = indexerOutput.safeParse(json);
    if (!parsed.success) throw explain(parsed.error);
    const { outpoint, amount, expiresAt, assets: held = [] } = parsed.data;
    const { real = "", ...expires } = expiry(expiresAt === undefined ? undefined : Number(expiresAt));
    return {
      format: "the operator's indexer", assets, remarks,
      funding: {
        kind: "arkade", origin: "snapshot", sats: amount, assets: allocate(held), note: `${outpoint.txid}:${outpoint.vout}, ${at}${real}`,
        outpoint: `${outpoint.txid.toLowerCase()}:${outpoint.vout}`, ...expires, ...flags(parsed.data),
      },
    };
  }
  if ("script" in json) {
    const parsed = sdkOutput.safeParse(json);
    if (!parsed.success) throw explain(parsed.error);
    const { txid: hash, vout, value, expiresAt, expiresAtHeight, assets: held = [] } = parsed.data;
    const { real = "", ...expires } = expiry(expiresAt === undefined ? undefined : Math.floor(Date.parse(expiresAt) / 1000), expiresAtHeight);
    const readable = heldAssets.safeParse(held);
    // The SDK holds asset amounts as bigint, which JSON.stringify refuses, so a pasted coin carries them only if its author converted them.
    if (!readable.success) remarks.push("Its assets were not read: their amounts are not decimal strings or numbers.");
    return {
      format: "the SDK", assets, remarks,
      funding: {
        kind: "arkade", origin: "snapshot", sats: String(value), assets: allocate(readable.success ? readable.data ?? [] : []), note: `${hash}:${vout}, ${at}${real}`,
        outpoint: `${hash.toLowerCase()}:${vout}`, ...expires, ...flags(parsed.data),
      },
    };
  }
  if (!("status" in json)) throw new Error("This is not an output Studio reads. It reads an indexer output (with outpoint), an SDK coin (with script) or an Esplora UTXO (with status).");
  const parsed = bitcoinOutput.safeParse(json);
  if (!parsed.success) throw explain(parsed.error);
  const { txid: hash, vout, value, status } = parsed.data;
  if (!status.confirmed) remarks.push("It is unconfirmed, so Studio mines it in the scenario's next block.");
  else remarks.push(`The mock chain keeps its own heights, so Studio places it at the scenario's tip, height ${clock.height}.`);
  return {
    format: "an Esplora API", assets, remarks,
    funding: {
      kind: "bitcoin", origin: "snapshot", sats: String(value), assets: [], confirmedAt: status.confirmed ? clock.height : clock.height + 1, outpoint: `${hash.toLowerCase()}:${vout}`,
      note: `${hash}:${vout}, ${status.confirmed && status.block_height ? `confirmed at Bitcoin height ${status.block_height}, ` : ""}${at}`,
    },
  };
}
