import { z } from "zod";
import { isXOnlyPublicKey, scalarTypes, typePattern } from "./values.js";

const reservedIdentifiers = new Set([
  ...scalarTypes, "signature",
  "contract", "library", "function", "struct", "require", "if", "else", "for",
  "in", "return", "const", "let", "import", "pragma", "true", "false", "tapscript",
  "private", "static", "new", "tx", "this", "operator", "operatorExitDelay",
  "OPERATOR_KEY", "OPERATOR_EXIT_DELAY",
]);

const reservedTypeNames = new Set([
  "AssetGroup", "AssetId", "Outpoint", "ScriptPubKey", "AssetEntry", "AssetLookup",
  "AssetGroupInput", "AssetGroupOutput", "ECPoint", "G2Point",
]);

const reservedFunctionNames = new Set([
  "substr", "left", "right", "cat", "bytes2int", "bytes2uint", "int2bytes",
  "reverseBytes", "size", "digest", "sha1", "sha256", "hash256", "hash160",
  "ripemd160", "checkSig", "checkSigFromStack", "checkSigFromStackVerify",
  "checkMultisig", "sha256Initialize", "sha256Update", "sha256Finalize", "sighash",
  "merkleRoot", "checkTime", "modExp", "abs", "min", "max", "within", "ecAdd",
  "ecMul", "ecPairing", "ecMulScalarVerify", "tweakVerify", "requireRenewal",
  "older", "after", "blocks", "seconds", "tweak",
]);

const identifier = z.string().regex(/^[A-Za-z][A-Za-z0-9_]*(?![\s\S])/)
  .refine((name) => !reservedIdentifiers.has(name), "Reserved Arkade identifier");
const typeName = identifier.refine((name) => !reservedTypeNames.has(name), "Reserved Arkade type");
const contractName = typeName.refine(
  (name) => !/^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i.test(name),
  "Contract name is reserved for a device on Windows",
);
const functionName = identifier.refine((name) => !reservedFunctionNames.has(name), "Reserved Arkade function");
const graphId = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]*(?![\s\S])/);
const decimal = z.string().regex(/^[1-9][0-9]{0,18}(?![\s\S])/, "Expected a positive decimal string of at most 19 digits");
const hex32 = z.string().length(64).regex(/^[A-Fa-f0-9]+(?![\s\S])/);
const assetTxid = hex32.refine((value) => !/^0+$/.test(value), "Asset transaction ID cannot be zero");
// No segment starts with a dot, so the path names a file below the generated sources and cannot leave them.
const importPath = z.string().max(255).regex(/^(?:[A-Za-z0-9_][A-Za-z0-9_.-]*\/)*[A-Za-z0-9_][A-Za-z0-9_.-]*\.ark(?![\s\S])/);

const StateFieldSchema = z.strictObject({
  name: identifier,
  type: z.string().regex(typePattern),
});

const StateReferenceSchema = z.strictObject({ kind: z.literal("state"), field: identifier });
const ValueSchema = z.discriminatedUnion("kind", [
  StateReferenceSchema,
  z.strictObject({ kind: z.literal("literal"), value: z.json() }),
]);

const AssetAllocationSchema = z.strictObject({ asset: graphId, amount: decimal });

export const UnilateralExitNodeSchema = z.strictObject({
  id: graphId,
  key: identifier,
  delay: z.discriminatedUnion("kind", [
    z.strictObject({ kind: z.literal("operator") }),
    z.strictObject({ kind: z.literal("seconds"), seconds: z.int().min(512).max(33_553_920).multipleOf(512) }),
  ]),
});

export const ContractActorNodeSchema = z.strictObject({
  id: graphId,
  name: contractName,
  state: z.array(StateFieldSchema),
  assetBindings: z.array(graphId),
  exit: UnilateralExitNodeSchema,
  // An unsigned path by which anyone moves the output into a new batch within `window` seconds of its expiry, for at most `maxFee` sats.
  renewal: z.strictObject({
    window: z.int().min(1).max(4_294_967_295),
    maxFee: z.string().regex(/^(?:0|[1-9][0-9]{0,15})(?![\s\S])/),
  }).optional(),
});

export const PubkeyDestinationSchema = z.strictObject({
  id: graphId,
  outputKey: hex32.refine(isXOnlyPublicKey, "Expected a valid x-only secp256k1 output key"),
});

const ActorInputSchema = z.strictObject({
  actor: graphId,
  sats: decimal,
  assets: z.array(AssetAllocationSchema),
  peer: z.discriminatedUnion("kind", [
    z.strictObject({ kind: z.literal("asset"), asset: graphId }),
    z.strictObject({ kind: z.literal("contract"), arguments: z.array(ValueSchema) }),
  ]).optional(),
  witness: z.array(StateFieldSchema),
  authorization: z.strictObject({ signature: identifier, key: identifier }),
  hashlock: z.strictObject({ preimage: identifier, digest: identifier }).optional(),
  equals: z.array(z.strictObject({ witness: identifier, state: identifier })).optional(),
});

// An input no graph actor controls, such as a wallet input or an imported contract.
// A path binds its amount and assets, not its script.
const ExternalInputSchema = z.strictObject({
  external: graphId,
  sats: decimal,
  assets: z.array(AssetAllocationSchema),
});

const TransitionInputSchema = z.union([ActorInputSchema, ExternalInputSchema]);

const TransitionOutputSchema = z.strictObject({
  target: z.discriminatedUnion("kind", [
    z.strictObject({ kind: z.literal("destination"), id: graphId }),
    z.strictObject({ kind: z.literal("actor"), id: graphId, arguments: z.array(ValueSchema) }),
    z.strictObject({ kind: z.literal("preserve"), actor: graphId }),
    // A contract the graph does not author: the caller supplies `file`, and `parameters` is its constructor.
    z.strictObject({
      kind: z.literal("import"), file: importPath, contract: contractName,
      parameters: z.array(StateFieldSchema), arguments: z.array(ValueSchema),
    }),
  ]),
  sats: decimal,
  assets: z.array(AssetAllocationSchema),
});

// Units of an existing asset that enter or leave its supply in this transition.
const SupplyChangeSchema = z.strictObject({ asset: graphId, kind: z.enum(["reissue", "burn"]), amount: decimal });
// A new asset the transition issues. Its outputs allocate it by `id`; the real ID exists only once the transaction does.
const IssueSchema = z.strictObject({ id: graphId, control: graphId.optional() });

export const TransitionEdgeSchema = z.strictObject({
  id: graphId,
  name: functionName,
  notBefore: z.union([z.int().positive(), StateReferenceSchema]).optional(),
  // The transition spends ordinary Bitcoin outputs and confirms on Bitcoin. Absent, it spends virtual outputs offchain.
  onchain: z.boolean().optional(),
  inputs: z.array(TransitionInputSchema).min(1),
  outputs: z.array(TransitionOutputSchema).min(1),
  supply: z.array(SupplyChangeSchema).optional(),
  issues: z.array(IssueSchema).optional(),
});

export const GraphIRSchema = z.strictObject({
  version: z.literal(1),
  structs: z.array(z.strictObject({ name: typeName, fields: z.array(StateFieldSchema).min(1) })).optional(),
  assets: z.array(z.strictObject({ id: graphId, txid: assetTxid, gidx: z.int().min(0).max(65_535) })),
  actors: z.array(ContractActorNodeSchema).min(1),
  destinations: z.array(PubkeyDestinationSchema),
  transitions: z.array(TransitionEdgeSchema),
});

export type StateField = z.infer<typeof StateFieldSchema>;
export type Value = z.infer<typeof ValueSchema>;
export type AssetAllocation = z.infer<typeof AssetAllocationSchema>;
export type ContractActorNode = z.infer<typeof ContractActorNodeSchema>;
export type UnilateralExitNode = z.infer<typeof UnilateralExitNodeSchema>;
export type PubkeyDestination = z.infer<typeof PubkeyDestinationSchema>;
export type TransitionInput = z.infer<typeof TransitionInputSchema>;
export type ActorInput = z.infer<typeof ActorInputSchema>;
export const isActorInput = (slot: TransitionInput): slot is ActorInput => "actor" in slot;
export type TransitionOutput = z.infer<typeof TransitionOutputSchema>;
export type TransitionEdge = z.infer<typeof TransitionEdgeSchema>;
export type GraphIR = z.infer<typeof GraphIRSchema>;
