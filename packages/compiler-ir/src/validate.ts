import { GraphIRSchema } from "./schema.js";
import type { ContractActorNode, GraphIR, StateField, Value } from "./schema.js";
import { isType, renderValue } from "./values.js";

type Path = readonly (string | number)[];
type Actor = ContractActorNode;
type Allocation = GraphIR["transitions"][number]["inputs"][number]["assets"][number];

export interface GraphIssue {
  code: string;
  path: Path;
  message: string;
}

export class GraphLoweringError extends Error {
  constructor(readonly issues: readonly GraphIssue[]) {
    super(issues.map(({ path, message }) => `${path.join(".") || "graph"}: ${message}`).join("\n"));
    this.name = "GraphLoweringError";
  }
}

const maxSats = 2_100_000_000_000_000n;
const maxAsset = 9_223_372_036_854_775_807n;
const exitName = "unilateralExit";
const typesFile = "Types.ark";

export { exitName, typesFile };

export function validateGraph(input: GraphIR) {
  const parsed = GraphIRSchema.safeParse(input);
  if (!parsed.success) {
    throw new GraphLoweringError(parsed.error.issues.map(({ path, message }) => ({
      code: "invalid-graph",
      path: path.map((part) => typeof part === "symbol" ? String(part) : part),
      message,
    })));
  }
  const graph = parsed.data;
  const issues: GraphIssue[] = [];
  const fail = (code: string, path: Path, message: string) => issues.push({ code, path, message });

  function unique(set: Set<string>, value: string, path: Path) {
    if (set.has(value)) fail("duplicate-name", path, `Duplicate identifier "${value}".`);
    set.add(value);
  }

  const ids = new Set<string>();
  const sourceNames = new Set([typesFile.slice(0, -4).toLowerCase()]);
  const actors = new Map(graph.actors.map((actor) => [actor.id, actor]));
  const destinations = new Map(graph.destinations.map((destination) => [destination.id, destination]));
  const assets = new Map(graph.assets.map((asset) => [asset.id, asset]));
  const structs = new Map((graph.structs ?? []).map((struct) => [struct.name, struct.fields]));
  const dependencies = new Map(graph.actors.map(({ id }) => [id, new Set<string>()]));
  const committed = new Map(graph.actors.map(({ id }) => [id, new Set<string>()]));
  const functions = new Map(graph.actors.map(({ id }) => [id, new Set([exitName])]));
  const assetIds = new Set<string>();
  const canonicalAssetIds = new Set<string>();

  function validateFields(fields: readonly StateField[], path: Path, allowSignature = false) {
    const names = new Set<string>();
    fields.forEach((field, i) => {
      unique(names, field.name, [...path, i, "name"]);
      if (!isType(field.type, structs, allowSignature)) {
        fail("invalid-type", [...path, i, "type"], `Unsupported type "${field.type}".`);
      }
    });
    return names;
  }

  function validateCycles(edges: ReadonlyMap<string, ReadonlySet<string>>, path: Path, code: string) {
    const active = new Set<string>();
    const done = new Set<string>();
    function visit(id: string) {
      if (active.has(id)) {
        fail(code, path, `Circular reference: ${[...active, id].join(" -> ")}.`);
        return;
      }
      if (done.has(id)) return;
      active.add(id);
      for (const next of edges.get(id) ?? []) visit(next);
      active.delete(id);
      done.add(id);
    }
    for (const id of edges.keys()) visit(id);
  }

  const structEdges = new Map<string, Set<string>>();
  (graph.structs ?? []).forEach((struct, i) => {
    unique(sourceNames, struct.name.toLowerCase(), ["structs", i, "name"]);
    validateFields(struct.fields, ["structs", i, "fields"]);
    const types = struct.fields.map(({ type }) => type.split("[")[0]);
    structEdges.set(struct.name, new Set(types.filter((type) => structs.has(type))));
  });
  validateCycles(structEdges, ["structs"], "cyclic-types");

  graph.assets.forEach((asset, i) => {
    unique(assetIds, asset.id, ["assets", i, "id"]);
    unique(canonicalAssetIds, `${asset.txid.toLowerCase()}:${asset.gidx}`, ["assets", i]);
  });
  graph.destinations.forEach((destination, i) => {
    unique(ids, destination.id, ["destinations", i, "id"]);
  });
  graph.actors.forEach((actor, i) => {
    const path = ["actors", i];
    unique(ids, actor.id, [...path, "id"]);
    unique(ids, actor.exit.id, [...path, "exit", "id"]);
    unique(sourceNames, actor.name.toLowerCase(), [...path, "name"]);
    validateFields(actor.state, [...path, "state"]);
    if (!actor.state.some(({ name, type }) => name === actor.exit.key && type === "pubkey")) {
      fail("unsafe-exit", [...path, "exit", "key"], "Exit key must be a constructor pubkey.");
    } else {
      committed.get(actor.id)?.add(actor.exit.key);
    }
    const bound = new Set<string>();
    actor.assetBindings.forEach((asset, j) => {
      const at = [...path, "assetBindings", j];
      unique(bound, asset, at);
      if (!assets.has(asset)) fail("unknown-asset", at, `Unknown asset "${asset}".`);
    });
  });

  function checkInstance(target: Actor, args: readonly Value[], source: Actor, path: Path) {
    dependencies.get(source.id)?.add(target.id);
    if (args.length !== target.state.length) {
      fail("invalid-constructor", path, `${target.name} expects ${target.state.length} constructor arguments.`);
      return;
    }
    args.forEach((arg, i) => {
      try {
        renderValue(arg, target.state[i].type, source.state, structs);
        if (arg.kind === "state") committed.get(source.id)?.add(arg.field);
      } catch (error) {
        fail("invalid-constructor", [...path, i], `${source.name} -> ${target.name}: ${(error as Error).message}`);
      }
    });
  }

  function checkSats(value: string, path: Path) {
    const sats = BigInt(value);
    if (sats < 330n || sats > maxSats) {
      fail("invalid-value", path, "An application slot must contain between 330 and 2100000000000000 sats.");
    }
    return sats;
  }

  function addAssets(
    allocations: readonly Allocation[],
    totals: Map<string, bigint>,
    actor: Actor | undefined,
    path: Path,
  ) {
    const seen = new Set<string>();
    allocations.forEach(({ asset, amount }, i) => {
      unique(seen, asset, [...path, i, "asset"]);
      if (!assets.has(asset) || (actor && !actor.assetBindings.includes(asset))) {
        fail("unbound-asset", [...path, i, "asset"], `Asset "${asset}" is not bound to this slot.`);
      }
      const total = (totals.get(asset) ?? 0n) + BigInt(amount);
      if (total > maxAsset) fail("invalid-value", [...path, i, "amount"], "Asset total exceeds the signed integer limit.");
      totals.set(asset, total);
    });
  }

  graph.transitions.forEach((edge, edgeIndex) => {
    const path = ["transitions", edgeIndex];
    unique(ids, edge.id, [...path, "id"]);
    const inputs = new Set<string>();
    const assetIn = new Map<string, bigint>();
    const assetOut = new Map<string, bigint>();
    let satsIn = 0n;
    let satsOut = 0n;
    edge.inputs.forEach((slot, i) => {
      const at = [...path, "inputs", i];
      unique(inputs, slot.actor, [...at, "actor"]);
      const actor = actors.get(slot.actor);
      satsIn += checkSats(slot.sats, [...at, "sats"]);
      addAssets(slot.assets, assetIn, actor, [...at, "assets"]);
      if (!actor) {
        fail("unknown-actor", [...at, "actor"], `Unknown actor "${slot.actor}".`);
        return;
      }
      unique(functions.get(actor.id)!, edge.name, [...path, "name"]);
      const state = new Map(actor.state.map(({ name, type }) => [name, type]));
      const witness = new Map(slot.witness.map(({ name, type }) => [name, type]));
      validateFields(slot.witness, [...at, "witness"], true);
      const used = new Set<string>();
      const uses = committed.get(actor.id)!;
      function checkGuard(witnessName: string, stateName: string, type: string, guardPath: Path) {
        if (witness.get(witnessName) !== type || !state.has(stateName)) {
          fail("invalid-guard", guardPath, "Guard operands must reference matching declared witness and constructor fields.");
          return;
        }
        used.add(witnessName);
        uses.add(stateName);
      }
      for (const { name } of slot.witness) {
        if (state.has(name)) fail("duplicate-name", [...at, "witness"], `Witness "${name}" shadows constructor state.`);
      }
      const { signature, key } = slot.authorization;
      checkGuard(signature, key, "signature", [...at, "authorization"]);
      if (state.get(key) !== "pubkey") {
        fail("invalid-guard", [...at, "authorization", "key"], "Authorization key must be a constructor pubkey.");
      }
      if (slot.hashlock) {
        const { preimage, digest } = slot.hashlock;
        checkGuard(preimage, digest, "bytes", [...at, "hashlock"]);
        if (state.get(digest) !== "bytes32") {
          fail("invalid-guard", [...at, "hashlock", "digest"], "SHA-256 digest must be constructor bytes32.");
        }
      }
      slot.equals?.forEach((guard, j) => {
        const type = state.get(guard.state);
        if (type === undefined) {
          fail("invalid-guard", [...at, "equals", j], "Equality must reference constructor state.");
          return;
        }
        checkGuard(guard.witness, guard.state, type, [...at, "equals", j]);
      });
      slot.witness.forEach(({ name }, j) => {
        if (!used.has(name)) fail("unused-witness", [...at, "witness", j], `No guard uses witness "${name}".`);
      });
      if (typeof edge.notBefore === "object") {
        if (state.get(edge.notBefore.field) !== "int") {
          fail("invalid-guard", [...path, "notBefore"], `${actor.name} requires a matching constructor int for this timelock.`);
        } else {
          uses.add(edge.notBefore.field);
        }
      }

      if (!slot.peer && edge.inputs.length > 1) {
        fail("invalid-peer", [...at, "peer"], "Every input in a multi-actor transition needs a peer identity.");
      } else if (slot.peer?.kind === "asset") {
        const { asset } = slot.peer;
        if (!slot.assets.some((allocation) => allocation.asset === asset) ||
            edge.inputs.some((other, j) => j !== i && other.assets.some((allocation) => allocation.asset === asset))) {
          fail("invalid-peer", [...at, "peer"], "An asset identity must appear on this input alone.");
        }
      } else if (slot.peer?.kind === "contract") {
        const { arguments: args } = slot.peer;
        edge.inputs.forEach((other, j) => {
          const verifier = actors.get(other.actor);
          if (j !== i && verifier) checkInstance(actor, args, verifier, [...at, "peer", "arguments"]);
        });
      }
    });

    edge.outputs.forEach(({ target, sats, assets: allocations }, i) => {
      const at = [...path, "outputs", i];
      satsOut += checkSats(sats, [...at, "sats"]);
      let actor: Actor | undefined;
      switch (target.kind) {
        case "destination":
          if (!destinations.has(target.id)) fail("unknown-destination", [...at, "target"], `Unknown destination "${target.id}".`);
          break;
        case "actor":
          actor = actors.get(target.id);
          if (!actor) fail("unknown-actor", [...at, "target"], `Unknown actor "${target.id}".`);
          else for (const id of inputs) {
            const verifier = actors.get(id);
            if (verifier) checkInstance(actor, target.arguments, verifier, [...at, "target", "arguments"]);
          }
          break;
        case "preserve":
          actor = actors.get(target.actor);
          if (!inputs.has(target.actor)) fail("unknown-input", [...at, "target"], `No such input actor "${target.actor}".`);
          break;
      }
      addAssets(allocations, assetOut, actor, [...at, "assets"]);
    });
    if (satsIn !== satsOut || satsIn > maxSats) {
      fail("sats-imbalance", path, `Satoshis must balance within the monetary limit (${satsIn} in, ${satsOut} out).`);
    }
    for (const id of new Set([...assetIn.keys(), ...assetOut.keys()])) {
      if (assetIn.get(id) !== assetOut.get(id)) {
        fail("asset-imbalance", path, `Asset "${id}" must balance (${assetIn.get(id) ?? 0n} in, ${assetOut.get(id) ?? 0n} out).`);
      }
    }
  });

  validateCycles(dependencies, ["transitions"], "cyclic-contracts");
  graph.actors.forEach((actor, i) => actor.state.forEach(({ name }, j) => {
    if (!committed.get(actor.id)?.has(name)) {
      fail("uncommitted-state", ["actors", i, "state", j], `No spend condition commits constructor field "${name}".`);
    }
  }));
  if (issues.length) throw new GraphLoweringError(issues);
  return { graph, actors, destinations, assets, structs, dependencies };
}
