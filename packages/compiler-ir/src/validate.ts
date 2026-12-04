import { GraphIRSchema, isActorInput } from "./schema.js";
import type { AssetAllocation, ContractActorNode, GraphIR, StateField, Value } from "./schema.js";
import { isType, maxInt, renderValue, scalarTypes } from "./values.js";

type Path = readonly (string | number)[];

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
const exitName = "unilateralExit";
const renewName = "renew";
const typesFile = "Types.ark";

export { exitName, renewName, typesFile };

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
  const functions = new Map(graph.actors.map(({ id, renewal }) => [id, new Set(renewal ? [exitName, renewName] : [exitName])]));
  const imports = new Map(graph.actors.map(({ id }) => [id, new Set<string>()]));
  const imported = new Map<string, string>();
  const generated = new Set([typesFile, ...graph.actors.map(({ name }) => `${name}.ark`)].map((file) => file.toLowerCase()));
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

  function checkArguments(name: string, parameters: readonly StateField[], args: readonly Value[], source: ContractActorNode, path: Path) {
    if (args.length !== parameters.length) {
      fail("invalid-constructor", path, `${name} expects ${parameters.length} constructor arguments.`);
      return;
    }
    args.forEach((arg, i) => {
      try {
        renderValue(arg, parameters[i].type, source.state, structs);
        if (arg.kind === "state") committed.get(source.id)?.add(arg.field);
      } catch (error) {
        fail("invalid-constructor", [...path, i], `${source.name} -> ${name}: ${(error as Error).message}`);
      }
    });
  }

  function checkInstance(target: ContractActorNode, args: readonly Value[], source: ContractActorNode, path: Path) {
    dependencies.get(source.id)?.add(target.id);
    checkArguments(target.name, target.state, args, source, path);
  }

  function checkSats(value: string, path: Path) {
    const sats = BigInt(value);
    if (sats < 330n || sats > maxSats) {
      fail("invalid-value", path, "An application slot must contain between 330 and 2100000000000000 sats.");
    }
    return sats;
  }

  function addAssets(
    allocations: readonly AssetAllocation[],
    totals: Map<string, bigint>,
    actor: ContractActorNode | undefined,
    path: Path,
    issued?: ReadonlySet<string>,
  ) {
    const seen = new Set<string>();
    allocations.forEach(({ asset, amount }, i) => {
      unique(seen, asset, [...path, i, "asset"]);
      if (issued?.has(asset)) {
        // An issued asset has no ID before its transaction exists, so no later path of an actor could name it:
        // an actor output holding it could only exit or renew.
        if (actor) fail("unbound-asset", [...path, i, "asset"], `Issued asset "${asset}" cannot go to ${actor.name}: no path of that contract could spend it. Send it to a destination or an imported contract.`);
      } else if (!assets.has(asset) || (actor && !actor.assetBindings.includes(asset))) {
        fail("unbound-asset", [...path, i, "asset"], `Asset "${asset}" is not bound to this slot.`);
      }
      const total = (totals.get(asset) ?? 0n) + BigInt(amount);
      if (total > maxInt) fail("invalid-value", [...path, i, "amount"], "Asset total exceeds the signed integer limit.");
      totals.set(asset, total);
    });
  }

  graph.transitions.forEach((edge, edgeIndex) => {
    const path = ["transitions", edgeIndex];
    unique(ids, edge.id, [...path, "id"]);
    const slots = new Set<string>();
    const inputs = new Set<string>();
    const actorSlots = edge.inputs.filter(isActorInput).length;
    if (!actorSlots) fail("no-contract-input", [...path, "inputs"], "A transition needs at least one graph actor input.");
    const assetIn = new Map<string, bigint>();
    const assetOut = new Map<string, bigint>();
    const issued = new Set<string>();
    (edge.issues ?? []).forEach(({ id, control }, i) => {
      const at = [...path, "issues", i];
      if (assets.has(id)) fail("duplicate-name", [...at, "id"], `"${id}" is already an asset of the graph.`);
      unique(issued, id, [...at, "id"]);
      const known = control === undefined || assets.has(control) || (control !== id && edge.issues!.some((issue) => issue.id === control));
      if (!known) fail("unknown-asset", [...at, "control"], `Unknown control asset "${control}".`);
    });
    validateCycles(new Map((edge.issues ?? []).map(({ id, control }) => [id, new Set(control === undefined ? [] : [control])])), [...path, "issues"], "cyclic-control");
    let satsIn = 0n;
    let satsOut = 0n;
    edge.inputs.forEach((slot, i) => {
      const at = [...path, "inputs", i];
      satsIn += checkSats(slot.sats, [...at, "sats"]);
      if (!isActorInput(slot)) {
        unique(slots, slot.external, [...at, "external"]);
        addAssets(slot.assets, assetIn, undefined, [...at, "assets"]);
        return;
      }
      unique(slots, slot.actor, [...at, "actor"]);
      inputs.add(slot.actor);
      const actor = actors.get(slot.actor);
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
      function checkGuard(witnessName: string, stateName: string, witnessType: string | undefined, guardPath: Path, stateType = witnessType) {
        if (!witnessType || witness.get(witnessName) !== witnessType || state.get(stateName) !== stateType) {
          fail("invalid-guard", guardPath, witnessType
            ? `Guard requires a ${witnessType} witness and a ${stateType} constructor field.`
            : "Guard must reference a declared constructor field.");
          return;
        }
        used.add(witnessName);
        uses.add(stateName);
      }
      for (const { name } of slot.witness) {
        if (state.has(name)) fail("duplicate-name", [...at, "witness"], `Witness "${name}" shadows constructor state.`);
      }
      const { signature, key } = slot.authorization;
      checkGuard(signature, key, "signature", [...at, "authorization"], "pubkey");
      if (slot.hashlock) {
        const { preimage, digest } = slot.hashlock;
        checkGuard(preimage, digest, "bytes", [...at, "hashlock"], "bytes32");
      }
      slot.equals?.forEach((guard, j) =>
        checkGuard(guard.witness, guard.state, state.get(guard.state), [...at, "equals", j]));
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

      if (!slot.peer && actorSlots > 1) {
        fail("invalid-peer", [...at, "peer"], "Every input in a multi-actor transition needs a peer identity.");
      } else if (slot.peer?.kind === "asset") {
        // The exact holding at this slot is the credential for an asset peer.
        const { asset } = slot.peer;
        if (!slot.assets.some((allocation) => allocation.asset === asset) ||
            edge.inputs.some((other, j) => j !== i && other.assets.some((allocation) => allocation.asset === asset))) {
          fail("invalid-peer", [...at, "peer"], "An asset identity must appear on this input alone.");
        }
      } else if (slot.peer?.kind === "contract") {
        const { arguments: args } = slot.peer;
        edge.inputs.forEach((other, j) => {
          const verifier = isActorInput(other) ? actors.get(other.actor) : undefined;
          if (j !== i && verifier) checkInstance(actor, args, verifier, [...at, "peer", "arguments"]);
        });
      }
    });

    edge.outputs.forEach(({ target, sats, assets: allocations }, i) => {
      const at = [...path, "outputs", i];
      satsOut += checkSats(sats, [...at, "sats"]);
      const actor = target.kind === "actor" ? actors.get(target.id) : target.kind === "preserve" ? actors.get(target.actor) : undefined;
      if (target.kind === "destination") {
        if (!destinations.has(target.id)) fail("unknown-destination", [...at, "target"], `Unknown destination "${target.id}".`);
      } else if (target.kind === "import") {
        const signature = JSON.stringify([target.contract, target.parameters]);
        if (imported.get(target.file) === undefined) {
          imported.set(target.file, signature);
          unique(sourceNames, target.contract.toLowerCase(), [...at, "target", "contract"]);
          validateFields(target.parameters, [...at, "target", "parameters"]);
          if (generated.has(target.file.toLowerCase())) {
            fail("invalid-import", [...at, "target", "file"], `"${target.file}" is also the name of a generated file.`);
          }
          target.parameters.forEach(({ type }, j) => {
            // A compound type would need its struct loaded once for both files; literals cover scalars only.
            if (!scalarTypes.has(type)) {
              fail("invalid-import", [...at, "target", "parameters", j], `An imported successor takes scalar constructor types only, not "${type}".`);
            }
          });
        } else if (imported.get(target.file) !== signature) {
          fail("invalid-import", [...at, "target"], `"${target.file}" is imported with two different constructors.`);
        }
        for (const id of inputs) {
          const verifier = actors.get(id);
          if (!verifier) continue;
          imports.get(id)!.add(target.file);
          checkArguments(target.contract, target.parameters, target.arguments, verifier, [...at, "target", "arguments"]);
        }
      } else if (target.kind === "preserve") {
        if (!inputs.has(target.actor)) fail("unknown-input", [...at, "target"], `No such input actor "${target.actor}".`);
      } else if (!actor) {
        fail("unknown-actor", [...at, "target"], `Unknown actor "${target.id}".`);
      } else {
        for (const id of inputs) {
          const verifier = actors.get(id);
          if (verifier) checkInstance(actor, target.arguments, verifier, [...at, "target", "arguments"]);
        }
      }
      addAssets(allocations, assetOut, actor, [...at, "assets"], issued);
    });
    // An onchain transition pays its miner from the difference. Offchain nothing does, so the amounts are equal.
    if ((edge.onchain ? satsOut > satsIn : satsIn !== satsOut) || satsIn > maxSats) {
      fail("sats-imbalance", path, edge.onchain ? `An onchain transition cannot pay out more than it spends (${satsIn} in, ${satsOut} out).`
        : `Satoshis must balance within the monetary limit (${satsIn} in, ${satsOut} out).`);
    }
    const declared = new Map<string, bigint>();
    (edge.supply ?? []).forEach(({ asset, kind, amount }, i) => {
      const at = [...path, "supply", i];
      if (!assets.has(asset)) fail("unknown-asset", [...at, "asset"], `Unknown asset "${asset}".`);
      if (declared.has(asset)) fail("invalid-supply", at, `Asset "${asset}" has more than one supply change.`);
      declared.set(asset, kind === "reissue" ? BigInt(amount) : -BigInt(amount));
    });
    for (const id of new Set([...assetIn.keys(), ...assetOut.keys(), ...declared.keys()])) {
      if (issued.has(id)) continue;
      const [held, placed, change] = [assetIn.get(id) ?? 0n, assetOut.get(id) ?? 0n, declared.get(id) ?? 0n];
      if (held + change !== placed) {
        fail("asset-imbalance", path, `Asset "${id}" must balance (${held} in, ${placed} out${change ? `, ${change > 0n ? "+" : ""}${change} declared` : ""}).`);
      }
    }
    for (const id of issued) {
      if (!assetOut.get(id)) fail("invalid-supply", path, `Issued asset "${id}" must go to at least one output.`);
    }
  });

  validateCycles(dependencies, ["transitions"], "cyclic-contracts");
  graph.actors.forEach((actor, i) => actor.state.forEach(({ name }, j) => {
    if (!committed.get(actor.id)?.has(name)) {
      fail("uncommitted-state", ["actors", i, "state", j], `No spend condition commits constructor field "${name}".`);
    }
  }));
  if (issues.length) throw new GraphLoweringError(issues);
  return { graph, actors, destinations, assets, structs, dependencies, imports };
}
