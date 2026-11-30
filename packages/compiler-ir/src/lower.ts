import type { ContractActorNode, GraphIR, TransitionEdge, Value } from "./schema.js";
import { exitName, typesFile, validateGraph } from "./validate.js";
import { renderValue } from "./values.js";

export interface ArkProject {
  files: Record<string, string>;
  entries: string[];
}

type Actor = ContractActorNode;
type Project = ReturnType<typeof validateGraph>;
type Allocation = TransitionEdge["inputs"][number]["assets"][number];

const preamble = "pragma arkade ^0.1.0;";
const contractFile = (actor: Actor) => `${actor.name}.ark`;
const byId = <T extends { id: string }>(left: T, right: T) => left.id < right.id ? -1 : Number(left.id > right.id);
const asParams = (fields: Actor["state"]) => fields.map(({ type, name }) => `${type} ${name}`).join(", ");

function spendSource(project: Project, actor: Actor, edge: TransitionEdge, active: number) {
  const { inputs, outputs } = edge;
  const slot = inputs[active];
  const lines = [`  // Graph transition: ${edge.id} (input ${active})`, `  function ${edge.name}(${asParams(slot.witness)}) {`];
  const check = (condition: string) => lines.push(`    require(${condition});`);
  const instantiate = (target: Actor, args: readonly Value[]) => {
    const rendered = args.map((arg, i) => renderValue(arg, target.state[i].type, actor.state, project.structs));
    return `new ${target.name}(${rendered.join(", ")})`;
  };
  const assetId = (id: string) => {
    const { txid, gidx } = project.assets.get(id)!;
    // Asset introspection consumes internal hash bytes. The graph uses display-order IDs.
    const hash = txid.toLowerCase().match(/../g)!.reverse().join("");
    return `AssetId { txid: 0x${hash}, gidx: ${gidx} }`;
  };

  check(`tx.numInputs == ${inputs.length}`);
  check(`this.activeInputIndex == ${active}`);
  check(`tx.numOutputs == ${outputs.length + 2}`);
  check(`checkSig(${slot.authorization.signature}, ${slot.authorization.key})`);
  if (slot.hashlock) check(`sha256(${slot.hashlock.preimage}) == ${slot.hashlock.digest}`);
  for (const guard of slot.equals ?? []) check(`${guard.witness} == ${guard.state}`);
  if (edge.notBefore !== undefined) {
    const time = typeof edge.notBefore === "number" ? edge.notBefore : edge.notBefore.field;
    check(`checkTime(${time})`);
  }

  const transfer = inputs.some((input) => input.assets.length > 0);
  const checkAssets = (location: string, allocations: readonly Allocation[]) => {
    if (!transfer) return;
    check(`${location}.assets.length == ${allocations.length}`);
    const ordered = allocations.map((allocation) => ({ id: allocation.asset, ...allocation })).sort(byId);
    for (const { asset, amount } of ordered) check(`${location}.assets.lookup(${assetId(asset)}) == ${amount}`);
  };

  inputs.forEach((input, index) => {
    const location = `tx.inputs[${index}]`;
    if (index !== active && input.peer?.kind === "contract") {
      check(`${location}.script == ${instantiate(project.actors.get(input.actor)!, input.peer.arguments)}`);
    } else if (index !== active && input.peer?.kind === "asset") {
      lines.push(`    // Graph peer: ${input.actor} (input ${index}, asset ${input.peer.asset})`);
    }
    check(`${location}.value == ${input.sats}`);
    checkAssets(location, input.assets);
  });

  outputs.forEach(({ target, sats, assets }, index) => {
    const location = `tx.outputs[${index}]`;
    let script: string;
    if (target.kind === "destination") {
      const { outputKey } = project.destinations.get(target.id)!;
      script = `ScriptPubKey { program: 0x${outputKey.toLowerCase()}, version: 1 }`;
    } else if (target.kind === "actor") {
      script = instantiate(project.actors.get(target.id)!, target.arguments);
    } else {
      const from = inputs.findIndex(({ actor: id }) => id === target.actor);
      script = from === active ? "tx.input.current.script" : `tx.inputs[${from}].script`;
    }
    check(`${location}.script == ${script}`);
    check(`${location}.value == ${sats}`);
    checkAssets(location, assets);
  });

  const tail = `tx.outputs[${outputs.length}]`;
  const end = `tx.outputs[${outputs.length + 1}]`;
  const anchor = "ScriptPubKey { program: 0x4e73, version: 1 }";
  let localPrefix = "studio";
  const fields = [...actor.state, ...slot.witness];
  while (fields.some(({ name }) => name.startsWith(localPrefix))) localPrefix += "_";
  const leftScript = `${localPrefix}Left`;
  const rightScript = `${localPrefix}Right`;
  lines.push(`    let ${leftScript} = ${tail}.script;`, `    let ${rightScript} = ${end}.script;`);
  check(`(${leftScript} == ${anchor} && ${rightScript}.version == -1) || (${rightScript} == ${anchor} && ${leftScript}.version == -1)`);
  check(`${tail}.value == 0`);
  check(`${end}.value == 0`);

  if (transfer) {
    checkAssets(tail, []);
    checkAssets(end, []);
    const used = new Set(inputs.flatMap((input) => input.assets.map(({ asset }) => asset)));
    check(`tx.assetGroups.length == ${used.size}`);
    [...used].sort().forEach((asset, index) => {
      const inRecords = inputs.flatMap((input) => input.assets.filter((allocation) => allocation.asset === asset));
      const outRecords = outputs.flatMap((output) => output.assets.filter((allocation) => allocation.asset === asset));
      const total = inRecords.reduce((sum, { amount }) => sum + BigInt(amount), 0n);
      const group = `${localPrefix}Group${index}`;
      lines.push(`    let ${group} = tx.assetGroups.lookup(${assetId(asset)});`);
      check(`!${group}.isFresh`);
      check(`${group}.inputs.length == ${inRecords.length}`);
      check(`${group}.outputs.length == ${outRecords.length}`);
      check(`${group}.sumInputs == ${total}`);
      check(`${group}.sumOutputs == ${total}`);
      inRecords.forEach((_, index) => check(`${group}.inputs[${index}].type == 1`));
    });
  } else {
    check("!tx.packet.has(0)");
  }
  return [...lines, "  }"].join("\n");
}

export function lowerGraphToArk(ir: GraphIR): ArkProject {
  const project = validateGraph(ir);
  const files: Record<string, string> = {};
  const transitions = [...project.graph.transitions].sort(byId);
  const actors = [...project.graph.actors].sort((left, right) =>
    left.name < right.name ? -1 : Number(left.name > right.name));

  if (project.structs.size) {
    const structs = [...project.structs].map(([name, fields]) =>
      [`struct ${name} {`, ...fields.map((field) => `  ${field.type} ${field.name};`), "}"].join("\n"));
    files[typesFile] = [preamble, ...structs, ""].join("\n\n");
  }
  for (const actor of actors) {
    const imports = [...project.dependencies.get(actor.id)!].map((id) => contractFile(project.actors.get(id)!));
    if (project.structs.size) imports.push(typesFile);
    const exit = actor.exit;
    const delay = exit.delay.kind === "operator" ? "operatorExitDelay" : `seconds(${exit.delay.seconds})`;
    const exitSignature = actor.state.some(({ name }) => name === "exitSig") ? "studioExitSig" : "exitSig";
    let exitWitness = exitSignature;
    while (actor.state.some(({ name }) => name === exitWitness)) exitWitness += "_";
    const functions = transitions.flatMap((edge) => {
      const index = edge.inputs.findIndex((slot) => slot.actor === actor.id);
      return index < 0 ? [] : [spendSource(project, actor, edge, index)];
    });
    functions.push([
      `  // Graph exit: ${exit.id}`,
      `  function ${exitName}(signature ${exitWitness}) tapscript {`,
      `    require(older(${delay}));`,
      `    require(checkSig(${exitWitness}, ${exit.key}));`,
      "  }",
    ].join("\n"));
    const header = [preamble, ...imports.sort().map((file) => `import "./${file}";`)].join("\n");
    files[contractFile(actor)] = [
      header,
      "",
      `// Graph actor: ${actor.id}`,
      `contract ${actor.name}(${asParams(actor.state)}) {`,
      functions.join("\n\n"),
      "}",
      "",
    ].join("\n");
  }
  return { files, entries: actors.map(contractFile) };
}
