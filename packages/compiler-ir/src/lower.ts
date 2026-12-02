import { isActorInput } from "./schema.js";
import type { ActorInput, AssetAllocation, ContractActorNode, GraphIR, StateField, TransitionEdge, Value } from "./schema.js";
import { exitName, renewName, typesFile, validateGraph } from "./validate.js";
import { renderValue } from "./values.js";

export interface ArkProject {
  files: Record<string, string>;
  entries: string[];
  /** Files the generated sources import and the caller must supply, relative to them. */
  imports: string[];
}

type Project = ReturnType<typeof validateGraph>;

// arkd's ANCHOR_PKSCRIPT is 51 02 4e 73 (pkg/ark-lib/txutils/anchor.go).
export const P2A_ANCHOR_PROGRAM = "4e73";
const contractFile = (actor: ContractActorNode) => `${actor.name}.ark`;
const compare = (left: string, right: string) => left < right ? -1 : Number(left > right);
const asParams = (fields: StateField[]) => fields.map(({ type, name }) => `${type} ${name}`).join(", ");

function spendSource(project: Project, actor: ContractActorNode, edge: TransitionEdge, active: number) {
  const { inputs, outputs } = edge;
  const slot = inputs[active] as ActorInput;
  let localPrefix = "studio";
  while ([...actor.state, ...slot.witness].some(({ name }) => name.startsWith(localPrefix))) localPrefix += "_";
  // The spender names each issued group by its packet position, so the path does not fix the packet's order.
  const issues = (edge.issues ?? []).map((issue, index) => ({ ...issue, group: `${localPrefix}Issue${index}` }));
  const parameters = [...slot.witness, ...issues.map(({ group }) => ({ type: "AssetGroup", name: group }))];
  const lines = [`  // Graph transition: ${edge.id} (input ${active})`];
  if (edge.onchain) {
    const sum = (slots: readonly { sats: string }[]) => slots.reduce((total, { sats }) => total + BigInt(sats), 0n);
    lines.push(`  // Onchain: the amounts this path pins leave a miner fee of ${sum(inputs) - sum(outputs)} sats.`);
  }
  lines.push(`  function ${edge.name}(${asParams(parameters)}) {`);
  const check = (condition: string) => lines.push(`    require(${condition});`);
  const construct = (name: string, parameters: readonly StateField[], args: readonly Value[]) => {
    const rendered = args.map((arg, i) => renderValue(arg, parameters[i].type, actor.state, project.structs));
    return `new ${name}(${rendered.join(", ")})`;
  };
  const instantiate = (target: ContractActorNode, args: readonly Value[]) => construct(target.name, target.state, args);
  const assetId = (id: string) => {
    const { txid, gidx } = project.assets.get(id)!;
    // Asset introspection consumes internal hash bytes. The graph uses display-order IDs.
    const hash = txid.toLowerCase().match(/../g)!.reverse().join("");
    return `AssetId { txid: 0x${hash}, gidx: ${gidx} }`;
  };
  const assetRef = (id: string) => {
    const issue = issues.find((candidate) => candidate.id === id);
    return issue ? `${issue.group}.assetId` : assetId(id);
  };

  check(`tx.numInputs == ${inputs.length}`);
  check(`this.activeInputIndex == ${active}`);
  // An offchain spend carries the extension output and the anchor; an onchain spend carries the extension output only.
  check(`tx.numOutputs == ${outputs.length + (edge.onchain ? 1 : 2)}`);
  check(`checkSig(${slot.authorization.signature}, ${slot.authorization.key})`);
  if (slot.hashlock) check(`sha256(${slot.hashlock.preimage}) == ${slot.hashlock.digest}`);
  for (const guard of slot.equals ?? []) check(`${guard.witness} == ${guard.state}`);
  if (edge.notBefore !== undefined) {
    // Every input checks its own field, so the latest timestamp governs the spend.
    const time = typeof edge.notBefore === "number" ? edge.notBefore : edge.notBefore.field;
    check(`checkTime(${time})`);
  }

  const inAssets = inputs.flatMap(({ assets }) => assets);
  const outAssets = outputs.flatMap(({ assets }) => assets);
  const transfer = inAssets.length + outAssets.length > 0;
  const checkAssets = (location: string, allocations: AssetAllocation[]) => {
    if (!transfer) return;
    check(`${location}.assets.length == ${allocations.length}`);
    for (const { asset, amount } of [...allocations].sort((a, b) => compare(a.asset, b.asset))) {
      check(`${location}.assets.lookup(${assetRef(asset)}) == ${amount}`);
    }
  };

  inputs.forEach((input, index) => {
    const location = `tx.inputs[${index}]`;
    if (!isActorInput(input)) {
      lines.push(`    // Graph external input: ${input.external} (input ${index}), bound by amount and assets only`);
    } else if (index !== active && input.peer?.kind === "contract") {
      check(`${location}.script == ${instantiate(project.actors.get(input.actor)!, input.peer.arguments)}`);
    } else if (index !== active && input.peer?.kind === "asset") {
      // The allocation checks below bind asset credentials by holding and slot.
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
    } else if (target.kind === "import") {
      script = construct(target.contract, target.parameters, target.arguments);
    } else {
      const from = inputs.findIndex((input) => isActorInput(input) && input.actor === target.actor);
      script = from === active ? "tx.input.current.script" : `tx.inputs[${from}].script`;
    }
    check(`${location}.script == ${script}`);
    check(`${location}.value == ${sats}`);
    checkAssets(location, assets);
  });

  const extension = `tx.outputs[${outputs.length}]`;
  const anchor = edge.onchain ? undefined : `tx.outputs[${outputs.length + 1}]`;
  check(`${extension}.witnessVersion == -1`);
  check(`${extension}.value == 0`);
  if (anchor) {
    check(`${anchor}.script == ScriptPubKey { program: 0x${P2A_ANCHOR_PROGRAM}, version: 1 }`);
    check(`${anchor}.value == 0`);
  }

  if (transfer) {
    checkAssets(extension, []);
    if (anchor) checkAssets(anchor, []);
    const total = (records: readonly AssetAllocation[]) => records.reduce((sum, { amount }) => sum + BigInt(amount), 0n);
    const used = new Set([...inAssets, ...outAssets].map(({ asset }) => asset).filter((asset) => !issues.some(({ id }) => id === asset)));
    check(`tx.assetGroups.length == ${used.size + issues.length}`);
    [...used].sort().forEach((asset, index) => {
      const inRecords = inAssets.filter((allocation) => allocation.asset === asset);
      const outRecords = outAssets.filter((allocation) => allocation.asset === asset);
      const group = `${localPrefix}Group${index}`;
      lines.push(`    let ${group} = tx.assetGroups.lookup(${assetId(asset)});`);
      check(`!${group}.isFresh`);
      check(`${group}.inputs.length == ${inRecords.length}`);
      check(`${group}.outputs.length == ${outRecords.length}`);
      // The two sums differ only by a supply change the graph declares.
      check(`${group}.sumInputs == ${total(inRecords)}`);
      check(`${group}.sumOutputs == ${total(outRecords)}`);
      // AssetInputTypeLocal is 1. Proof inputs from other transactions use 2.
      inRecords.forEach((_, index) => check(`${group}.inputs[${index}].type == 1`));
    });
    issues.forEach(({ id, control, group }, index) => {
      const outRecords = outAssets.filter((allocation) => allocation.asset === id);
      check(`${group}.isFresh`);
      check(`${group}.inputs.length == 0`);
      check(`${group}.outputs.length == ${outRecords.length}`);
      check(`${group}.sumOutputs == ${total(outRecords)}`);
      check(control === undefined ? `!${group}.hasControl` : `${group}.controlIs(${assetRef(control)})`);
      // One group cannot stand for two issues.
      for (const other of issues.slice(0, index)) check(`${group} != ${other.group}`);
    });
  } else {
    check("!tx.packet.has(0)");
  }
  return [...lines, "  }"].join("\n");
}

export function lowerGraphToArk(ir: GraphIR): ArkProject {
  const project = validateGraph(ir);
  const files: Record<string, string> = {};
  const transitions = [...project.graph.transitions].sort((a, b) => compare(a.id, b.id));
  const actors = [...project.graph.actors].sort((a, b) => compare(a.name, b.name));

  if (project.structs.size) {
    const structs = [...project.structs].map(([name, fields]) =>
      [`struct ${name} {`, ...fields.map((field) => `  ${field.type} ${field.name};`), "}"].join("\n"));
    files[typesFile] = `${structs.join("\n\n")}\n\n`;
  }
  for (const actor of actors) {
    const imports = [...[...project.dependencies.get(actor.id)!].map((id) => contractFile(project.actors.get(id)!)), ...project.imports.get(actor.id)!];
    if (project.structs.size) imports.push(typesFile);
    const exit = actor.exit;
    const delay = exit.delay.kind === "operator" ? "operatorExitDelay" : `seconds(${exit.delay.seconds})`;
    let exitWitness = actor.state.some(({ name }) => name === "exitSig") ? "studioExitSig" : "exitSig";
    while (actor.state.some(({ name }) => name === exitWitness)) exitWitness += "_";
    const functions = transitions.flatMap((edge) => {
      const index = edge.inputs.findIndex((slot) => isActorInput(slot) && slot.actor === actor.id);
      return index < 0 ? [] : [spendSource(project, actor, edge, index)];
    });
    if (actor.renewal) {
      // The four checks of requireRenewal(), written out, then the fee bound its policy leaves open.
      functions.push([
        `  // Graph renewal: ${actor.id}`,
        '  @allow(unsigned-spend-path, "renewal keeps the script and assets, and bounds the fee")',
        `  function ${renewName}() {`,
        `    require(checkTime(this.expiry - ${actor.renewal.window}));`,
        '    require(tx.proof.field("type") == "register");',
        '    require(tx.proof.field("onchain_output_indexes") == "[]");',
        "    require(this.tunnel(this.activeInputIndex - 1, {script: true, value: false, assets: true}));",
        `    require(tx.outputs[this.activeInputIndex - 1].value + ${actor.renewal.maxFee} >= tx.input.current.value);`,
        "  }",
      ].join("\n"));
    }
    functions.push([
      `  // Graph exit: ${exit.id}`,
      `  function ${exitName}(signature ${exitWitness}) tapscript {`,
      `    require(older(${delay}));`,
      `    require(checkSig(${exitWitness}, ${exit.key}));`,
      "  }",
    ].join("\n"));
    const header = imports.sort().map((file) => `import "./${file}";`);
    files[contractFile(actor)] = [
      ...(header.length ? [...header, ""] : []),
      `// Graph actor: ${actor.id}`,
      `contract ${actor.name}(${asParams(actor.state)}) {`,
      functions.join("\n\n"),
      "}",
      "",
    ].join("\n");
  }
  return { files, entries: actors.map(contractFile), imports: [...new Set([...project.imports.values()].flatMap((files) => [...files]))].sort() };
}
