import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { GraphIRSchema, GraphLoweringError, lowerGraphToArk, type ActorInput, type GraphIR } from '../src/index.js';

const fixtureUrl = new URL('../../examples/escrow-orderbook.json', import.meta.url);

function fixture(): GraphIR {
  return GraphIRSchema.parse(JSON.parse(readFileSync(fixtureUrl, 'utf8')));
}

const slot = (graph: GraphIR, index: number) => graph.transitions[0]!.inputs[index] as ActorInput;

function withContractPeer(): GraphIR {
  const graph = fixture();
  slot(graph, 1).peer = { kind: 'contract', arguments: [
    { kind: 'literal', value: graph.destinations[0]!.outputKey },
    { kind: 'state', field: 'settlementKey' },
  ] };
  return graph;
}

function rejects(graph: GraphIR, code: string, section: string): void {
  assert.throws(() => lowerGraphToArk(graph), (error: unknown) => {
    assert.ok(error instanceof GraphLoweringError);
    assert.ok(error.issues.some((issue) => issue.code === code && issue.path[0] === section), JSON.stringify(error.issues));
    return true;
  });
}

// Generated source is a covenant, so any change to it must show as a reviewed diff of these files.
// UPDATE_GOLDEN=1 rewrites them.
function golden(name: string, files: Record<string, string>): void {
  const directory = new URL(`../../test/golden/${name}/`, import.meta.url);
  if (process.env.UPDATE_GOLDEN === '1') {
    rmSync(directory, { recursive: true, force: true });
    mkdirSync(directory, { recursive: true });
    for (const [file, source] of Object.entries(files)) writeFileSync(new URL(file, directory), source);
  }
  const reviewed = readdirSync(directory).sort().map((file) => [file, readFileSync(new URL(file, directory), 'utf8').replaceAll('\r\n', '\n')]);
  assert.deepEqual(Object.fromEntries(reviewed), Object.fromEntries(Object.entries(files).sort(([a], [b]) => (a < b ? -1 : 1))));
}

test('the lowered source of the example graph matches its reviewed copy', () => {
  golden('escrow-orderbook', lowerGraphToArk(fixture()).files);
});

test('lowers an atomic escrow and order book fill with identical routing on both inputs', () => {
  const graph = fixture();
  const project = lowerGraphToArk(graph);
  assert.deepEqual(project, lowerGraphToArk(structuredClone(graph)));
  assert.deepEqual(project.entries, ['Escrow.ark', 'FilledEscrow.ark', 'OrderBook.ark']);

  for (const [index, name] of ['Escrow', 'OrderBook'].entries()) {
    const source = project.files[`${name}.ark`]!;
    assert.match(source, /import "\.\/FilledEscrow\.ark";/);
    assert.match(source, /\/\/ Graph transition: atomic-fill/);
    assert.match(source, /require\(tx\.numInputs == 2/);
    assert.match(source, /require\(tx\.numOutputs == 4/);
    assert.match(source, new RegExp(`require\\(this\\.activeInputIndex == ${index}`));
    assert.match(source, /tx\.inputs\[0\]\.value == 1200/);
    assert.match(source, /tx\.inputs\[1\]\.value == 4000/);
    assert.match(source, /tx\.inputs\[0\]\.assets\.lookup\([^)]+\) == 12/);
    assert.match(source, /tx\.inputs\[1\]\.assets\.lookup\([^)]+\) == 9/);
    assert.ok(source.includes(`txid: 0x${'efcdab8967452301'.repeat(4)}, gidx: 0`));
    assert.match(source, /tx\.outputs\[0\]\.script == new FilledEscrow\(settlementKey\)/);
    assert.match(source, /tx\.outputs\[0\]\.value == 4000/);
    assert.match(source, /tx\.outputs\[0\]\.assets\.lookup\([^)]+\) == 9/);
    assert.match(source, /tx\.outputs\[1\]\.value == 1200/);
    assert.match(source, /tx\.outputs\[1\]\.assets\.lookup\([^)]+\) == 12/);
    assert.deepEqual(source.split('\n').map(line => line.trim()).filter(line =>
      /^require\(tx\.outputs\[[23]\]\.(witnessVersion|script|value)/.test(line)), [
      'require(tx.outputs[2].witnessVersion == -1);',
      'require(tx.outputs[2].value == 0);',
      'require(tx.outputs[3].script == ScriptPubKey { program: 0x4e73, version: 1 });',
      'require(tx.outputs[3].value == 0);',
    ]);
    assert.match(source, /79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798/);
    assert.match(source, /tx\.assetGroups\.length == 2/);
  }

  const escrow = project.files['Escrow.ark']!;
  assert.match(escrow, /\/\/ Graph actor: escrow/);
  assert.match(escrow, /checkSig\(makerSig, maker\)/);
  assert.match(escrow, /sha256\(preimage\) == swapDigest/);
  assert.match(escrow, /\/\/ Graph exit: escrow-refund/);
  assert.match(escrow, /tapscript\s*\{\s*require\(older\(operatorExitDelay\)\);\s*require\(checkSig\([^,]+, maker\)\);\s*\}/);

  const order = project.files['OrderBook.ark']!;
  assert.match(order, /checkSig\(takerSig, taker\)/);
  assert.match(order, /tapscript\s*\{\s*require\(older\(seconds\(1024\)\)\);\s*require\(checkSig\([^,]+, taker\)\);\s*\}/);

  const filled = project.files['FilledEscrow.ark']!;
  assert.match(filled, /contract FilledEscrow\(pubkey owner\)/);
  assert.match(filled, /checkSig\([^,]+, owner\)/);
});

test('requires an independent CSV signature exit for each actor', () => {
  const graph = fixture();
  const { exit, ...actorWithoutExit } = graph.actors[0]!;
  const missingExit = { ...graph, actors: [actorWithoutExit, ...graph.actors.slice(1)] };
  assert.equal(GraphIRSchema.safeParse(missingExit).success, false);
  rejects(missingExit as GraphIR, 'invalid-graph', 'actors');

  graph.actors[0]!.exit.key = 'swapDigest';
  rejects(graph, 'unsafe-exit', 'actors');

  const invalidDelay = { ...exit, delay: { kind: 'seconds', seconds: 1 } };
  assert.equal(GraphIRSchema.safeParse({ ...graph, actors: [{ ...graph.actors[0], exit: invalidDelay }] }).success, false);
});

test('rejects excess satoshis and creation of asset units in a transfer', () => {
  const wrongSats = fixture();
  wrongSats.transitions[0]!.outputs[0]!.sats = '3999';
  rejects(wrongSats, 'sats-imbalance', 'transitions');

  const wrongAssetAmount = fixture();
  wrongAssetAmount.transitions[0]!.outputs[0]!.assets[0]!.amount = '10';
  rejects(wrongAssetAmount, 'asset-imbalance', 'transitions');
});

test('rejects absent peer credentials and credentials not allocated to the peer slot', () => {
  const missingPeer = fixture();
  delete slot(missingPeer, 0).peer;
  rejects(missingPeer, 'invalid-peer', 'transitions');

  const wrongPeer = fixture();
  slot(wrongPeer, 0).peer = { kind: 'asset', asset: 'bid-asset' };
  rejects(wrongPeer, 'invalid-peer', 'transitions');
});

test('binds an external input by amount and assets, and asks a lone actor for no peer identity', () => {
  const topUp = fixture();
  topUp.transitions[0]!.inputs.push({ external: 'wallet', sats: '500', assets: [] });
  topUp.transitions[0]!.outputs[1]!.sats = '1700';
  const escrow = lowerGraphToArk(topUp).files['Escrow.ark']!;
  assert.match(escrow, /require\(tx\.numInputs == 3\);/);
  assert.match(escrow, /\/\/ Graph external input: wallet \(input 2\), bound by amount and assets only\n\s+require\(tx\.inputs\[2\]\.value == 500\);\n\s+require\(tx\.inputs\[2\]\.assets\.length == 0\);/);
  assert.doesNotMatch(escrow, /tx\.inputs\[2\]\.script/);

  // The order book leaves the graph: its slot becomes an external input that still carries the bid asset.
  const solo = fixture();
  solo.actors = solo.actors.filter(({ id }) => id !== 'order-book');
  solo.transitions[0]!.inputs[1] = { external: 'maker-wallet', sats: '4000', assets: [{ asset: 'bid-asset', amount: '9' }] };
  delete slot(solo, 0).peer;
  const project = lowerGraphToArk(solo);
  assert.deepEqual(project.entries, ['Escrow.ark', 'FilledEscrow.ark']);
  assert.match(project.files['Escrow.ark']!, /tx\.inputs\[1\]\.assets\.lookup\([^)]+\) == 9/);
  if (arkadec) compile(solo);

  const unowned = fixture();
  unowned.transitions[0]!.inputs = [{ external: 'wallet', sats: '5200', assets: [] }];
  rejects(unowned, 'no-contract-input', 'transitions');

  const repeated = fixture();
  repeated.transitions[0]!.inputs.push({ external: 'escrow', sats: '500', assets: [] });
  repeated.transitions[0]!.outputs[1]!.sats = '1700';
  rejects(repeated, 'duplicate-name', 'transitions');
});

test('constructs an imported contract as a successor and names the file to supply', () => {
  const imported = (change: (target: Extract<GraphIR['transitions'][number]['outputs'][number]['target'], { kind: 'import' }>) => void = () => {}) => {
    const graph = fixture();
    const target = {
      kind: 'import' as const, file: 'vaults/receiver.ark', contract: 'Receiver',
      parameters: [{ name: 'owner', type: 'pubkey' }, { name: 'unlockAt', type: 'int' }],
      arguments: [{ kind: 'state' as const, field: 'settlementKey' }, { kind: 'literal' as const, value: '1800000000' }],
    };
    change(target);
    graph.transitions[0]!.outputs[1]!.target = target;
    return graph;
  };
  const project = lowerGraphToArk(imported());
  assert.deepEqual(project.imports, ['vaults/receiver.ark']);
  for (const name of ['Escrow', 'OrderBook']) {
    assert.match(project.files[`${name}.ark`]!, /import "\.\/vaults\/receiver\.ark";/);
    assert.match(project.files[`${name}.ark`]!, /tx\.outputs\[1\]\.script == new Receiver\(settlementKey, 1800000000\)/);
  }
  assert.doesNotMatch(project.files['FilledEscrow.ark']!, /receiver/);
  if (arkadec) {
    const receiver = `contract Receiver(pubkey owner, int unlockAt) {
  function spend(signature ownerSig) {
    require(checkTime(unlockAt));
    require(checkSig(ownerSig, owner));
  }
  function unilateral(signature ownerSig) tapscript {
    require(older(operatorExitDelay));
    require(checkSig(ownerSig, owner));
  }
}
`;
    const fill = compile(imported(), { 'vaults/receiver.ark': receiver }).get('Escrow')!.functions.find((group) => group.name === 'fill')!;
    assert.ok(fill.arkade!.asm.includes('<CONTRACT:Receiver(<settlementKey>,1800000000)>'), fill.arkade!.asm.join(' '));
  }

  rejects(imported((target) => { target.file = '../receiver.ark'; }), 'invalid-graph', 'transitions');
  rejects(imported((target) => { target.file = 'Escrow.ark'; }), 'invalid-import', 'transitions');
  rejects(imported((target) => { target.contract = 'OrderBook'; }), 'duplicate-name', 'transitions');
  rejects(imported((target) => { target.parameters[1]!.type = 'AssetId'; }), 'invalid-import', 'transitions');
  rejects(imported((target) => { target.arguments.pop(); }), 'invalid-constructor', 'transitions');
  rejects(imported((target) => { target.arguments[0] = { kind: 'literal', value: 'not-a-key' }; }), 'invalid-constructor', 'transitions');
});

// One contract whose paths change supply: a controlled issue, a burn, a reissue, and two issues where one controls the other.
function mintGraph(): GraphIR {
  const slot = (assets: { asset: string; amount: string }[]) => ({
    actor: 'minter', sats: '10000', assets,
    witness: [{ name: 'issuerSig', type: 'signature' }], authorization: { signature: 'issuerSig', key: 'issuer' },
  });
  const kept = (sats: string, assets: { asset: string; amount: string }[]) => ({ target: { kind: 'preserve' as const, actor: 'minter' }, sats, assets });
  const paid = (asset: string, amount: string) => ({ target: { kind: 'destination' as const, id: 'holder' }, sats: '330', assets: [{ asset, amount }] });
  return GraphIRSchema.parse({
    version: 1,
    assets: [{ id: 'ctrl', txid: '0123456789abcdef'.repeat(4), gidx: 0 }, { id: 'old', txid: 'fedcba9876543210'.repeat(4), gidx: 3 }],
    actors: [{
      id: 'minter', name: 'Minter', state: [{ name: 'issuer', type: 'pubkey' }], assetBindings: ['ctrl', 'old'],
      exit: { id: 'minter-exit', key: 'issuer', delay: { kind: 'operator' } },
    }],
    destinations: [{ id: 'holder', outputKey: '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798' }],
    transitions: [
      { id: 'mint', name: 'mint', inputs: [slot([{ asset: 'ctrl', amount: '1' }])],
        outputs: [kept('9670', [{ asset: 'ctrl', amount: '1' }]), paid('token', '1000')], issues: [{ id: 'token', control: 'ctrl' }] },
      { id: 'burn', name: 'burn', inputs: [slot([{ asset: 'old', amount: '1000' }])],
        outputs: [kept('10000', [{ asset: 'old', amount: '600' }])], supply: [{ asset: 'old', kind: 'burn', amount: '400' }] },
      { id: 'reissue', name: 'reissue', inputs: [slot([{ asset: 'ctrl', amount: '1' }])],
        outputs: [kept('9670', [{ asset: 'ctrl', amount: '1' }]), paid('old', '500')], supply: [{ asset: 'old', kind: 'reissue', amount: '500' }] },
      { id: 'pair', name: 'pair', inputs: [slot([])],
        outputs: [kept('9340', []), paid('badge', '1'), paid('series', '21')], issues: [{ id: 'badge' }, { id: 'series', control: 'badge' }] },
    ],
  });
}

test('a path that changes supply fixes both sums, and an issue is a fresh group the spender names', () => {
  const minter = lowerGraphToArk(mintGraph()).files['Minter.ark']!;
  golden('mint', { 'Minter.ark': minter });
  const body = (name: string) => minter.slice(minter.indexOf(`function ${name}(`), minter.indexOf('\n  }', minter.indexOf(`function ${name}(`)));
  assert.match(body('mint'), /function mint\(signature issuerSig, AssetGroup studioIssue0\)/);
  for (const line of ['tx.assetGroups.length == 2', 'tx.outputs[1].assets.lookup(studioIssue0.assetId) == 1000', 'studioIssue0.isFresh',
    'studioIssue0.inputs.length == 0', 'studioIssue0.outputs.length == 1', 'studioIssue0.sumOutputs == 1000']) {
    assert.ok(body('mint').includes(`require(${line});`), line);
  }
  assert.match(body('mint'), /require\(studioIssue0\.controlIs\(AssetId \{ txid: 0x(?:efcdab8967452301){4}, gidx: 0 \}\)\);/);
  assert.match(body('burn'), /studioGroup0\.sumInputs == 1000\);\n\s+require\(studioGroup0\.sumOutputs == 600\);/);
  assert.match(body('reissue'), /studioGroup1\.inputs\.length == 0\);\n\s+require\(studioGroup1\.outputs\.length == 1\);\n\s+require\(studioGroup1\.sumInputs == 0\);\n\s+require\(studioGroup1\.sumOutputs == 500\);/);
  for (const line of ['!studioIssue0.hasControl', 'studioIssue1.controlIs(studioIssue0.assetId)', 'studioIssue1 != studioIssue0', 'tx.assetGroups.length == 2']) {
    assert.ok(body('pair').includes(`require(${line});`), line);
  }
  if (arkadec) {
    const groups = compile(mintGraph()).get('Minter')!.functions;
    assert.deepEqual(groups.find(({ name }) => name === 'pair')!.arkade!.inputs.map(({ type }) => type), ['signature', 'AssetGroup', 'AssetGroup']);
  }

  const changed = (change: (graph: GraphIR) => void) => { const graph = mintGraph(); change(graph); return graph; };
  const edge = (graph: GraphIR, id: string) => graph.transitions.find((transition) => transition.id === id)!;
  rejects(changed((graph) => { delete edge(graph, 'burn').supply; }), 'asset-imbalance', 'transitions');
  rejects(changed((graph) => { edge(graph, 'reissue').supply![0]!.amount = '499'; }), 'asset-imbalance', 'transitions');
  rejects(changed((graph) => { edge(graph, 'burn').supply!.push({ asset: 'old', kind: 'reissue', amount: '1' }); }), 'invalid-supply', 'transitions');
  rejects(changed((graph) => { edge(graph, 'mint').outputs.pop(); edge(graph, 'mint').outputs[0]!.sats = '10000'; }), 'invalid-supply', 'transitions');
  rejects(changed((graph) => { edge(graph, 'mint').issues![0]!.id = 'old'; edge(graph, 'mint').outputs[1]!.assets[0]!.asset = 'old'; }), 'duplicate-name', 'transitions');
  rejects(changed((graph) => { edge(graph, 'mint').issues![0]!.control = 'nobody'; }), 'unknown-asset', 'transitions');
  rejects(changed((graph) => { edge(graph, 'pair').issues![0]!.control = 'badge'; }), 'unknown-asset', 'transitions');
  rejects(changed((graph) => { edge(graph, 'mint').inputs[0]!.assets.push({ asset: 'token', amount: '1' }); }), 'unbound-asset', 'transitions');
  // An issued asset the contract keeps could never be spent by one of its paths, and two issues cannot control each other.
  rejects(changed((graph) => { edge(graph, 'mint').outputs[0]!.assets.push({ asset: 'token', amount: '5' }); }), 'unbound-asset', 'transitions');
  rejects(changed((graph) => { edge(graph, 'pair').issues![0]!.control = 'series'; }), 'cyclic-control', 'transitions');
});

function renewable(): GraphIR {
  return GraphIRSchema.parse({
    version: 1, assets: [], destinations: [], transitions: [],
    actors: [{
      id: 'keeper', name: 'Keeper', state: [{ name: 'owner', type: 'pubkey' }], assetBindings: [],
      exit: { id: 'keeper-exit', key: 'owner', delay: { kind: 'operator' } }, renewal: { window: 7200, maxFee: '100' },
    }],
  });
}

test('an actor that opts in gets an unsigned renewal path with a fee bound', () => {
  const keeper = lowerGraphToArk(renewable()).files['Keeper.ark']!;
  golden('renewable', { 'Keeper.ark': keeper });
  for (const line of ['require(checkTime(this.expiry - 7200));', 'require(tx.proof.field("type") == "register");', 'require(tx.proof.field("onchain_output_indexes") == "[]");',
    'require(this.tunnel(this.activeInputIndex - 1, {script: true, value: false, assets: true}));', 'require(tx.outputs[this.activeInputIndex - 1].value + 100 >= tx.input.current.value);']) {
    assert.ok(keeper.includes(line), line);
  }
  assert.doesNotMatch(lowerGraphToArk(fixture()).files['Escrow.ark']!, /function renew\(/);
  if (arkadec) assert.deepEqual(compile(renewable()).get('Keeper')!.functions.map(({ name }) => name), ['renew', 'unilateralExit']);

  const named = renewable();
  named.destinations.push({ id: 'holder', outputKey: '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798' });
  named.transitions.push({
    id: 'clash', name: 'renew', outputs: [{ target: { kind: 'destination', id: 'holder' }, sats: '1000', assets: [] }],
    inputs: [{ actor: 'keeper', sats: '1000', assets: [], witness: [{ name: 'ownerSig', type: 'signature' }], authorization: { signature: 'ownerSig', key: 'owner' } }],
  });
  rejects(named, 'duplicate-name', 'transitions');
  const closed = renewable();
  closed.actors[0]!.renewal!.window = 0;
  rejects(closed, 'invalid-graph', 'actors');
});

// One contract held in an onchain output: it pays part of an asset out, keeps the rest and leaves a miner fee.
function onchainGraph(): GraphIR {
  return GraphIRSchema.parse({
    version: 1,
    assets: [{ id: 'token', txid: 'fedcba9876543210'.repeat(4), gidx: 3 }],
    actors: [{
      id: 'vault', name: 'OnchainVault', state: [{ name: 'owner', type: 'pubkey' }], assetBindings: ['token'],
      exit: { id: 'vault-exit', key: 'owner', delay: { kind: 'operator' } },
    }],
    destinations: [{ id: 'payee', outputKey: '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798' }],
    transitions: [{
      id: 'pay', name: 'pay', onchain: true,
      inputs: [{
        actor: 'vault', sats: '10000', assets: [{ asset: 'token', amount: '1000' }],
        witness: [{ name: 'ownerSig', type: 'signature' }], authorization: { signature: 'ownerSig', key: 'owner' },
      }],
      outputs: [
        { target: { kind: 'preserve', actor: 'vault' }, sats: '9170', assets: [{ asset: 'token', amount: '600' }] },
        { target: { kind: 'destination', id: 'payee' }, sats: '330', assets: [{ asset: 'token', amount: '400' }] },
      ],
    }],
  });
}

test('an onchain transition checks the extension output and no anchor, and leaves the fee its amounts fix', () => {
  const vault = lowerGraphToArk(onchainGraph()).files['OnchainVault.ark']!;
  golden('onchain', { 'OnchainVault.ark': vault });
  for (const line of ['tx.numOutputs == 3', 'tx.outputs[2].witnessVersion == -1', 'tx.outputs[2].value == 0', 'tx.outputs[2].assets.length == 0']) {
    assert.ok(vault.includes(`require(${line});`), line);
  }
  assert.doesNotMatch(vault, /4e73|tx\.outputs\[3\]/);
  assert.match(vault, /miner fee of 500 sats/);
  if (arkadec) assert.ok(compile(onchainGraph()).get('OnchainVault')!.functions.some(({ name }) => name === 'pay'));

  const changed = (change: (edge: GraphIR['transitions'][number]) => void) => { const graph = onchainGraph(); change(graph.transitions[0]!); return graph; };
  // Offchain nothing pays a miner, so the same amounts must balance there.
  rejects(changed((edge) => { delete edge.onchain; }), 'sats-imbalance', 'transitions');
  rejects(changed((edge) => { edge.outputs[0]!.sats = '9671'; }), 'sats-imbalance', 'transitions');
});

test('rejects actor templates whose peer checks create a circular instantiation', () => {
  const graph = withContractPeer();
  const escrow = slot(graph, 0);
  const publicKey = graph.destinations[0]!.outputKey;
  escrow.peer = { kind: 'contract', arguments: [
    { kind: 'literal', value: publicKey },
    { kind: 'state', field: 'settlementKey' },
    { kind: 'literal', value: '11'.repeat(32) },
  ] };
  rejects(graph, 'cyclic-contracts', 'transitions');
});

test('pins an acyclic peer to the full script of its constructor', () => {
  const project = lowerGraphToArk(withContractPeer());
  const escrow = project.files['Escrow.ark']!;
  assert.match(escrow, /import "\.\/OrderBook\.ark";/);
  assert.match(escrow, /tx\.inputs\[1\]\.script == new OrderBook\(0x[0-9a-f]{64}, settlementKey\)/);
  assert.doesNotMatch(project.files['OrderBook.ark']!, /new Escrow\(/);
});

test('rejects a displayed state field that does not affect the output key', () => {
  const graph = fixture();
  graph.actors[0]!.state.push({ name: 'unusedSequence', type: 'int' });
  rejects(graph, 'uncommitted-state', 'actors');
});

test('bounds the expanded width of nested types and reports cycles', () => {
  const graph = fixture();
  const outer = { name: 'Outer', fields: [{ name: 'items', type: 'Inner[500]' }] };
  graph.structs = [{ name: 'Inner', fields: [{ name: 'values', type: 'int[2]' }] }, outer];
  assert.doesNotThrow(() => lowerGraphToArk(graph));
  outer.fields[0].type = 'Inner[501]';
  rejects(graph, 'invalid-type', 'structs');
  outer.fields[0].type = 'Outer';
  rejects(graph, 'cyclic-types', 'structs');
});

test('preserves a funded actor on a BTC-only path without rebuilding its own address', () => {
  const graph: GraphIR = {
    version: 1,
    assets: [],
    actors: [{
      id: 'vault', name: 'Vault', state: [{ name: 'owner', type: 'pubkey' }], assetBindings: [],
      exit: { id: 'vault-exit', key: 'owner', delay: { kind: 'operator' } },
    }],
    destinations: [],
    transitions: [{
      id: 'continue-vault', name: 'carry',
      inputs: [{
        actor: 'vault', sats: '330', assets: [], witness: [{ name: 'ownerSig', type: 'signature' }],
        authorization: { signature: 'ownerSig', key: 'owner' },
      }],
      outputs: [{ target: { kind: 'preserve', actor: 'vault' }, sats: '330', assets: [] }],
    }],
  };
  const source = lowerGraphToArk(graph).files['Vault.ark']!;
  assert.match(source, /tx\.numOutputs == 3/);
  assert.match(source, /tx\.outputs\[0\]\.script == tx\.(?:input\.current|inputs\[0\])\.script/);
  assert.match(source, /!tx\.packet\.has\(0\)/);
  assert.doesNotMatch(source, /new Vault\(|\.assets\.length|\.assetGroups/);
});

type Artifact = {
  contractName: string;
  codeHash: string;
  contracts?: Record<string, string>;
  functions: {
    name: string;
    arkade?: { asm: string[]; inputs: { name: string; type: string }[] };
    leaves: { asm: string[]; witness: { name: string; type: string; injected?: boolean }[] }[];
  }[];
};

const arkadec = process.env.ARKADEC_BIN;

function compile(graph: GraphIR, supplied: Record<string, string> = {}): Map<string, Artifact> {
  const project = lowerGraphToArk(graph);
  const directory = mkdtempSync(join(tmpdir(), 'arkade-studio-test-'));
  try {
    for (const [name, source] of Object.entries({ ...supplied, ...project.files })) {
      mkdirSync(dirname(join(directory, name)), { recursive: true });
      writeFileSync(join(directory, name), source);
    }
    const artifacts = new Map<string, Artifact>();
    for (const entry of project.entries) {
      const output = join(directory, `${entry}.json`);
      execFileSync(resolve(arkadec!), [join(directory, entry), '-o', output], { timeout: 15_000 });
      const artifact = JSON.parse(readFileSync(output, 'utf8')) as Artifact;
      assert.equal(artifact.contractName, entry.slice(0, -4));
      artifacts.set(artifact.contractName, artifact);
    }
    return artifacts;
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

test('arkadec compiles every generated entry and isolates Bitcoin-enforced exits', { skip: !arkadec }, () => {
  const artifacts = compile(fixture());
  for (const artifact of artifacts.values()) {
    const [exit] = artifact.functions.filter((group) => !group.arkade);
    assert.ok(exit);
    assert.equal(exit.leaves.length, 1);
    const [leaf] = exit.leaves;
    assert.ok(leaf!.asm.includes('OP_CHECKSEQUENCEVERIFY'));
    assert.ok(leaf!.asm.some((opcode) => opcode.startsWith('OP_CHECKSIG')));
    assert.ok(leaf!.asm.every((opcode) => !opcode.startsWith('OP_INSPECT')));
    assert.deepEqual(leaf!.witness.map(({ type, injected }) => [type, injected]), [['signature', undefined]]);
  }

  for (const [name, witnessNames] of [
    ['Escrow', ['makerSig', 'preimage']],
    ['OrderBook', ['takerSig']],
  ] as const) {
    const artifact = artifacts.get(name)!;
    assert.equal(artifact.contracts?.FilledEscrow, artifacts.get('FilledEscrow')!.codeHash);
    const fill = artifact.functions.find((group) => group.name === 'fill');
    assert.ok(fill?.arkade);
    assert.deepEqual(fill.arkade.inputs.map(({ name: witness }) => witness), witnessNames);
    assert.ok(fill.leaves.some((leaf) => leaf.witness.some(({ injected }) => injected)));
    for (const opcode of [
      'OP_INSPECTNUMINPUTS', 'OP_INSPECTNUMOUTPUTS', 'OP_PUSHCURRENTINPUTINDEX', 'OP_INSPECTINPUTVALUE',
      'OP_INSPECTOUTPUTVALUE', 'OP_INSPECTOUTPUTSCRIPTPUBKEY', 'OP_INSPECTNUMASSETGROUPS',
      'OP_INSPECTINASSETLOOKUP', 'OP_INSPECTOUTASSETLOOKUP',
    ]) {
      assert.ok(fill.arkade.asm.includes(opcode), `${name} is missing ${opcode}`);
    }
  }
});

test('arkadec binds the exact peer template to the emitted artifact', { skip: !arkadec }, () => {
  const artifacts = compile(withContractPeer());
  const escrow = artifacts.get('Escrow')!;
  assert.equal(escrow.contracts?.OrderBook, artifacts.get('OrderBook')!.codeHash);
  const fill = escrow.functions.find((group) => group.name === 'fill');
  assert.ok(fill?.arkade?.asm.includes('OP_INSPECTINPUTSCRIPTPUBKEY'));
});

test('arkadec preserves composite state and commits a changed successor timestamp', { skip: !arkadec }, () => {
  const state = [
    { name: 'owner', type: 'pubkey' },
    { name: 'policy', type: 'VaultPolicy' },
    { name: 'unlockAt', type: 'int' },
  ];
  const graph: GraphIR = {
    version: 1,
    structs: [{ name: 'VaultPolicy', fields: [
      { name: 'limits', type: 'int[2]' },
      { name: 'active', type: 'bool' },
    ] }],
    assets: [],
    actors: [
      { id: 'staged', name: 'StagedVault', state, assetBindings: [],
        exit: { id: 'leave-staged', key: 'owner', delay: { kind: 'operator' } } },
      { id: 'active', name: 'ActiveVault', state, assetBindings: [],
        exit: { id: 'leave-active', key: 'owner', delay: { kind: 'operator' } } },
    ],
    destinations: fixture().destinations,
    transitions: [
      {
        id: 'advance-vault', name: 'advance', notBefore: { kind: 'state', field: 'unlockAt' },
        inputs: [{
          actor: 'staged', sats: '330', assets: [], witness: [{ name: 'ownerSig', type: 'signature' }],
          authorization: { signature: 'ownerSig', key: 'owner' },
        }],
        outputs: [{ sats: '330', assets: [], target: { kind: 'actor', id: 'active', arguments: [
          { kind: 'state', field: 'owner' },
          { kind: 'state', field: 'policy' },
          { kind: 'literal', value: '1800000000' },
        ] } }],
      },
      {
        id: 'redeem-vault', name: 'redeem', notBefore: { kind: 'state', field: 'unlockAt' },
        inputs: [{
          actor: 'active', sats: '330', assets: [], witness: [
            { name: 'ownerSig', type: 'signature' },
            { name: 'expectedPolicy', type: 'VaultPolicy' },
          ],
          authorization: { signature: 'ownerSig', key: 'owner' },
          equals: [{ witness: 'expectedPolicy', state: 'policy' }],
        }],
        outputs: [{ sats: '330', assets: [], target: { kind: 'destination', id: 'taker-payout' } }],
      },
    ],
  };

  const source = lowerGraphToArk(graph);
  assert.match(source.files['Types.ark']!, /struct VaultPolicy \{\s+int\[2\] limits;\s+bool active;/);
  assert.match(source.files['StagedVault.ark']!, /new ActiveVault\(owner, policy, 1800000000\)/);
  const artifacts = compile(graph);
  const staged = artifacts.get('StagedVault')!;
  const active = artifacts.get('ActiveVault')!;
  assert.equal(staged.contracts?.ActiveVault, active.codeHash);
  const advance = staged.functions.find((group) => group.name === 'advance')?.arkade;
  const redeem = active.functions.find((group) => group.name === 'redeem')?.arkade;
  assert.ok(advance?.asm.some((op) => op.startsWith('<CONTRACT:ActiveVault(') &&
    op.includes('<policy.limits.0>,<policy.limits.1>,<policy.active>') && op.endsWith(',1800000000)>')));
  assert.ok(redeem);
  assert.ok(redeem.asm.includes('<unlockAt>'));
  assert.ok(redeem.asm.includes('OP_CHECKTIME'));
  assert.deepEqual(redeem.inputs.map(({ type }) => type), ['signature', 'VaultPolicy']);
});
