import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { GraphIRSchema, GraphLoweringError, lowerGraphToArk, type GraphIR } from '../src/index.js';

const fixtureUrl = new URL('../../examples/escrow-orderbook.json', import.meta.url);

function fixture(): GraphIR {
  return GraphIRSchema.parse(JSON.parse(readFileSync(fixtureUrl, 'utf8')));
}

function withContractPeer(): GraphIR {
  const graph = fixture();
  graph.transitions[0]!.inputs[1]!.peer = { kind: 'contract', arguments: [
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
  delete missingPeer.transitions[0]!.inputs[0]!.peer;
  rejects(missingPeer, 'invalid-peer', 'transitions');

  const wrongPeer = fixture();
  wrongPeer.transitions[0]!.inputs[0]!.peer = { kind: 'asset', asset: 'bid-asset' };
  rejects(wrongPeer, 'invalid-peer', 'transitions');
});

test('rejects actor templates whose peer checks create a circular instantiation', () => {
  const graph = withContractPeer();
  const escrow = graph.transitions[0]!.inputs[0]!;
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

function compile(graph: GraphIR): Map<string, Artifact> {
  const project = lowerGraphToArk(graph);
  const directory = mkdtempSync(join(tmpdir(), 'arkade-studio-test-'));
  try {
    for (const [name, source] of Object.entries(project.files)) {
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
