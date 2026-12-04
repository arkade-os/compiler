// Run after ./playground/build.sh, which builds ../npm/dist, with node playground/imports.test.mjs.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { deflateRawSync } from 'node:zlib';
import * as contracts from './contracts.js';
import { builtinDocs, compile, check, completionsAt, symbolAt, version } from '../npm/dist/node/index.js';

const storage = new Map();
const context = vm.createContext({
    contracts,
    document: { addEventListener() {} },
    localStorage: { getItem: key => storage.get(key) ?? null, setItem: (key, value) => storage.set(key, value) },
    location: { hash: '' },
    Blob, CompressionStream, DecompressionStream, TextEncoder, TextDecoder, btoa, atob,
    console: { warn() {}, error() {} },
});
const artifactOf = async input => (await compile(input)).artifact;
// A library is a playground file, and check accepts it. It is not a compile entry.
const artifactOrLibrary = async input => {
    const compiled = await compile(input);
    if (compiled.artifact !== null) return compiled.artifact;
    assert.equal(compiled.diagnostics.length, 1);
    assert.match(compiled.diagnostics[0].message, /not a library/);
    assert.deepEqual(await check(input), []);
    return null;
};
const source = fs.readFileSync(new URL('./main.js', import.meta.url), 'utf8');
vm.runInContext(source.replace(/^import .*;$/gm, ''), context);

// Keyed nodes with 50 or more inner lines fold; smaller ones, array items and the root stay open.
context.text = JSON.stringify({ name: 'x', asm: Array(50).fill('OP_1'), small: Array(49).fill(1), items: [{ asm: Array(50).fill('OP_2') }] }, null, 2);
assert.deepEqual([...vm.runInContext('largeNodes(text)', context)], [2, 107, 105]);

const warningSource = 'contract HasWarnings(int value) { function spend() { require(true); } }';
const detailed = await compile({ entry: 'main.ark', files: { 'main.ark': warningSource } }, { optimize: false });
const warningArtifact = detailed.artifact;
const warningDiagnostics = detailed.diagnostics.filter(d => d.severity === 'warning');
assert.deepEqual(warningDiagnostics.map(d => d.code), ['unused-parameter', 'unsigned-spend-path']);
assert(!Object.hasOwn(detailed, 'warnings'));
assert(!Object.hasOwn(warningArtifact, 'warnings'));
assert.equal(warningArtifact.compiler.options.optimize, false);
assert.equal(warningArtifact.formatVersion, 1);
assert.match(warningArtifact.fingerprint, /^sha256:[0-9a-f]{64}$/);

const selections = vm.runInContext(`[
    ...Object.entries(projects).flatMap(([id, project]) => Object.keys(project.files).map(file => [id, file])),
    ...Object.keys(examples).map(id => [null, id]),
]`, context);
for (const [project, file] of selections) {
    context.selection = [project, file];
    const input = vm.runInContext(`
        [currentProject, currentFile] = selection;
        editor = { getValue: () => currentProject ? projects[currentProject].files[currentFile] : examples[currentFile].code };
        compilationSources();
    `, context);
    const output = await artifactOrLibrary(input);
    if (output === null) continue;
    const bundle = output.source;
    const rebuilt = await artifactOf(bundle);
    rebuilt.updatedAt = output.updatedAt;
    assert.deepEqual(rebuilt, output);
}

vm.runInContext('delete examples.single_sig; delete examplePaths.single_sig;', context);
for (const [project, file] of selections.filter(([, file]) => file !== 'single_sig')) {
    context.selection = [project, file];
    const input = vm.runInContext(`
        [currentProject, currentFile] = selection;
        editor = { getValue: () => currentProject ? projects[currentProject].files[currentFile] : examples[currentFile].code };
        compilationSources();
    `, context);
    const artifact = await artifactOrLibrary(input);
    if (artifact !== null) assert.equal(typeof artifact.contractName, 'string');
}

context.bundle = {
    entry: 'vault/main.ark',
    files: {
        'vault/main.ark': 'import "../shared/fees.ark"; contract Vault() { function spend() { require(Fees.value() == 7); } }',
        'shared/fees.ark': 'library Fees { const int VALUE = 7; function value() int { return hidden(); } private function hidden() int { return VALUE; } }',
    },
};
await vm.runInContext(`
    compressCode(JSON.stringify(bundle)).then(encoded => { location.hash = '#project=' + encoded; });
`, context);
const shared = await vm.runInContext('loadFromUrl()', context);
assert.deepEqual(JSON.parse(JSON.stringify(shared)), context.bundle);
context.shared = shared;
const sharedInput = vm.runInContext(`
    projects.shared = { name: 'Shared', files: shared.files };
    currentProject = 'shared';
    currentFile = shared.entry;
    editor = { getValue: () => projects.shared.files[currentFile] };
    compilationSources();
`, context);
assert.equal((await artifactOf(sharedInput)).contractName, 'Vault');

// Compilation reads edits in dependencies, including files that are not selected.
vm.runInContext(`projects.shared.files['shared/fees.ark'] = projects.shared.files['shared/fees.ark'].replace('VALUE = 7', 'VALUE = 8');`, context);
const edited = vm.runInContext('compilationSources()', context);
assert.match((await artifactOf(edited)).source.files['shared/shared/fees.ark'], /VALUE = 8/);

context.bundle = { entry: '<img>.ark', files: { '<img>.ark': 'contract Invalid() {}' } };
await vm.runInContext(`compressCode(JSON.stringify(bundle)).then(encoded => { location.hash = '#project=' + encoded; });`, context);
assert.equal(await vm.runInContext('loadFromUrl()', context), null);
const encodedLimit = vm.runInContext('MAX_SHARED_ENCODED_CHARS', context);
const decodedLimit = vm.runInContext('MAX_SHARED_DECODED_BYTES', context);
context.encoded = 'A'.repeat(encodedLimit + 1);
await assert.rejects(vm.runInContext('decompressCode(encoded)', context), /Encoded share link exceeds/);
for (const size of [decodedLimit, decodedLimit + 1]) {
    context.encoded = deflateRawSync(Buffer.alloc(size, 'a')).toString('base64url');
    const decoded = vm.runInContext('decompressCode(encoded)', context);
    if (size === decodedLimit) assert.equal((await decoded).length, size);
    else await assert.rejects(decoded, /Shared source exceeds/);
}
context.encoded = 'AA';
await assert.rejects(vm.runInContext('decompressCode(encoded)', context));
for (const prefix of ['#code=', '#project=']) {
    context.location.hash = prefix + deflateRawSync(Buffer.alloc(decodedLimit + 1, 'a')).toString('base64url');
    assert.equal(await vm.runInContext('loadFromUrl()', context), null);
}
await assert.rejects(vm.runInContext("compressCode('a'.repeat(MAX_SHARED_DECODED_BYTES + 1))", context), /Shared source exceeds/);

const sharedFolderCount = () => vm.runInContext(
    `Object.keys(projects).filter(id => id === 'shared' || id.startsWith('shared_')).length`,
    context);
const foldersBefore = sharedFolderCount();
vm.runInContext(`
    examples.single_sig = { name: 'SingleSig', code: contracts.single_sig };
    examplePaths.single_sig = 'single_sig/single_sig.ark';
`, context);

context.bundle = { entry: 'single_sig/single_sig.ark', files: { 'single_sig/single_sig.ark': contracts.single_sig } };
let opened = vm.runInContext('resolveSharedBundle(bundle)', context);
assert.equal(opened.example, 'single_sig');
assert.equal(opened.created, undefined);
opened = vm.runInContext('resolveSharedBundle(bundle)', context);
assert.equal(opened.example, 'single_sig');
assert.equal(sharedFolderCount(), foldersBefore);

context.bundle = {
    entry: 'shared/single_sig/single_sig.ark',
    files: { 'shared/single_sig/single_sig.ark': contracts.single_sig },
};
opened = vm.runInContext('resolveSharedBundle(bundle)', context);
assert.equal(opened.example, 'single_sig');
assert.equal(vm.runInContext('canonicalShareBundle(bundle).entry', context), 'single_sig/single_sig.ark');
assert.equal(sharedFolderCount(), foldersBefore);

context.bundle = {
    entry: 'single_sig/single_sig.ark',
    files: { 'single_sig/single_sig.ark': `${contracts.single_sig}\n// edited\n` },
};
const imported = vm.runInContext('resolveSharedBundle(bundle)', context);
assert.equal(imported.created, true);
assert.equal(sharedFolderCount(), foldersBefore + 1);
const reopened = vm.runInContext('resolveSharedBundle(bundle)', context);
assert.equal(reopened.project, imported.project);
assert.equal(reopened.file, imported.file);
assert.equal(reopened.created, undefined);
assert.equal(sharedFolderCount(), foldersBefore + 1);

context.selection = [imported.project, imported.file];
const resharedInput = vm.runInContext(`
    [currentProject, currentFile] = selection;
    editor = { getValue: () => projects[currentProject].files[currentFile] };
    compilationSources();
`, context);
context.bundle = (await artifactOf(resharedInput)).source;
assert.equal(context.bundle.entry, `${imported.project}/single_sig/single_sig.ark`);
assert.equal(vm.runInContext('canonicalShareBundle(bundle).entry', context), 'single_sig/single_sig.ark');
const fromReshare = vm.runInContext('resolveSharedBundle(bundle)', context);
assert.equal(fromReshare.project, imported.project);
assert.equal(fromReshare.created, undefined);
assert.equal(sharedFolderCount(), foldersBefore + 1);

const nestedAgain = {
    entry: `${imported.project}/single_sig/single_sig.ark`,
    files: { [`${imported.project}/single_sig/single_sig.ark`]: `${contracts.single_sig}\n// edited\n` },
};
context.bundle = {
    entry: `shared_9/${nestedAgain.entry}`,
    files: { [`shared_9/${nestedAgain.entry}`]: nestedAgain.files[nestedAgain.entry] },
};
const unwrappedTwice = vm.runInContext('resolveSharedBundle(bundle)', context);
assert.equal(unwrappedTwice.project, imported.project);
assert.equal(sharedFolderCount(), foldersBefore + 1);

context.bundle = vm.runInContext(`({ entry: 'vault/main.ark', files: { ...projects.shared.files } })`, context);
assert.equal(vm.runInContext('canonicalShareBundle(bundle).entry', context), 'vault/main.ark');
assert.equal(vm.runInContext("'shared/fees.ark' in canonicalShareBundle(bundle).files", context), true);
const vaultAgain = vm.runInContext('resolveSharedBundle(bundle)', context);
assert.equal(vaultAgain.project, 'shared');
assert.equal(vaultAgain.file, 'vault/main.ark');
assert.equal(sharedFolderCount(), foldersBefore + 1);

const elements = Object.fromEntries(['errors-output', 'error-count', 'compile-status', 'compile-btn', 'compiler-version', 'footer-version', 'compiler-select'].map(id => {
    const classes = new Set();
    return [id, {
        textContent: '',
        innerHTML: '',
        dataset: {},
        classList: {
            add: (...names) => names.forEach(name => classes.add(name)),
            remove: (...names) => names.forEach(name => classes.delete(name)),
            toggle: (name, on) => (on ? classes.add(name) : classes.delete(name)),
            contains: name => classes.has(name),
        },
    }];
}));
elements['optimize-toggle'] = { checked: false };
context.document.getElementById = id => elements[id];
context.document.querySelectorAll = () => [];
context.warningSource = warningSource;
context.renderedArtifact = null;
const originalCompilationSources = vm.runInContext('compilationSources', context);
const displayAsm = vm.runInContext('displayAsm', context);
// Only master and exact versions name a compiler, and a version stays in the package's path.
for (const value of ['master', '0.1.0', '0.1.0-rc.1', '10.2.3-beta.1']) assert.equal(context.compilerChoice(value), value);
for (const value of [null, '', 'latest', 'Master', '0.1', '0.1.0-', '0.1.0-a..b', '../../x', '0.1.0/../../x', '0.1.0@1.0.0', '0.1.0?x', '0.1.0#x', '0.1.0%2F..', '0.1.0\n']) {
    assert.equal(context.compilerChoice(value), null);
}
assert.equal(context.compilerUrl('master'), './pkg/browser/index.js');
assert.equal(context.compilerUrl('0.1.0-rc.1'), 'https://cdn.jsdelivr.net/npm/@arkade-os/compiler@0.1.0-rc.1/dist/browser/index.js');
// The bundled build is named for where the page is served; `master` marks production, whose default is the latest release.
const bundledAt = (hostname, pathname) => context.bundledBuild({ hostname, pathname });
assert.equal(bundledAt('arkade.run', '/'), 'master');
assert.equal(bundledAt('feat-swap.arkade.run', '/'), 'feat-swap');
assert.equal(bundledAt('master.arkade.run', '/'), 'preview');
assert.equal(bundledAt('master-compiler.account.workers.dev', '/'), 'preview');
assert.equal(bundledAt('abc123-feat-swap.arkade.run', '/'), 'abc123-feat-swap');
assert.equal(bundledAt('a.b.arkade.run', '/'), 'local');
assert.equal(bundledAt('arkade-os.github.io', '/compiler/'), 'master');
assert.equal(bundledAt('compiler.account.workers.dev', '/'), 'master');
assert.equal(bundledAt('feat-swap-compiler.account.workers.dev', '/'), 'feat-swap');
assert.equal(bundledAt('abc123-compiler.account.workers.dev', '/index.html'), 'abc123');
assert.equal(bundledAt('localhost', '/'), 'local');
assert.equal(bundledAt('127.0.0.1', '/'), 'local');
assert.equal(bundledAt('other.workers.dev', '/'), 'local');
context.URLSearchParams = URLSearchParams;
context.Option = class { constructor(text, value) { Object.assign(this, { text, value }); } };
elements['compiler-select'].replaceChildren = () => {};
context.window = { arkadeUseDocs: docs => { context.usedDocs = docs; } };
context.monaco = { languages: { setMonarchTokensProvider() {} } };
context.lint = () => {};
// Every deployment starts on the compiler built with the page. A requested compiler is never
// replaced, and the bundled build and the latest release then start in the background.
const working = { builtinDocs, compile, check, completionsAt, symbolAt, version };
const compilersStarted = [];
const started = async (hostname, search, failing = []) => {
    context.location = { hostname, pathname: '/compiler/', search, hash: '' };
    compilersStarted.length = 0;
    context.importCompiler = async choice => {
        compilersStarted.push(choice);
        if (failing.includes(choice)) throw new Error(`${choice} failed`);
        return working;
    };
    vm.runInContext('compilerName = null', context);
    await context.loadCompiler();
    await new Promise(resolve => setImmediate(resolve));
    return vm.runInContext('compilerName', context);
};
context.compilerReleases = async () => ({ latest: '0.1.0', stable: ['0.1.0'] });
assert.equal(await started('arkade-os.github.io', ''), 'master');
assert.equal(await started('arkade.run', ''), 'master');
assert.deepEqual(compilersStarted, ['master', 'master', '0.1.0']);
assert.equal(await started('feat-swap.arkade.run', ''), 'master');
assert.equal(await started('master.arkade.run', ''), 'master');
assert.deepEqual(compilersStarted, ['master', 'master', '0.1.0']);
assert.equal(await started('arkade-os.github.io', '', ['0.1.0']), 'master');
assert.equal(await started('localhost', ''), 'master');
assert.deepEqual(compilersStarted, ['master', 'master', '0.1.0']);
assert.equal(await started('arkade-os.github.io', '?compiler=0.1.0-rc.1'), '0.1.0-rc.1');
assert.deepEqual(compilersStarted, ['0.1.0-rc.1', 'master', '0.1.0']);
await assert.rejects(started('arkade-os.github.io', '?compiler=9.9.9', ['9.9.9']), /9\.9\.9 failed/);
context.compilerReleases = async () => ({ latest: null, stable: [] });
assert.equal(await started('arkade-os.github.io', ''), 'master');
// A later request stays active when an earlier one finishes after it.
let finishSlow;
context.importCompiler = async choice => {
    if (choice === '0.1.0') await new Promise(resolve => { finishSlow = resolve; });
    return working;
};
const slow = vm.runInContext("useCompiler('0.1.0', ++compilerRequest)", context);
assert.equal(await vm.runInContext("useCompiler('master', ++compilerRequest)", context), true);
finishSlow();
assert.equal(await slow, false);
assert.equal(vm.runInContext('compilerName', context), 'master');

// A compiler that fails to start is shown, and the next call starts it again, builtin docs included.
vm.runInContext('compiler = null; compilerName = null; wasmReady = false', context);
context.location = { hostname: 'localhost', pathname: '/', search: '?compiler=0.1.0', hash: '' };
const compilerModule = { builtinDocs, compile, check, completionsAt, symbolAt, version: async () => { throw new Error('Transient WASM failure'); } };
context.importCompiler = async () => compilerModule;
await vm.runInContext('initCompiler()', context);
assert.match(elements['errors-output'].textContent, /Transient WASM failure/);
compilerModule.version = version;
await vm.runInContext(`
    editor = { getValue: () => warningSource };
    compilationSources = () => ({ entry: 'main.ark', files: { 'main.ark': warningSource } });
    displayJson = artifact => { renderedArtifact = artifact; };
    displayAsm = () => {};
    markCompiled = () => {};
    doCompile();
`, context);
assert.equal(context.renderedArtifact.fingerprint, warningArtifact.fingerprint);
assert.deepEqual(context.usedDocs, await builtinDocs());
assert.equal(elements['compiler-version'].textContent, `v${await version()}`);
for (const warning of warningDiagnostics) {
    assert.ok(elements['errors-output'].innerHTML.includes('class="diagnostic warning"'));
    assert.ok(elements['errors-output'].innerHTML.includes(warning.message), warning.message);
}
assert(elements['error-count'].classList.contains('warning'));
assert.equal(elements['error-count'].textContent, String(warningDiagnostics.length));
assert.equal(elements['compile-status'].className, 'compile-status warning');
context.warningSource = 'contract Clean(pubkey k) { function spend(signature s) { require(checkSig(s, k)); } }';
await vm.runInContext('doCompile()', context);
assert.equal(elements['errors-output'].innerHTML, '');
assert(!elements['error-count'].classList.contains('visible'));
assert.equal(elements['compile-status'].className, 'compile-status success');

// Every error is reported with its position, columns in UTF-16 units; nothing is thrown.
const failingSource = 'contract Failing() {\n    function spend(int x) { require("é" == x); require(y == 1); }\n}';
const failed = await compile({ entry: 'main.ark', files: { './main.ark': failingSource } });
assert.equal(failed.artifact, null);
const errors = failed.diagnostics.filter(d => d.severity === 'error');
assert(errors.length >= 2);
for (const error of errors) {
    assert.equal(error.file, 'main.ark');
    assert.equal(error.start.line, 2);
}
const undefinedName = errors.find(d => d.message.includes("'y'"));
assert.equal(undefinedName.start.column, failingSource.split('\n')[1].indexOf('y == 1') + 1);
// Diagnosing while typing reports what compiling does, except that a library is not an error.
assert.deepEqual(await check({ entry: 'main.ark', files: { './main.ark': failingSource } }), failed.diagnostics);
const library = { entry: 'fees.ark', files: { 'fees.ark': 'library Fees { function fee(int a) int { return a + 1; } }' } };
assert.deepEqual(await check(library), []);
assert.match((await compile(library)).diagnostics[0].message, /not a library/);
context.warningSource = failingSource;
context.selected = null;
await vm.runInContext(`
    editor = { getValue: () => warningSource, revealLineInCenter() {}, setSelection: range => { selected = range; } };
    doCompile();
`, context);
assert.equal(context.selected.startColumn, errors[0].start.column);
assert.equal(elements['error-count'].textContent, String(errors.length));
assert.equal(elements['compile-status'].className, 'compile-status error');
assert.match(elements['errors-output'].innerHTML, /data-line="2" data-column="\d+">error\[/);
assert.match(elements['errors-output'].innerHTML, /\(main\.ark:2:\d+\)/);

// Assembly tokens link to the statement each comes from.
const mapped = await compile({ entry: 'main.ark', files: {
    'main.ark': 'contract M(pubkey k) {\n  function f(signature s, int n) {\n    require(n > 0);\n    if (n > 1) {\n      require(checkSig(s, k));\n    }\n  }\n}',
} });
const script = mapped.artifact.functions[0].arkade;
assert.equal(script.sourceMap, undefined);
const sourceMap = mapped.debug.functions.f.sourceMap;
context.script = script;
context.sourceMap = sourceMap;
const html = vm.runInContext('asmRuns = []; arkadeScriptListing(script.asm, sourceMap)', context);
assert.equal((html.match(/class="asm-line asm-run"/g) || []).length, sourceMap.length);
assert.equal((html.match(/class="asm-line"/g) || []).length > 0, true);
for (const token of script.asm) assert.ok(html.includes(token.replace(/</g, '&lt;').replace(/>/g, '&gt;')), token);
const runs = vm.runInContext('asmRuns', context);
const innermost = line => [...vm.runInContext(`innermostRuns(asmRuns, ${line}, 9)`, context)].map(run => runs[run].start[0]);
assert.deepEqual(innermost(3), [3]);
assert.deepEqual(innermost(5), [5]);
assert.ok(innermost(4).every(line => line === 4) && innermost(4).length > 0);
// An `if` maps to its condition alone, so its tokens are not chosen inside its body.
assert.ok(runs.filter(range => range.start[0] === 4).every(range => range.end[0] === 4));
assert.deepEqual(innermost(8), []);
// The map locates source only while the editor shows the source it was compiled from.
vm.runInContext("lastCompiledSource = 'compiled'; editor = { getValue: () => 'compiled' };", context);
assert.equal(vm.runInContext('sourceRuns()', context), runs);
vm.runInContext("editor = { getValue: () => 'edited' };", context);
assert.equal(vm.runInContext('sourceRuns().length', context), 0);

// Hover and go to definition read the compiler's symbol table.
const symbolFiles = {
    'main.ark': 'import "fees.ark";\ncontract V(pubkey owner) {\n  function spend(signature sig, int amount) {\n    require(checkSig(sig, owner));\n    require(Fees.fee(amount) > amount);\n  }\n}',
    'fees.ark': 'library Fees {\n  function fee(int amount) int { return amount + 1; }\n}',
};
const symbolAtPosition = (line, column) => symbolAt({ entry: 'main.ark', files: symbolFiles }, { line, column });
const owner = await symbolAtPosition(4, 28);
assert.deepEqual([owner.name, owner.kind, owner.type], ['owner', 'parameter', 'pubkey']);
assert.deepEqual(owner.definition.start, { line: 2, column: 19 });
assert.deepEqual(owner.at.start, { line: 4, column: 27 });
assert.equal(owner.references.length, 1);
context.symbol = owner;
assert.deepEqual([...vm.runInContext('describeSymbol(symbol)', context)], ['parameter owner: pubkey', 'Defined at line 2 · 1 reference']);
const fee = await symbolAtPosition(5, 18);
assert.deepEqual([fee.name, fee.kind, fee.type, fee.definition.file], ['fee', 'function', 'int', 'fees.ark']);
context.symbol = fee;
assert.equal(vm.runInContext('describeSymbol(symbol)[1]', context), 'Defined at fees.ark:2 · 1 reference');
const amount = await symbolAtPosition(3, 37);
assert.deepEqual([amount.name, amount.references.length], ['amount', 2]);
assert.equal(await symbolAtPosition(4, 1), null);
// The analysis symbol_at keeps for unchanged sources is redone after an edit to an imported file.
context.lookupFiles = structuredClone(symbolFiles);
vm.runInContext(`
    projects.lookup = { name: 'Lookup', files: lookupFiles };
    [currentProject, currentFile] = ['lookup', 'main.ark'];
    lookupModel = {};
    editor = { getModel: () => lookupModel, getValue: () => lookupFiles['main.ark'] };
`, context);
const feeAt = () => vm.runInContext('symbolAt(lookupModel, { lineNumber: 5, column: 18 })', context);
const feeDefinitionLine = async () => (await feeAt()).definition.start.line;
assert.deepEqual([await feeDefinitionLine(), await feeDefinitionLine()], [2, 2]);
context.lookupFiles['fees.ark'] = `\n${context.lookupFiles['fees.ark']}`;
assert.equal(await feeDefinitionLine(), 3);

// Completion offers the names the compiler sees at the cursor.
const completionFiles = {
    'main.ark': 'import "fees.ark";\nstruct Point { int x; bytes32 y; }\ncontract V(Point p) {\n  function spend(int amount) {\n    if (amount > 1) {\n      int inner = amount;\n      require(inner > 0);\n    }\n    require(Fees.fee(amount) > p.x);\n  }\n}',
    'fees.ark': 'library Fees {\n  const int BASE = 1;\n  function fee(int amount) int { return amount + BASE; }\n}',
};
const completionsAtLine = line => completionsAt({ entry: 'main.ark', files: completionFiles }, { line, column: 1 });
const names = table => table.symbols.map(symbol => symbol.name);
assert.ok(names(await completionsAtLine(7)).includes('inner'));
const atNine = await completionsAtLine(9);
assert.ok(!names(atNine).includes('inner'));
assert.deepEqual(atNine.symbols.find(symbol => symbol.name === 'amount'), { name: 'amount', kind: 'parameter', type: 'int' });
assert.deepEqual(atNine.members.Fees.map(member => member.name).sort(), ['BASE', 'fee']);
assert.deepEqual(atNine.structs, [{ name: 'Point', fields: [{ name: 'x', type: 'int' }, { name: 'y', type: 'bytes32' }] }]);
// Fields can name a struct the entry does not import itself.
const nestedStructs = (await completionsAt({ entry: 'main.ark', files: {
    'main.ark': 'import "a.ark";\ncontract V(Segment s) {\n  function spend() {\n    require(s.from.x > 0);\n  }\n}',
    'a.ark': 'import "b.ark";\nstruct Segment { Point from; }',
    'b.ark': 'struct Point { int x; }',
} }, { line: 4, column: 1 })).structs.map(struct => struct.name);
assert.deepEqual(nestedStructs.sort(), ['Point', 'Segment']);
// An alias is the name completion offers, with its struct's fields, and it leads to the declaration.
const aliasFiles = {
    'main.ark': 'import { Point as Spot } from "b.ark";\ncontract V(Spot s) {\n  function spend() {\n    require(s.x > 0);\n  }\n}',
    'b.ark': 'struct Point { int x; }',
};
const aliased = await completionsAt({ entry: 'main.ark', files: aliasFiles }, { line: 4, column: 1 });
assert.ok(names(aliased).includes('Spot') && !names(aliased).includes('Point'));
assert.deepEqual(aliased.structs[0], { name: 'Spot', fields: [{ name: 'x', type: 'int' }] });
// It is also listed under its declared name, which its own file's field types use.
assert.deepEqual(aliased.structs.map(struct => struct.name), ['Spot', 'Point']);
for (const column of [11, 20]) {
    const listed = await symbolAt({ entry: 'main.ark', files: aliasFiles }, { line: 1, column });
    assert.deepEqual([listed.name, listed.kind, listed.definition.file], ['Point', 'struct', 'b.ark']);
}
// The entry's own struct comes before another file's struct of the same name.
const ownPoint = await completionsAt({ entry: 'main.ark', files: { ...aliasFiles,
    'main.ark': 'import { Point as Spot } from "b.ark";\nstruct Point { bool own; }\ncontract V(Spot s, Point p) {\n  function spend() {\n    require(p.own && s.x > 0);\n  }\n}',
} }, { line: 5, column: 1 });
assert.deepEqual(ownPoint.structs.find(struct => struct.name === 'Point').fields, [{ name: 'own', type: 'bool' }]);
// A tapscript's inputs are names in its body.
const tapscriptNames = names(await completionsAt({ entry: 'main.ark', files: {
    'main.ark': 'contract V(pubkey owner) {\n  function spend(signature sig) {\n    require(checkSig(sig, owner));\n  }\n  function exit(signature ownerSig) tapscript {\n    require(checkSig(ownerSig, owner));\n  }\n}',
} }, { line: 6, column: 1 }));
assert.ok(tapscriptNames.includes('ownerSig') && !tapscriptNames.includes('sig') && !tapscriptNames.includes('spend'));
// An import that stops parsing leaves the entry its own names.
const tableNames = async line => (await vm.runInContext(`symbolTable(${line})`, context)).symbols.map(symbol => symbol.name);
const lookupFees = context.lookupFiles['fees.ark'];
context.lookupFiles['fees.ark'] = 'library Fees {';
assert.ok((await tableNames(5)).includes('owner'));
// An entry that still does not parse takes the names at the cursor's line in the last sources that gave some.
context.lookupFiles['fees.ark'] = lookupFees;
assert.ok((await tableNames(5)).includes('sig'));
const lookupMain = context.lookupFiles['main.ark'];
context.lookupFiles['main.ark'] = lookupMain.replace('owner));', 'owner);');
assert.ok((await tableNames(5)).includes('sig'));
const firstLine = await tableNames(1);
assert.ok(firstLine.includes('owner') && !firstLine.includes('sig'));
context.lookupFiles['main.ark'] = lookupMain;

// A definition in another file opens it, and a peek at it edits that file.
context.opened = [];
vm.runInContext(`
    selectProjectFile = (project, file) => opened.push(\`\${project}/\${file}\`);
    selectExample = example => opened.push(example);
`, context);
assert.ok(vm.runInContext("openSourcePath('lookup/fees.ark')", context));
assert.ok(vm.runInContext("openSourcePath('savings/savings.ark')", context));
assert.equal(vm.runInContext("openSourcePath('lookup/missing.ark')", context), false);
assert.deepEqual([...context.opened], ['lookup/fees.ark', 'savings/savings.ark']);
elements['compile-btn'].classList.add('compiled');
vm.runInContext("lastCompiledSource = editor.getValue(); fileContents['lookup:fees.ark'] = 'open';", context);
assert.equal(vm.runInContext('sourceRuns()', context), runs);
vm.runInContext("storeSourcePath('lookup/fees.ark', 'peeked');", context);
assert.equal(context.lookupFiles['fees.ark'], 'peeked');
assert.equal(vm.runInContext("fileContents['lookup:fees.ark']", context), 'peeked');
assert.equal(vm.runInContext('lastCompiledSource', context), null);
assert.equal(vm.runInContext('sourceRuns().length', context), 0);
assert(elements['compile-btn'].classList.contains('needs-compile'));
assert(!elements['compile-btn'].classList.contains('compiled'));
// Refreshing a stale peek model with the stored text does not invalidate a fresh compile.
elements['compile-btn'].classList.remove('needs-compile');
elements['compile-btn'].classList.add('compiled');
vm.runInContext("lastCompiledSource = editor.getValue(); storeSourcePath('lookup/fees.ark', 'peeked');", context);
assert.equal(vm.runInContext('sourceRuns()', context), runs);
assert(elements['compile-btn'].classList.contains('compiled'));
vm.runInContext("storeSourcePath('savings/savings.ark', 'peeked');", context);
assert.equal(vm.runInContext("projects.savings.files['savings.ark']", context), 'peeked');

// Storage failures remain visible and prevent compilation from using unsaved sources.
context.compilationSources = originalCompilationSources;
const setItem = context.localStorage.setItem;
context.localStorage.setItem = () => { throw new Error('Storage quota exceeded'); };
context.warningSource += '\n// unsaved edit\n';
await vm.runInContext(`
    projects.race = { files: { 'main.ark': '' } };
    currentProject = 'race'; currentFile = 'main.ark';
    editor = { getValue: () => warningSource };
    doCompile();
`, context);
assert.equal(elements['errors-output'].textContent, 'Storage quota exceeded');
context.localStorage.setItem = setItem;

// Assembly rendering takes the artifact and debug file and keeps Arkade Script and leaf sections.
elements['asm-output'] = { dataset: { linked: 'true' } };
context.displayAsm = displayAsm;
context.mappedResult = await compile({ entry: 'main.ark', files: { 'main.ark': warningSource } });
vm.runInContext('displayAsm(mappedResult.artifact, mappedResult.debug)', context);
assert.match(elements['asm-output'].innerHTML, /arkade script/);
assert.match(elements['asm-output'].innerHTML, /tapscript leaf/);

function loadStored(saved) {
    const store = { 'arkade-playground': JSON.stringify(saved) };
    const storageContext = vm.createContext({
        contracts, document: { addEventListener() {} }, location: { hash: '' }, console: { warn() {} },
        localStorage: { getItem: key => store[key] ?? null, setItem: (key, value) => { store[key] = value; } },
    });
    vm.runInContext(source.replace(/^import .*;$/gm, ''), storageContext);
    vm.runInContext('loadFromStorage()', storageContext);
    return { store, read: expr => vm.runInContext(expr, storageContext) };
}

const legacy = loadStored({
    projects: {
        savings: { name: 'Savings', description: '', files: { 'savings.ark': 'stale', 'mine.ark': 'own' } },
        mine: { name: 'Mine', description: '', files: { 'a.ark': 'own' } },
    },
    examples: { single_sig: { name: 'SingleSig', code: 'stale' }, own: { name: 'Own', code: 'own' } },
});
assert.equal(legacy.read("projects.savings.files['savings.ark']"), contracts.savings);
assert.equal(legacy.read("projects.savings.files['savings_stage.ark']"), contracts.savings_stage);
assert.equal(legacy.read("projects.savings.files['mine.ark']"), 'own');
assert.equal(legacy.read("projects.mine.files['a.ark']"), 'own');
assert.equal(legacy.read('examples.single_sig.code'), contracts.single_sig);
assert.equal(legacy.read('examples.own.code'), 'own');
assert.equal(JSON.parse(legacy.store['arkade-playground-legacy']).examples.single_sig.code, 'stale');

const legacyBridge = loadStored({
    projects: {
        layerzero: {
            name: 'LayerZero',
            description: '',
            files: { 'endpoint.ark': 'edited endpoint', 'scratch.ark': 'mine' },
        },
    },
});
assert.equal(legacyBridge.read("projects.lock_and_mint.files['endpoint.ark']"), contracts.endpoint);
assert.equal(legacyBridge.read("projects.lock_and_mint.files['endpoint.layerzero.ark']"), 'edited endpoint');
assert.equal(legacyBridge.read("projects.lock_and_mint.files['scratch.ark']"), 'mine');
assert.equal(legacyBridge.read('Object.hasOwn(projects, "layerzero")'), false);

const occupied = loadStored({
    projects: {
        layerzero: { name: 'LayerZero', description: '', files: { 'endpoint.ark': 'saved endpoint' } },
        lock_and_mint: {
            name: 'Lock and mint',
            description: '',
            files: { 'endpoint.ark': 'current endpoint', 'endpoint.layerzero.ark': 'already kept' },
        },
    },
    defaults: { projects: {}, examples: {} },
});
assert.equal(occupied.read("projects.lock_and_mint.files['endpoint.ark']"), 'current endpoint');
assert.equal(occupied.read("projects.lock_and_mint.files['endpoint.layerzero.ark']"), 'already kept');
assert.equal(occupied.read("projects.lock_and_mint.files['endpoint.layerzero1.ark']"), 'saved endpoint');

legacy.read('saveToStorage()');
const saved = JSON.parse(legacy.store['arkade-playground']);
saved.defaults.projects.savings.files['savings.ark'] = saved.projects.savings.files['savings.ark'] = 'previous release';
delete saved.projects.constant_product.files['cp_math.ark'];
saved.defaults.projects.constant_product.files['retired.ark'] = saved.projects.constant_product.files['retired.ark'] = 'retired';
saved.defaults.projects.constant_product.files['kept.ark'] = 'retired';
saved.projects.constant_product.files['kept.ark'] = 'edited';
saved.defaults.examples.retired = saved.examples.retired = { name: 'Retired', code: 'retired' };
saved.defaults.examples.kept = { name: 'Kept', code: 'retired' };
saved.examples.kept = { name: 'Kept', code: 'edited' };
delete saved.projects.loans;
delete saved.examples.single_sig;
delete saved.defaults.projects.escrow;
delete saved.projects.escrow;
const upgraded = loadStored(saved);
assert(!upgraded.read("Object.hasOwn(projects, 'loans')"));
assert(!upgraded.read("Object.hasOwn(examples, 'single_sig')"));
assert.equal(upgraded.read("projects.escrow.files['bilateral_escrow.ark']"), contracts.bilateral_escrow);
assert.equal(upgraded.read("projects.savings.files['savings.ark']"), contracts.savings);
assert(!upgraded.read("Object.hasOwn(projects.constant_product.files, 'cp_math.ark')"));
assert(!upgraded.read("Object.hasOwn(projects.constant_product.files, 'retired.ark')"));
assert.equal(upgraded.read("projects.constant_product.files['kept.ark']"), 'edited');
assert(!upgraded.read("Object.hasOwn(examples, 'retired')"));
assert.equal(upgraded.read('examples.kept.code'), 'edited');
assert(!Object.hasOwn(upgraded.store, 'arkade-playground-legacy'));

console.log(`Verified ${selections.length} playground entries, source round trips, shared projects, dependency edits, removed shared examples, idempotent share links, and stored edits over bundled updates.`);
