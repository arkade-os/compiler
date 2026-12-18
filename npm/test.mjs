import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { chromium } from 'playwright';

const directory = path.dirname(fileURLToPath(import.meta.url));
const temporary = mkdtempSync(path.join(tmpdir(), 'arkade-compiler-package-'));
const manifest = JSON.parse(readFileSync(path.join(directory, 'package.json'), 'utf8'));
const input = {
    entry: 'contracts/main.ark',
    files: {
        'contracts/main.ark': `import "../shared/policy.ark";
contract Vault(Policy policy, pubkey backupKey, int unused) {
    function spend(Policy next, int[2] values, signature sig) {
        Fees.check(values[0]);
        require(next.limits[1] >= policy.limits[0] + values[1]);
        require(checkSig(sig, policy.owner));
    }
}`,
        'shared/policy.ark': `struct Policy { pubkey owner; int[2] limits; }
library Fees { function check(int amount) { require(amount >= 1); } }`,
    },
};
const invalidSource = { entry: 'main.ark', files: { 'main.ark': 'contract Broken(' } };
// Nesting deep enough to overflow the stack, which traps the WASM instance.
const nested = { entry: 'main.ark', files: { 'main.ark': `contract C() { function f() { require(${'('.repeat(10000)}1${')'.repeat(10000)} == 1); } }` } };
const position = { line: 6, column: 27 };
const completionPosition = { line: 4, column: 1 };
function normalized(artifact) {
    const { updatedAt, ...stable } = artifact;
    return stable;
}
function run(command, args, cwd = temporary) {
    return execFileSync(command, args, { cwd, encoding: 'utf8', stdio: ['pipe', 'pipe', 'inherit'], env: { ...process.env, npm_config_cache: path.join(temporary, 'npm-cache') } });
}

let browser;
try {
    const [packed] = Object.values(JSON.parse(run('npm', ['pack', '--ignore-scripts', '--json', '--pack-destination', temporary], directory)));
    const contents = packed.files.map(file => file.path);
    for (const file of ['browser/index.js', 'browser/index.d.ts', 'browser/runtime.js', 'node/index.js', 'node/runtime.js', 'wasm/arkade_compiler.js', 'wasm/arkade_compiler_bg.wasm']) {
        assert(contents.includes(`dist/${file}`), `packed package missing ${file}`);
    }
    assert(contents.every(file => file.startsWith('dist/') || ['package.json', 'LICENSE', 'README.md'].includes(file)));
    assert.equal(manifest.dependencies, undefined);
    for (const lifecycle of ['preinstall', 'install', 'postinstall', 'prepare']) {
        assert.equal(manifest.scripts[lifecycle], undefined);
    }
    writeFileSync(path.join(temporary, 'package.json'), '{"private":true,"type":"module"}\n');
    run('npm', ['install', '--offline', '--no-audit', '--no-fund', path.join(temporary, packed.filename)]);
    const installed = path.join(temporary, 'node_modules/@arkade-os/compiler/dist');
    const require = createRequire(path.join(temporary, 'package.json'));
    const esm = await import(pathToFileURL(require.resolve('@arkade-os/compiler')).href);
    assert.equal(require('@arkade-os/compiler').compile, esm.compile, 'require() loads the ESM package');

    const wasm = await import(`${pathToFileURL(path.join(installed, 'wasm/arkade_compiler.js')).href}?raw`);
    wasm.initSync({ module: readFileSync(path.join(installed, 'wasm/arkade_compiler_bg.wasm')) });
    const files = JSON.stringify(input.files);
    const [result, compilerVersion, ...concurrent] = await Promise.all([
        esm.compile(input), esm.version(), ...Array.from({ length: 12 }, () => esm.compile(input)),
    ]);
    const { artifact } = result;
    assert.equal(compilerVersion, manifest.version);
    assert.deepEqual(artifact.compiler.options, { optimize: true });
    for (const other of concurrent) assert.deepEqual(normalized(other.artifact), normalized(artifact));
    const raw = JSON.parse(wasm.compile_sources_with_diagnostics(input.entry, files));
    assert.deepEqual(Object.keys(result).sort(), ['artifact', 'contracts', 'contractsDebug', 'debug', 'diagnostics']);
    assert.deepEqual(result.contracts, []);
    assert.deepEqual(result.contractsDebug, []);
    assert.deepEqual(normalized(artifact), normalized(JSON.parse(raw.artifact)));
    assert.deepEqual(result.debug, JSON.parse(raw.debug));
    assert.deepEqual(result.diagnostics, raw.diagnostics);
    const withoutDebug = await esm.compile(input, { debug: false });
    assert.equal(withoutDebug.debug, null);
    assert.equal(withoutDebug.contractsDebug, null);
    assert.deepEqual(normalized(withoutDebug.artifact), normalized(artifact));
    const unoptimized = (await esm.compile(input, { optimize: false })).artifact;
    assert.deepEqual(normalized(unoptimized), normalized(JSON.parse(JSON.parse(wasm.compile_sources_with_diagnostics(input.entry, files, false)).artifact)));
    // An instantiated contract is pinned by the codeHash it has as the entry, and its artifact comes back once
    // with the entry's, as compiling it as the entry gives it.
    const family = {
        'main.ark': 'import "child.ark"; import "grand.ark"; contract Main(pubkey k) { function spend(signature s) { require(checkSig(s, k)); require(tx.outputs[0].script == new Child(k)); require(tx.outputs[1].script == new Grand(k)); } }',
        'child.ark': 'import "grand.ark"; contract Child(pubkey k) { function spend(signature s) { require(checkSig(s, k)); require(tx.outputs[0].script == new Grand(k)); } }',
        'grand.ark': 'contract Grand(pubkey k) { function spend(signature s) { require(checkSig(s, k)); } }',
    };
    const compiled = await esm.compile({ entry: 'main.ark', files: family });
    const parent = compiled.artifact;
    const [standalone, grand] = await Promise.all(['child.ark', 'grand.ark'].map(async entry => (await esm.compile({ entry, files: family })).artifact));
    assert.match(standalone.codeHash, /^sha256:[0-9a-f]{64}$/);
    assert.deepEqual(parent.contracts, { Child: standalone.codeHash, Grand: grand.codeHash });
    assert.deepEqual(standalone.contracts, { Grand: grand.codeHash });
    const byName = (a, b) => a.contractName.localeCompare(b.contractName);
    assert.deepEqual(compiled.contracts.toSorted(byName).map(normalized), [standalone, grand].map(normalized));
    assert.deepEqual(compiled.contracts.map(child => Object.keys(child.source.files)).sort(), [['child.ark', 'grand.ark'], ['grand.ark']]);
    assert.deepEqual(compiled.contractsDebug.map(debug => debug.artifactFingerprint), compiled.contracts.map(child => child.fingerprint));
    assert.equal(artifact.contracts, undefined);
    // Two packages' `Vault`s under aliases are two artifacts, and one instantiated under two names is one.
    const vaults = {
        'contracts/main.ark': 'import { Vault as AVault } from "@a/vault.ark"; import { Vault as BVault } from "@b/vault.ark"; import "./wrap.ark"; contract Main(pubkey k) { function spend(signature s) { require(checkSig(s, k)); require(tx.outputs[0].script == new AVault(k)); require(tx.outputs[1].script == new BVault(k)); require(tx.outputs[2].script == new Wrap(k)); } }',
        'contracts/wrap.ark': 'import { Vault as Inner } from "@a/vault.ark"; contract Wrap(pubkey k) { function spend(signature s) { require(checkSig(s, k)); require(tx.outputs[0].script == new Inner(k)); } }',
        '@a/vault.ark': 'contract Vault(pubkey k) { function spend(signature s) { require(checkSig(s, k)); } }',
        '@b/vault.ark': 'contract Vault(pubkey k) { function spend(signature s) { require(checkSig(s, k)); require(tx.outputs[0].value >= 1); } }',
    };
    const aliased = await esm.compile({ entry: 'contracts/main.ark', files: vaults });
    const alone = await Promise.all(['@a/vault.ark', '@b/vault.ark', 'contracts/wrap.ark'].map(async entry => (await esm.compile({ entry, files: vaults })).artifact));
    assert.deepEqual(aliased.artifact.contracts, { AVault: alone[0].codeHash, BVault: alone[1].codeHash, Wrap: alone[2].codeHash });
    assert.deepEqual(alone[2].contracts, { Inner: alone[0].codeHash });
    const byHash = (a, b) => a.codeHash.localeCompare(b.codeHash);
    assert.deepEqual(aliased.contracts.toSorted(byHash).map(normalized), alone.toSorted(byHash).map(normalized));
    assert.deepEqual(aliased.contractsDebug.map(debug => debug.artifactFingerprint), aliased.contracts.map(child => child.fingerprint));
    // A package's files are keys of `files`, imported by their path from any folder.
    const packaged = { entry: 'contracts/main.ark', files: {
        'contracts/main.ark': 'import "@scope/pkg/fees.ark";\ncontract Main(pubkey k) { function spend(signature s) { require(checkSig(s, k)); require(Fees.VALUE == 1); } }',
        '@scope/pkg/fees.ark': 'library Fees { const int VALUE = 1; }',
    } };
    assert.deepEqual((await esm.compile(packaged)).artifact.source.files, packaged.files);
    assert.deepEqual(await esm.check(packaged), []);
    const fees = await esm.symbolAt(packaged, { line: 2, column: packaged.files['contracts/main.ark'].split('\n')[1].indexOf('VALUE') + 1 });
    assert.equal(fees.definition.file, '@scope/pkg/fees.ark');
    const symbol = await esm.symbolAt(input, position);
    assert.deepEqual(symbol, JSON.parse(wasm.symbol_at(input.entry, files, position.line, position.column)));
    assert.equal(symbol.name, 'sig');
    const completions = await esm.completionsAt(input, completionPosition);
    assert.deepEqual(completions, JSON.parse(wasm.completions_at(input.entry, files, completionPosition.line, completionPosition.column)));
    const docs = await esm.builtinDocs();
    assert.deepEqual(docs, JSON.parse(wasm.builtin_docs()));
    const diagnostics = await esm.check(invalidSource);
    assert.deepEqual(diagnostics, JSON.parse(wasm.check_sources(invalidSource.entry, JSON.stringify(invalidSource.files))));
    // Each diagnostic has exactly the fields `Diagnostic` declares.
    assert.deepEqual(Object.keys(diagnostics[0]).sort(), ['code', 'end', 'file', 'message', 'severity', 'start', 'suggestions']);
    const misspelled = await esm.check({ entry: 'main.ark', files: { 'main.ark': 'contract C(pubkey owner) { function spend(signature s) { require(checkSig(s, ownr)); } }' } });
    const [suggestion] = misspelled.find(d => d.code === 'unknown-name').suggestions;
    assert.deepEqual(Object.keys(suggestion).sort(), ['end', 'message', 'replacement', 'start']);
    assert.equal(suggestion.replacement, 'owner');
    // Source errors are diagnostics with a null artifact, not rejections.
    const parseFailure = await esm.compile(invalidSource);
    assert.equal(parseFailure.artifact, null);
    assert.equal(parseFailure.debug, null);
    assert(parseFailure.diagnostics.some(d => d.severity === 'error'));
    for (const bad of [undefined, {}, { line: 0, column: 1 }, { line: 1.5, column: 1 }, { line: '1', column: 1 }, { line: 2 ** 32 + 3, column: 1 }]) {
        await assert.rejects(esm.symbolAt(input, bad), TypeError);
        await assert.rejects(esm.completionsAt(input, bad), TypeError);
    }
    // A test artifact lists the entry file's tests, compiled unoptimized whatever `optimize` says,
    // with each contract a test instantiates compiled with `optimize`, as compiling it alone gives it.
    const tested = { entry: 'fees.t.ark', files: {
        'fees.t.ark': 'import "fees.ark"; import "grand.ark";\ntest contract FeesTest(pubkey k) {\n    @fails("negative")\n    test function rejects() { Fees.checkRate(-1); }\n    test function pins() { require(tx.outputs[0].script == new Grand(k)); }\n}',
        'fees.ark': 'library Fees { private function checkRate(int bps) { require(bps >= 0, "negative"); } }',
        'grand.ark': family['grand.ark'],
    } };
    const tests = await esm.compileTests(tested);
    assert.deepEqual(Object.keys(tests).sort(), ['artifact', 'contracts', 'diagnostics']);
    const rawTests = JSON.parse(wasm.compile_tests_with_diagnostics(tested.entry, JSON.stringify(tested.files)));
    assert.deepEqual(normalized(tests.artifact), normalized(JSON.parse(rawTests.artifact)));
    assert.deepEqual(tests.artifact.tests.map(test => test.name), ['rejects', 'pins']);
    assert.deepEqual(tests.artifact.tests[0].checks, [{ at: 3, message: 'negative' }]);
    assert.equal(tests.artifact.tests[0].fails, 'negative');
    assert.equal(tests.artifact.tests[0].sourceMap[0].file, 'fees.ark');
    assert.deepEqual(tests.artifact.compiler.options, { optimize: false });
    assert.equal(tests.artifact.functions, undefined);
    assert.equal(tests.artifact.spendGroups, undefined);
    assert.equal(tests.artifact.codeHash, undefined);
    const grandAlone = await esm.compile({ entry: 'grand.ark', files: tested.files }, { optimize: false });
    const testsUnoptimized = await esm.compileTests(tested, { optimize: false });
    assert.deepEqual(testsUnoptimized.artifact.tests, tests.artifact.tests);
    assert.deepEqual(testsUnoptimized.contracts.map(normalized), [normalized(grandAlone.artifact)]);
    assert.deepEqual(testsUnoptimized.artifact.contracts, { Grand: grandAlone.artifact.codeHash });
    assert.deepEqual(tests.contracts.map(normalized), [normalized(grand)]);
    const inline = { entry: 'vault.ark', files: {
        'vault.ark': 'contract Vault(int limit) { function spend(int x) { require(x <= limit); } test function positive() { require(limit > 0); } }',
    } };
    const combined = (await esm.compileTests(inline)).artifact;
    const { artifact: regular, debug } = await esm.compile(inline);
    assert.equal(combined.functions, undefined);
    assert.deepEqual(combined.spendGroups, [{ ...regular.functions[0], sourceMap: debug.functions.spend.sourceMap }]);
    assert.equal(regular.functions[0].sourceMap, undefined);
    assert.deepEqual(combined.tests.map(test => test.name), ['positive']);
    assert.deepEqual(combined.compiler.options, regular.compiler.options);
    assert.equal(combined.codeHash, undefined);
    assert.equal(combined.fingerprint, undefined);
    assert.equal(regular.tests, undefined);
    const testsFailure = await esm.compileTests(invalidSource);
    assert.equal(testsFailure.artifact, null);
    assert.equal(testsFailure.contracts, null);
    assert(testsFailure.diagnostics.some(d => d.severity === 'error'));
    // Nesting past the limit is a diagnostic, not a stack overflow that traps the instance.
    assert.equal(await esm.symbolAt(nested, { line: 1, column: 1 }), null);
    assert((await esm.check(nested)).some(d => d.message.startsWith('nested too deeply')));
    assert.deepEqual(await esm.symbolAt(input, position), symbol);

    const typecheck = `import { compile, compileTests, check, symbolAt, completionsAt, builtinDocs, version, type BuiltinDocs, type CompileInput, type CompilerArtifact, type CompileOptions, type CompileResult, type CompileTestsResult, type Completions, type DebugInfo, type Diagnostic, type Position, type Suggestion, type SymbolInfo, type TestArtifact, type TestCase } from '@arkade-os/compiler';
const input: CompileInput = { entry: 'main.ark', files: { 'main.ark': '' } };
const options: CompileOptions = { optimize: false, debug: false };
const result: Promise<CompileResult> = compile(input, options);
const position: Position = { line: 1, column: 1 };
const symbol: Promise<SymbolInfo | null> = symbolAt(input, position);
const table: Promise<Completions> = completionsAt(input, position);
const diagnostics: Promise<Diagnostic[]> = check(input, options);
const docs: Promise<BuiltinDocs> = builtinDocs();
const compilerVersion: Promise<string> = version();
void result; void symbol; void table; void docs; void diagnostics; void compilerVersion;
// @ts-expect-error Source content must be a string.
compile({ entry: 'main.ark', files: { 'main.ark': 42 } });
// @ts-expect-error A failed compile has no artifact.
void (await compile(input)).artifact.contractName;
// @ts-expect-error Only a compiled artifact comes with its instantiated contracts.
void (await compile(input)).contracts;
// @ts-expect-error A failed test compile has no artifact.
void (await compileTests(input)).artifact.tests;
declare const testResult: CompileTestsResult;
if (testResult.artifact !== null) {
    const testArtifact: TestArtifact = testResult.artifact;
    const groups: CompilerArtifact['functions'] | undefined = testArtifact.spendGroups;
    const ranges: DebugInfo['functions'][string]['sourceMap'] | undefined = testArtifact.spendGroups?.[0]?.sourceMap;
    const first: TestCase | undefined = testArtifact.tests[0];
    const at: number | undefined = first?.checks[0]?.at;
    const file: string | undefined = first?.sourceMap[0]?.file;
    const children: CompilerArtifact[] = testResult.contracts;
    void at; void file; void children; void groups; void ranges;
}
declare const diagnostic: Diagnostic;
const fixes: Suggestion[] = diagnostic.suggestions;
void fixes;
declare const narrowed: CompileResult;
if (narrowed.artifact !== null) {
    const map: DebugInfo | null = narrowed.debug;
    const children: CompilerArtifact[] = narrowed.contracts;
    const childMaps: DebugInfo[] | null = narrowed.contractsDebug;
    void children; void childMaps;
    const pins: Record<string, string> | undefined = narrowed.artifact.contracts;
    const codeHash: string | undefined = narrowed.artifact.codeHash;
    void map; void pins; void codeHash;
}
`;
    writeFileSync(path.join(temporary, 'consumer.mts'), typecheck);
    const tsc = path.join(directory, 'node_modules/typescript/bin/tsc');
    run(process.execPath, [tsc, '--noEmit', '--strict', '--target', 'ES2022', '--module', 'NodeNext', 'consumer.mts']);
    run(process.execPath, [tsc, '--noEmit', '--strict', '--target', 'ES2022', '--module', 'ESNext', '--moduleResolution', 'bundler', '--customConditions', 'browser', 'consumer.mts']);

    // The browser entrypoint served unbundled under a URL prefix.
    const base = 'http://compiler.test/pr-previews/pr-1/';
    browser = await chromium.launch({ channel: process.env.PLAYWRIGHT_CHANNEL });
    const context = await browser.newContext();
    const served = [];
    await context.route(`${base}**`, route => {
        const file = route.request().url().slice(base.length);
        served.push(file);
        if (!file) {
            return route.fulfill({ contentType: 'text/html', body: `<!doctype html><script type="module">import * as compiler from './pkg/browser/index.js'; window.compiler = compiler;</script>` });
        }
        assert(file.startsWith('pkg/'), `unexpected browser asset: ${file}`);
        return route.fulfill({
            contentType: file.endsWith('.wasm') ? 'application/wasm' : 'text/javascript',
            body: readFileSync(path.join(installed, file.slice(4))),
        });
    });
    const page = await context.newPage();
    await page.goto(base);
    await page.waitForFunction(() => window.compiler);
    // A failed dynamic import stays cached, so only the WASM fetch is lazy.
    assert(served.includes('pkg/wasm/arkade_compiler.js') && !served.some(file => file.endsWith('.wasm')));
    const wasmUrl = `${base}pkg/wasm/arkade_compiler_bg.wasm`;
    await context.route(wasmUrl, route => route.abort('failed'));
    const failure = await page.evaluate(async () => {
        try { await window.compiler.version(); } catch (error) { return { name: error.name, message: error.message }; }
    });
    assert.equal(failure.name, 'TypeError');
    assert.match(failure.message, /fetch/i);
    await context.unroute(wasmUrl);
    const browserResult = await page.evaluate(async ({ input, invalidSource, position, completionPosition }) => {
        const [compilerVersion, symbol, completions, docs, parseFailure, ...results] = await Promise.all([
            window.compiler.version(), window.compiler.symbolAt(input, position), window.compiler.completionsAt(input, completionPosition),
            window.compiler.builtinDocs(), window.compiler.compile(invalidSource), ...Array.from({ length: 12 }, () => window.compiler.compile(input)),
        ]);
        return { compilerVersion, symbol, completions, docs, parseFailure, results };
    }, { input, invalidSource, position, completionPosition });
    assert.equal(browserResult.compilerVersion, manifest.version);
    assert.deepEqual(browserResult.symbol, symbol);
    assert.deepEqual(browserResult.completions, completions);
    assert.deepEqual(browserResult.docs, docs);
    assert.deepEqual(browserResult.parseFailure, parseFailure);
    for (const result of browserResult.results) assert.deepEqual(normalized(result.artifact), normalized(artifact));
    assert.equal(served.filter(file => file.endsWith('.wasm')).length, 1, 'concurrent browser initialization fetched WASM more than once');
    console.log(`Packed @arkade-os/compiler ${manifest.version}: Node ESM and require(), declarations, nesting diagnostics, and browser loading passed.`);
} finally {
    await browser?.close();
    rmSync(temporary, { recursive: true, force: true });
}
