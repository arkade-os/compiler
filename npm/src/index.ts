import { load } from "./runtime.js";

export interface CompileInput {
    entry: string;
    files: Record<string, string>;
}

export interface CompileOptions {
    optimize?: boolean;
    /** Whether `compile` builds the debug file. Defaults to `true`; `check` ignores it. */
    debug?: boolean;
}

/** A 1-based line and column, with columns in UTF-16 code units as editors count them. */
export interface Position {
    line: number;
    column: number;
}

/** An edit that may fix a diagnostic: `replacement` in place of the text from `start` to `end`. */
export interface Suggestion {
    message: string;
    /** Set together with `end`, or both `null`. */
    start: Position | null;
    end: Position | null;
    replacement: string;
}

export interface Diagnostic {
    severity: "error" | "warning";
    /**
     * A lint's id, such as `"unused-variable"`, an error code's id, such as `"unknown-name"`, or else the pass that
     * raised it: `"validation"`, `"type"`, `"emission"` or `"internal"`; `null` for file, pragma, syntax and import errors,
     * and for a library or abstract contract compiled as the entry.
     */
    code: string | null;
    message: string;
    file: string;
    /** Set together with `end`, or both `null`. */
    start: Position | null;
    end: Position | null;
    /** Edits that may fix it, for editors to offer. */
    suggestions: Suggestion[];
}

export interface Parameter {
    name: string;
    type: string;
}

export interface StructDefinition {
    name: string;
    fields: Parameter[];
}

export type SymbolKind = "contract" | "library" | "struct" | "constant" | "function" | "tapscript" | "parameter" | "variable" | "field";

export interface Location {
    file: string;
    /** Set together with `end`, or both `null`. */
    start: Position | null;
    end: Position | null;
}

export interface SymbolInfo {
    name: string;
    kind: SymbolKind;
    type: string | null;
    /** The name under the position. */
    at: Location;
    definition: Location;
    references: Location[];
}

export interface CompletionSymbol {
    name: string;
    kind: SymbolKind;
    type: string | null;
}

export interface Completions {
    symbols: CompletionSymbol[];
    /** Fields of each struct the entry sees, under the name it uses for it, then of every analyzed struct under its declared name, since a field's type can name a struct the entry does not see or sees under an alias. */
    structs: { name: string; fields: { name: string; type: string | null }[] }[];
    /** A library's or contract's names under the name the entry uses for it. */
    members: Record<string, CompletionSymbol[]>;
}

export interface WitnessElement extends Parameter {
    encoding: string;
    injected?: boolean;
}

export interface ArkadeScript {
    inputs: Parameter[];
    asm: string[];
}

/** @deprecated Use `ArkadeScript`. */
export type ArkadeCovenant = ArkadeScript;

export interface TapLeaf {
    name: string;
    witness: WitnessElement[];
    asm: string[];
}

export interface SpendGroup {
    name: string;
    arkade?: ArkadeScript;
    leaves: TapLeaf[];
}

export interface SourceBundle {
    entry: string;
    files: Record<string, string>;
}

export interface CompilerInfo {
    name: string;
    version: string;
    options?: { optimize: boolean };
}

export interface CompilerArtifact {
    formatVersion: number;
    contractName: string;
    structs?: StructDefinition[];
    constructorInputs: Parameter[];
    functions: SpendGroup[];
    /** The `codeHash` of each contract a `<CONTRACT:Name(...)>` placeholder names, by name. */
    contracts?: Record<string, string>;
    /** `sha256:` and the SHA-256 of the fields above in a canonical copy that renames every identifier by position, so names are not covered. */
    codeHash?: string;
    source?: SourceBundle;
    compiler?: CompilerInfo;
    updatedAt?: string;
    fingerprint?: string;
}

export interface SourceRange {
    /** Half-open range of indexes into the Arkade Script's `asm`. */
    asm: [number, number];
    /** 1-based `[line, column]` in the artifact's entry file, with UTF-16 columns. */
    start: [number, number];
    end: [number, number];
    message?: string;
}

/** A `SourceRange` in a test, with the path in `source` of the file its statement is in. */
export interface TestSourceRange extends SourceRange {
    file: string;
}

/** The `OP_VERIFY` that checks a `require`, by its index in `asm`, and the `require`'s message. */
export interface TestCheck {
    at: number;
    message: string;
}

/**
 * A test function: it passes when its Arkade Script succeeds with its inputs as the witness, or,
 * with `fails`, when the VM fails the `OP_VERIFY` of the check whose message is `fails`.
 */
export interface TestCase {
    name: string;
    fails?: string;
    /** Each `@case`: the push token of every input leaf, in the order of `arkade.inputs`. */
    cases?: string[][];
    arkade: ArkadeScript;
    checks: TestCheck[];
    /** The index in `arkade.asm` of each `assume`'s `OP_VERIFY`: a run failing there is discarded. */
    assumes?: number[];
    sourceMap: TestSourceRange[];
}

/** The entry file's unoptimized tests and, for a concrete contract, its regular spend groups. */
export interface TestArtifact {
    formatVersion: number;
    contractName: string;
    structs?: StructDefinition[];
    constructorInputs: Parameter[];
    /** Each Arkade Script carries its entry-file source map. Standalone tapscript groups have none. */
    functions?: (SpendGroup & { sourceMap?: SourceRange[] })[];
    tests: TestCase[];
    /** The `codeHash` of each contract a `<CONTRACT:Name(...)>` placeholder names, by name. */
    contracts?: Record<string, string>;
    source?: SourceBundle;
    compiler?: CompilerInfo;
    updatedAt?: string;
}

/**
 * Source errors are diagnostics with a `null` artifact, not a rejection. `contracts` holds the
 * artifact of every contract the spend groups or tests instantiate, compiled with `optimize`.
 */
export type CompileTestsResult =
    | { artifact: TestArtifact; contracts: CompilerArtifact[]; diagnostics: Diagnostic[] }
    | { artifact: null; contracts: null; diagnostics: Diagnostic[] };

/** Arkade Script source maps, linked to their artifact by its fingerprint. */
export interface DebugInfo {
    formatVersion: number;
    artifactFingerprint?: string;
    functions: Record<string, { sourceMap: SourceRange[] }>;
}

export interface BuiltinDoc {
    params?: string[];
    result?: string;
    type?: string;
    index?: string;
    tapscript?: boolean;
    doc: string;
}

export interface BuiltinDocs {
    functions: Record<string, BuiltinDoc>;
    members: Record<string, BuiltinDoc>;
}

/**
 * Source errors are diagnostics with a `null` artifact, not a rejection. `diagnostics` lists every
 * error and warning, warnings included on success. `contracts` holds the artifact of every contract
 * the entry instantiates, directly or through another one, once per `codeHash`, and `contractsDebug`
 * their debug files in the same order. `debug` and `contractsDebug` are `null` with `{ debug: false }`.
 */
export type CompileResult =
    | { artifact: CompilerArtifact; debug: DebugInfo | null; contracts: CompilerArtifact[]; contractsDebug: DebugInfo[] | null; diagnostics: Diagnostic[] }
    | { artifact: null; debug: null; diagnostics: Diagnostic[] };

let initialization: ReturnType<typeof load> | undefined;

function initialize(): ReturnType<typeof load> {
    return initialization ??= load().catch(error => {
        initialization = undefined;
        throw error;
    });
}

// The compiler validates the files it parses from this JSON.
function serializeInput(input: CompileInput): { entry: string; files: string } {
    return { entry: input.entry, files: JSON.stringify(input.files) };
}

function serializePosition(position: Position): [number, number] {
    const line = position?.line;
    const column = position?.column;
    // The WASM exports take wasm32 `usize`, which wraps larger numbers.
    if (!Number.isInteger(line) || !Number.isInteger(column) || line < 1 || column < 1
        || line > 0xFFFFFFFF || column > 0xFFFFFFFF) {
        throw new TypeError("Expected { line: number, column: number } with 1-based 32-bit integers");
    }
    return [line, column];
}

async function call<T>(method: (wasm: Awaited<ReturnType<typeof load>>) => string): Promise<T> {
    const loading = initialize();
    const wasm = await loading;
    let output: string;
    try {
        output = method(wasm);
    } catch (error) {
        // Compiler errors are strings; anything else is a trap that left the instance unusable.
        if (typeof error === "string") throw new Error(error);
        if (initialization === loading) initialization = undefined;
        throw error;
    }
    return JSON.parse(output);
}

/** Compile a virtual source project using the installed compiler. */
export async function compile(input: CompileInput, options?: CompileOptions): Promise<CompileResult> {
    const { entry, files } = serializeInput(input);
    const { optimize, debug: withDebug } = options ?? {};
    const { artifact, debug, contracts, contractsDebug, diagnostics } = await call<{ artifact: string | null; debug: string | null; contracts: string | null; contractsDebug: string | null; diagnostics: Diagnostic[] }>(
        wasm => wasm.compile_sources_with_diagnostics(entry, files, optimize, withDebug));
    const parse = (json: string | null) => json === null ? null : JSON.parse(json);
    return artifact === null
        ? { artifact: null, debug: null, diagnostics }
        : { artifact: JSON.parse(artifact), debug: parse(debug), contracts: parse(contracts), contractsDebug: parse(contractsDebug), diagnostics };
}

/**
 * Compile the tests of a virtual source project's entry file into a test artifact. Tests always
 * compile unoptimized. `optimize` applies to spend groups and instantiated contracts. `debug` is ignored.
 */
export async function compileTests(input: CompileInput, options?: CompileOptions): Promise<CompileTestsResult> {
    const { entry, files } = serializeInput(input);
    const optimize = options?.optimize;
    const { artifact, contracts, diagnostics } = await call<{ artifact: string | null; contracts: string | null; diagnostics: Diagnostic[] }>(
        wasm => wasm.compile_tests_with_diagnostics(entry, files, optimize));
    return artifact === null || contracts === null
        ? { artifact: null, contracts: null, diagnostics }
        : { artifact: JSON.parse(artifact), contracts: JSON.parse(contracts), diagnostics };
}

/** Every diagnostic of a project without generating an artifact; a library or abstract contract entry is not an error. */
export async function check(input: CompileInput, options?: CompileOptions): Promise<Diagnostic[]> {
    const { entry, files } = serializeInput(input);
    const optimize = options?.optimize;
    return call(wasm => wasm.check_sources(entry, files, optimize));
}

/** The symbol at a position of the entry file, for hover, go to definition and highlighting. */
export async function symbolAt(input: CompileInput, position: Position): Promise<SymbolInfo | null> {
    const { entry, files } = serializeInput(input);
    const [line, column] = serializePosition(position);
    return call(wasm => wasm.symbol_at(entry, files, line, column));
}

/** The names usable at a position of the entry file, for completion. */
export async function completionsAt(input: CompileInput, position: Position): Promise<Completions> {
    const { entry, files } = serializeInput(input);
    const [line, column] = serializePosition(position);
    return call(wasm => wasm.completions_at(entry, files, line, column));
}

/** Every builtin function and `tx`/`this` member, with its signature and docs. */
export async function builtinDocs(): Promise<BuiltinDocs> {
    return call(wasm => wasm.builtin_docs());
}

/** Read the version from the installed WASM compiler. */
export async function version(): Promise<string> {
    return (await initialize()).version();
}
