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
     * raised it: `"validation"`, `"type"`, `"emission"` or `"internal"`; `null` for file, pragma, parse and import errors,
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
    /** Fields of every analyzed struct, since a field's type can name a struct the entry does not see. */
    structs: {
        name: string;
        fields: {
            name: string;
            type: string | null;
        }[];
    }[];
    /** A library's or contract's names under its own. */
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
    options?: {
        optimize: boolean;
    };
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
/** Arkade Script source maps, linked to their artifact by its fingerprint. */
export interface DebugInfo {
    formatVersion: number;
    artifactFingerprint?: string;
    functions: Record<string, {
        sourceMap: SourceRange[];
    }>;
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
 * error and warning, warnings included on success. `debug` is `null` with `{ debug: false }`.
 */
export type CompileResult = {
    artifact: CompilerArtifact;
    debug: DebugInfo | null;
    diagnostics: Diagnostic[];
} | {
    artifact: null;
    debug: null;
    diagnostics: Diagnostic[];
};
/** Compile a virtual source project using the installed compiler. */
export declare function compile(input: CompileInput, options?: CompileOptions): Promise<CompileResult>;
/** Every diagnostic of a project without generating an artifact; a library or abstract contract entry is not an error. */
export declare function check(input: CompileInput, options?: CompileOptions): Promise<Diagnostic[]>;
/** The symbol at a position of the entry file, for hover, go to definition and highlighting. */
export declare function symbolAt(input: CompileInput, position: Position): Promise<SymbolInfo | null>;
/** The names usable at a position of the entry file, for completion. */
export declare function completionsAt(input: CompileInput, position: Position): Promise<Completions>;
/** Every builtin function and `tx`/`this` member, with its signature and docs. */
export declare function builtinDocs(): Promise<BuiltinDocs>;
/** Read the version from the installed WASM compiler. */
export declare function version(): Promise<string>;
