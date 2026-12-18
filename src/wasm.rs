//! WebAssembly bindings for the playground and editors: compile, check and look up symbols in
//! in-memory projects passed as JSON.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::ptr;
use std::rc::Rc;

use wasm_bindgen::prelude::*;

use crate::diagnostics::{self, Lines, Span};
use crate::front::sources;
use crate::pipeline;
use crate::symbols::{Definition, SymbolKind};

/// Sends Rust panic messages to the browser console.
#[wasm_bindgen(start)]
pub fn init() {
    #[cfg(feature = "wasm")]
    console_error_panic_hook::set_once();
}

/// [`crate::compile`]: one source file to the artifact as pretty JSON, or the error it returns.
#[wasm_bindgen]
pub fn compile(source: &str) -> Result<String, String> {
    match pipeline::compile(source) {
        Ok(contract_json) => serde_json::to_string_pretty(&contract_json)
            .map_err(|e| format!("Serialization error: {e}")),
        Err(e) => Err(e),
    }
}

/// The compiler's package version.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// [`crate::builtin_docs`]: every builtin and transaction member with its signature and docs.
#[wasm_bindgen]
pub fn builtin_docs() -> String {
    crate::builtin_docs()
}

/// `true` when `source` compiles, otherwise the error [`crate::compile`] returns; the artifact
/// is discarded.
#[wasm_bindgen]
pub fn validate(source: &str) -> Result<bool, String> {
    match crate::compile(source) {
        Ok(_) => Ok(true),
        Err(e) => Err(e.to_string()),
    }
}

/// Compile a virtual project. `files` is a JSON object mapping relative .ark paths to source text.
/// `optimize` defaults to true when omitted.
#[wasm_bindgen]
pub fn compile_sources(entry: &str, files: &str, optimize: Option<bool>) -> Result<String, String> {
    let output = compile_project(entry, files, optimize)?;
    serde_json::to_string_pretty(&output).map_err(|e| format!("Serialization error: {e}"))
}

/// Compile a virtual project and report every diagnostic with its position. Compilation
/// errors are diagnostics, not a thrown error: the result is
/// `{ artifact: string | null, debug: string | null, contracts: string | null,
/// contractsDebug: string | null, diagnostics: Diagnostic[] }`, where `debug` is the debug file
/// JSON (`ContractJson::debug_info`), built unless `debug` is `false`, `contracts` a JSON array of
/// the artifacts [`crate::Analysis::compile_with_contracts`] returns with `artifact`,
/// `contractsDebug` a JSON array of their debug files in the same order, set with `debug`, and
/// each diagnostic has `severity`, `code`, `message`, `file`, `suggestions` and, when
/// located, 1-based `start` and `end` `{ line, column }` with columns counted in UTF-16 units, as
/// editors count them.
#[wasm_bindgen]
pub fn compile_sources_with_diagnostics(
    entry: &str,
    files: &str,
    optimize: Option<bool>,
    debug: Option<bool>,
) -> Result<String, String> {
    let with_debug = debug.unwrap_or(true);
    let files: BTreeMap<String, String> =
        serde_json::from_str(files).map_err(|e| format!("Invalid source files: {e}"))?;
    let options = crate::CompileOptions {
        optimize: optimize.unwrap_or(true),
    };
    let analysis = pipeline::analyze(entry, &files, false);
    let mut diagnostics = analysis.diagnostics();
    let (mut artifact, mut debug, mut contracts, mut contracts_debug) = (None, None, None, None);
    let failed = diagnostics
        .iter()
        .any(|d| d.severity == crate::Severity::Error);
    if !failed && analysis.contract().is_some() {
        match analysis.compile_with_contracts(options, &Default::default()) {
            Ok((output, children)) => {
                artifact = Some(
                    serde_json::to_string_pretty(&output)
                        .map_err(|e| format!("Serialization error: {e}"))?,
                );
                contracts = Some(
                    serde_json::to_string_pretty(&children)
                        .map_err(|e| format!("Serialization error: {e}"))?,
                );
                debug = with_debug.then(|| output.debug_info().to_string());
                contracts_debug = with_debug.then(|| {
                    let maps: Vec<_> = children.iter().map(|c| c.debug_info()).collect();
                    serde_json::Value::from(maps).to_string()
                });
            }
            Err(errors) => diagnostics.extend(errors),
        }
    }
    serde_json::to_string(&serde_json::json!({
        "artifact": artifact,
        "debug": debug,
        "contracts": contracts,
        "contractsDebug": contracts_debug,
        "diagnostics": located(&analysis, &diagnostics),
    }))
    .map_err(|e| format!("Serialization error: {e}"))
}

/// The test artifact of a virtual project, as `compile_sources_with_diagnostics` compiles a
/// contract: a JSON object with `artifact`, the test artifact as a JSON string or `null` on any
/// error, `contracts`, a JSON array of the artifacts of the contracts its tests or spend groups
/// instantiate, and `diagnostics`. The entry's spend groups and instantiated contracts compile
/// with `optimize`. Tests always compile unoptimized.
#[wasm_bindgen]
pub fn compile_tests_with_diagnostics(
    entry: &str,
    files: &str,
    optimize: Option<bool>,
) -> Result<String, String> {
    let files: BTreeMap<String, String> =
        serde_json::from_str(files).map_err(|e| format!("Invalid source files: {e}"))?;
    let options = crate::CompileOptions {
        optimize: optimize.unwrap_or(true),
    };
    let analysis = pipeline::analyze(entry, &files, false);
    let mut diagnostics = analysis.diagnostics();
    let (mut artifact, mut contracts) = (None, None);
    let failed = diagnostics
        .iter()
        .any(|d| d.severity == crate::Severity::Error);
    if !failed && analysis.contract().is_some() {
        match analysis.compile_tests_with(options, &Default::default()) {
            Ok((output, children)) => {
                let serialized = |e| format!("Serialization error: {e}");
                artifact = Some(serde_json::to_string_pretty(&output).map_err(serialized)?);
                contracts = Some(serde_json::to_string_pretty(&children).map_err(serialized)?);
            }
            Err(errors) => diagnostics.extend(errors),
        }
    }
    serde_json::to_string(&serde_json::json!({
        "artifact": artifact,
        "contracts": contracts,
        "diagnostics": located(&analysis, &diagnostics),
    }))
    .map_err(|e| format!("Serialization error: {e}"))
}

/// `diagnostics` as JSON, each located in its file's text.
fn located(
    analysis: &crate::Analysis,
    diagnostics: &[crate::Diagnostic],
) -> Vec<serde_json::Value> {
    let mut index = HashMap::new();
    diagnostics
        .iter()
        .map(|d| {
            let source = analysis.source(&d.file);
            let lines = source.map(|s| &*index.entry(&d.file).or_insert_with(|| Lines::new(s)));
            diagnostics::to_json_in(d, lines)
        })
        .collect()
}

/// The diagnostics of a virtual project, in the form `compile_sources_with_diagnostics` gives
/// them, without an artifact; a library or abstract contract entry gets its own diagnostics, not
/// the error compiling it as an entry would give. For diagnosing sources while they are edited.
#[wasm_bindgen]
pub fn check_sources(entry: &str, files: &str, optimize: Option<bool>) -> Result<String, String> {
    let files: BTreeMap<String, String> =
        serde_json::from_str(files).map_err(|e| format!("Invalid source files: {e}"))?;
    let options = crate::CompileOptions {
        optimize: optimize.unwrap_or(true),
    };
    let analysis = pipeline::analyze(entry, &files, false);
    let diagnostics = located(&analysis, &analysis.check(options));
    serde_json::to_string(&diagnostics).map_err(|e| format!("Serialization error: {e}"))
}

fn compile_project(
    entry: &str,
    files: &str,
    optimize: Option<bool>,
) -> Result<crate::ContractJson, String> {
    let files = serde_json::from_str(files).map_err(|e| format!("Invalid source files: {e}"))?;
    let options = crate::CompileOptions {
        optimize: optimize.unwrap_or(true),
    };
    pipeline::compile_sources(entry, &files, options)
}

/// The analysis of `entry`, made relative, in the `files` JSON, kept while both stay the same.
fn analyzed(entry: &str, files: &str) -> Result<(String, Rc<crate::Analysis>), String> {
    thread_local! {
        // LIMITATION: caches one project, analyzed apart from `check_sources`; return the symbols
        // from `check_sources` instead if analyzing each edit twice gets too slow for editors.
        static ANALYZED: RefCell<Option<(String, String, Rc<crate::Analysis>)>> =
            Default::default();
    }
    let entry = sources::relative_path(entry).map_err(|error| error.to_string())?;
    let analysis = ANALYZED.with_borrow_mut(|analyzed| match analyzed {
        Some((e, f, analysis)) if *e == entry && f == files => Ok(analysis.clone()),
        _ => {
            let parsed =
                serde_json::from_str(files).map_err(|e| format!("Invalid source files: {e}"))?;
            let analysis = Rc::new(crate::analyze(&entry, &parsed));
            *analyzed = Some((entry.clone(), files.to_string(), analysis.clone()));
            Ok::<_, String>(analysis)
        }
    })?;
    Ok((entry, analysis))
}

/// The symbol at 1-based `line` and UTF-16 `column` of `entry`, for hover, go to definition
/// and highlighting: `{ name, kind, type, at, definition, references }`, each location
/// `{ file, start, end }`, or `null` when no name is there.
#[wasm_bindgen]
pub fn symbol_at(entry: &str, files: &str, line: usize, column: usize) -> Result<String, String> {
    let (entry, analysis) = analyzed(entry, files)?;
    let symbols = analysis.symbols();
    let offset = analysis
        .source(&entry)
        .and_then(|source| diagnostics::offset(source, line, column));
    let Some(definition) = offset.and_then(|offset| symbols.definition_at(&entry, offset)) else {
        return Ok("null".to_string());
    };
    let mut index = HashMap::new();
    let mut location = |file: &str, span: Span| {
        let source = analysis.source(file);
        let lines = source.map(|s| {
            &*index
                .entry(file.to_string())
                .or_insert_with(|| Lines::new(s))
        });
        let [start, end] = diagnostics::range_json(lines, Some(span));
        serde_json::json!({ "file": file, "start": start, "end": end })
    };
    let found = symbols
        .definitions()
        .iter()
        .position(|candidate| ptr::eq(candidate, definition));
    let references: Vec<_> = symbols
        .references()
        .iter()
        .filter(|reference| Some(reference.definition) == found)
        .collect();
    let offset = offset.expect("a definition was found at it");
    let at = references
        .iter()
        .find(|r| r.file == entry && r.span.start <= offset && offset <= r.span.end)
        .map_or(definition.span, |reference| reference.span);
    let at = location(&entry, at);
    let defined = location(&definition.file, definition.span);
    let references: Vec<_> = references
        .iter()
        .map(|reference| location(&reference.file, reference.span))
        .collect();
    Ok(serde_json::json!({
        "name": definition.name,
        "kind": definition.kind.name(),
        "type": definition.ty.as_ref().map(ToString::to_string),
        "at": at,
        "definition": defined,
        "references": references,
    })
    .to_string())
}

/// The names usable at 1-based `line` and UTF-16 `column` of `entry`, for completion:
/// `{ symbols, structs, members }`, where `members` lists a library's or contract's names
/// under the name the entry uses for it, and `structs` gives the fields of each struct the
/// entry sees, under the name it uses for it, then of every struct analyzed under its declared
/// name, since a field's type can name a struct the entry does not see or sees under an alias.
#[wasm_bindgen]
pub fn completions_at(
    entry: &str,
    files: &str,
    line: usize,
    column: usize,
) -> Result<String, String> {
    let (entry, analysis) = analyzed(entry, files)?;
    let symbols = analysis.symbols();
    let offset = analysis
        .source(&entry)
        .and_then(|source| diagnostics::offset(source, line, column))
        .unwrap_or_default();
    let definitions = symbols.definitions();
    let struct_item = |name: &str, definition: &Definition| {
        let fields: Vec<_> = definitions
            .iter()
            .filter(|field| {
                field.owner.as_deref() == Some(definition.name.as_str())
                    && field.file == definition.file
            })
            .map(|field| {
                let ty = field.ty.as_ref().map(ToString::to_string);
                serde_json::json!({ "name": field.name, "type": ty })
            })
            .collect();
        serde_json::json!({ "name": name, "fields": fields })
    };
    let mut names = Vec::new();
    let mut members: BTreeMap<&str, Vec<serde_json::Value>> = Default::default();
    // The structs the entry sees come first, under the names it uses for them, so they win
    // over another file's struct of the same name.
    // ponytail: a field's type names its struct as the declaring file does, so a field whose
    // struct shares its name with one the entry sees completes the entry's, and one whose file
    // imports its struct under an alias completes nothing; give field types in the entry's names
    // if that misleads.
    let mut seen = Vec::new();
    for (name, definition) in symbols.visible_at(&entry, offset) {
        if definition.kind == SymbolKind::Tapscript {
            continue;
        }
        let item = |name: &str| {
            serde_json::json!({
                "name": name,
                "kind": definition.kind.name(),
                "type": definition.ty.as_ref().map(ToString::to_string),
            })
        };
        match name.split_once('.') {
            Some((owner, _)) => members
                .entry(owner)
                .or_default()
                .push(item(&definition.name)),
            None => names.push(item(name)),
        }
        if definition.kind == SymbolKind::Struct {
            seen.push((name, definition));
        }
    }
    let unseen = definitions
        .iter()
        .filter(|definition| definition.kind == SymbolKind::Struct)
        .map(|definition| (definition.name.as_str(), definition))
        .filter(|candidate| !seen.contains(candidate));
    let structs: Vec<_> = seen
        .iter()
        .copied()
        .chain(unseen)
        .map(|(name, definition)| struct_item(name, definition))
        .collect();
    Ok(serde_json::json!({ "symbols": names, "structs": structs, "members": members }).to_string())
}
