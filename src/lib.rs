//! Arkade compiler library: compiles, analyzes and checks Arkade contracts into JSON artifacts.
#![deny(clippy::exit, clippy::print_stderr, clippy::print_stdout)]
use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::fmt;
use std::path::{Path, PathBuf};
mod back;
pub mod diagnostics;
mod error;
mod front;
mod language;
mod middle;
mod options;
mod pipeline;
mod products;
mod support;
pub mod vm;

#[cfg(feature = "wasm")]
pub mod wasm;

pub use front::lints;
pub use front::syntax::ast;
pub use products::artifact;
pub use products::editor::symbols;

/// The optimizer's peephole rewrites, exposed so that `tools/superopt` can prove them.
#[doc(hidden)]
pub use back::arkade_script::rules::TABLES;
pub use back::stack_machine::peephole::{Domain, Rule};
pub use diagnostics::{Diagnostic, Severity, Span};
pub use front::syntax::ast::{Contract, Expression, Function, Parameter, StructDefinition};
pub use language::types::ArkType;
pub use options::CompileOptions;
pub use pipeline::Analysis;
pub use products::artifact::{ContractJson, WitnessElement};

/// A failed `compile*` call, which displays the error located in its file.
#[derive(Clone)]
pub struct Error(String);

/// The message's `Debug`, as a `main` returning `Box<dyn std::error::Error>` prints it.
impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl StdError for Error {}

/// Compile one in-memory source file, with default options, into a serializable artifact.
/// The source is compiled as `main.ark`, so it cannot import other files; use
/// [`compile_sources`] for that. The error locates every type, validation and lint error, joined
/// by `; `, or else the parse or code generation error that stopped compilation.
///
/// # Example
///
/// ```ignore
/// use arkade_compiler::compile;
///
/// let source_code = r#"
/// contract Example(pubkey owner, int exit) {
///     function spend(signature ownerSig) {
///         require(checkSig(ownerSig, owner));
///     }
///
///     function unilateral(signature ownerSig) tapscript {
///         require(older(exit));
///         require(checkSig(ownerSig, owner));
///     }
/// }"#;
///
/// let result = compile(source_code);
/// assert!(result.is_ok());
///
/// // Serialize to JSON
/// let json = serde_json::to_string_pretty(&result.unwrap()).unwrap();
/// println!("{}", json);
/// ```
pub fn compile(source_code: &str) -> Result<ContractJson, Error> {
    pipeline::compile(source_code).map_err(Error)
}

/// Compile an entry file and its imports from the filesystem.
pub fn compile_file(path: impl AsRef<Path>) -> Result<ContractJson, Error> {
    compile_file_with_options(path, CompileOptions::default())
}

/// Compile an entry file and its imports with per-call options.
pub fn compile_file_with_options(
    path: impl AsRef<Path>,
    options: CompileOptions,
) -> Result<ContractJson, Error> {
    pipeline::compile_file(path.as_ref(), options).map_err(Error)
}

/// Compile an entry file from an in-memory map of relative paths to source text.
pub fn compile_sources(
    entry: &str,
    files: &BTreeMap<String, String>,
) -> Result<ContractJson, Error> {
    pipeline::compile_sources(entry, files, CompileOptions::default()).map_err(Error)
}

/// Compile in-memory sources with per-call options.
pub fn compile_sources_with_options(
    entry: &str,
    files: &BTreeMap<String, String>,
    options: CompileOptions,
) -> Result<ContractJson, Error> {
    pipeline::compile_sources(entry, files, options).map_err(Error)
}

/// Parse, resolve imports, type and validate `entry` from an in-memory map of
/// relative paths to source text, without generating code. Its diagnostics,
/// typed AST and artifact all come from this one analysis.
///
/// ```
/// let files = std::collections::BTreeMap::from([(
///     "main.ark".to_string(),
///     "contract C(pubkey owner) { function spend(signature s) { require(checkSig(s, owner)); } }"
///         .to_string(),
/// )]);
/// let analysis = arkade_compiler::analyze("main.ark", &files);
/// assert!(analysis.diagnostics().is_empty());
/// assert_eq!(analysis.contract().unwrap().name, "C");
/// let artifact = analysis.compile(Default::default()).unwrap();
/// assert_eq!(artifact.name, "C");
/// ```
pub fn analyze(entry: &str, files: &BTreeMap<String, String>) -> Analysis {
    pipeline::analyze(entry, files, true)
}

/// [`analyze`] for an entry file and its imports on the filesystem; diagnostics name files by
/// absolute path.
pub fn analyze_file(path: impl AsRef<Path>) -> Analysis {
    pipeline::analyze_file(path.as_ref(), &[], true)
}

/// [`analyze_file`], looking an import that does not start with `./` or `../`, and names no
/// file next to its importing file, up under each of `include_paths` in order, as
/// `arkadec --include-path` does. Compile the artifact with [`Analysis::compile`].
pub fn analyze_file_with_include_paths(
    path: impl AsRef<Path>,
    include_paths: &[PathBuf],
) -> Analysis {
    pipeline::analyze_file(path.as_ref(), include_paths, true)
}

/// Every parse, validation and type diagnostic for `entry`, without writing
/// an artifact. Unlike the `compile_*` functions, this does not stop at the
/// first error: independent problems in `entry` each get their own entry.
/// Code generation, which runs only when those pass, reports its first error.
/// Diagnostics from imports name the imported file. `entry` may be a library
/// or abstract contract file.
pub fn check(entry: &str, files: &BTreeMap<String, String>) -> Vec<Diagnostic> {
    pipeline::check_sources(entry, files)
}

/// Every builtin function and `tx`/`this` member as JSON: its parameters, its result or type,
/// and its docs. Builtins and properties come from the tables the compiler itself reads.
pub fn builtin_docs() -> String {
    language::builtins::docs()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    fn assert_module_headers(directory: &Path) {
        for entry in fs::read_dir(directory).expect("src/ and its subdirectories are readable") {
            let path = entry.expect("src/ entries are readable").path();
            if path.is_dir() {
                assert_module_headers(&path);
            } else if path.extension().is_some_and(|extension| extension == "rs")
                // A `tests.rs` holds the unit tests of the module beside it, whose header covers it.
                && path.file_name().is_some_and(|name| name != "tests.rs")
            {
                let source = fs::read_to_string(&path).expect("Rust sources are UTF-8");
                assert!(
                    source.starts_with("//!"),
                    "{} has no //! header",
                    path.display()
                );
            }
        }
    }

    #[test]
    fn every_module_starts_with_a_header() {
        assert_module_headers(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"));
    }
}
