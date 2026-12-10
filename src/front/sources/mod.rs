//! Program loading: reads an entry file and its imports, resolves names across files,
//! and prepares each module once, producing an [`Analysis`] that reports diagnostics and emits
//! the entry's artifact. Imports are acyclic. Each module's AST names every struct, contract and
//! library by the name its file uses, which is unique in that file; code a module takes from an
//! import is renamed to those names.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{self, Component, Path, PathBuf};
use std::{error, fmt, fs, iter, mem};

use crate::back;
use crate::diagnostics::codes;
use crate::diagnostics::{self, Diagnostic, Severity, Span};
use crate::error::{CompileError, InternalError};
use crate::front::constants::legacy_ast_folding;
use crate::front::lints::{Level, Levels, Lints};
use crate::front::prepare;
use crate::front::program;
use crate::front::rules;
use crate::front::syntax::ast;
use crate::front::syntax::ast::{Contract, ExprKind, Expression, LocatedStatement, Statement};
use crate::front::syntax::parser;
use crate::front::syntax::parser::ParseError;
use crate::language::types::ArkType;
use crate::pipeline;
use crate::products::artifact::hash;
use crate::products::artifact::{ContractJson, SourceBundle};
use crate::symbols::Symbols;

mod inheritance;
mod instance;
mod oracle;
mod scope;

const MAX_IMPORT_DEPTH: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LoadError {
    SourceNotFound {
        path: String,
    },
    Unreadable {
        path: String,
        message: String,
    },
    AbsolutePath {
        message: String,
    },
    DuplicateSourcePath {
        path: String,
    },
    SourcePathNotRelative {
        path: String,
    },
    PathEscapesRoot {
        path: String,
    },
    NotArkFile {
        path: String,
    },
    PathNotUtf8,
    ImportNotRelative {
        import: String,
    },
    ImportNotFound {
        import: String,
        searched: Vec<String>,
    },
    ImportNotReproducible {
        import: String,
        path: String,
        bundled: String,
    },
    SourcePathShared {
        import: String,
        path: String,
        other: String,
        bundled: String,
    },
    CircularImport {
        chain: Vec<String>,
        path: String,
    },
    ImportTooDeep,
    LibraryEntry,
    AbstractEntry,
    DependencyFails {
        name: String,
        message: String,
    },
    ReservedContractName {
        name: String,
    },
    DuplicateDeclaration {
        name: String,
        declarations: Box<[Declaration; 2]>,
        imported: bool,
    },
    ImportedTwice {
        name: String,
        import: String,
        local: String,
    },
    ReservedAlias {
        name: String,
    },
    ArtifactNameClash {
        kind: &'static str,
        name: String,
        declarations: Box<[Declaration; 2]>,
    },
    ShadowsContract {
        name: String,
    },
    UnknownType {
        name: String,
        import: Option<Unlisted>,
    },
    UnknownContract {
        name: String,
        import: Option<Unlisted>,
    },
    UnknownImport {
        name: String,
        import: String,
        suggestion: Option<String>,
    },
    UnknownFunction {
        name: String,
    },
    NotStaticFunction {
        name: String,
    },
    QualifiedVirtualCall {
        name: String,
        member: String,
    },
    PrivateLibraryFunction {
        name: String,
    },
    UnknownConstant {
        name: String,
    },
    NotStructType {
        name: String,
    },
    LibraryInstantiated {
        name: String,
    },
    AbstractInstantiated {
        name: String,
    },
    SelfInstantiation {
        name: String,
    },
    ConstructorArgumentCount {
        contract: String,
        expected: usize,
        got: usize,
    },
    ConstructorArgumentType {
        contract: String,
        parameter: String,
        expected: ast::TypeName,
        got: String,
    },
    Inheritance(inheritance::InheritanceError),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoadError::SourceNotFound { path } => write!(
                f,
                "source file '{path}' not found; imports require source files supplied with the entry"
            ),
            LoadError::Unreadable { path, message } => write!(f, "cannot read '{path}': {message}"),
            LoadError::AbsolutePath { message } => f.write_str(message),
            LoadError::DuplicateSourcePath { path } => write!(f, "duplicate source path '{path}'"),
            LoadError::SourcePathNotRelative { path } => write!(
                f,
                "source path '{path}' must be a relative .ark path using '/'"
            ),
            LoadError::PathEscapesRoot { path } => write!(f, "path '{path}' escapes the source root"),
            LoadError::NotArkFile { path } => {
                write!(f, "source path '{path}' must have .ark extension")
            }
            LoadError::PathNotUtf8 => f.write_str("source paths must be UTF-8"),
            LoadError::ImportNotRelative { import } => write!(
                f,
                "import '{import}' must be a relative .ark path using '/'"
            ),
            LoadError::ImportNotFound { import, searched } => write!(
                f,
                "import '{import}' not found; looked for '{}'",
                searched.join("', '")
            ),
            LoadError::ImportNotReproducible {
                import,
                path,
                bundled,
            } => write!(
                f,
                "import '{import}' reaches '{path}', which is '{bundled}' in the artifact's source, where the import would not reach it; import each file through one path"
            ),
            LoadError::SourcePathShared {
                import,
                path,
                other,
                bundled,
            } => write!(
                f,
                "import '{import}' reaches '{path}', but '{other}' is also '{bundled}' in the artifact's source, which holds one file per path; rename or move one of them"
            ),
            LoadError::CircularImport { chain, path } => {
                write!(f, "circular import: {} -> {path}", chain.join(" -> "))
            }
            LoadError::ImportTooDeep => {
                write!(f, "import depth exceeds {MAX_IMPORT_DEPTH} files")
            }
            LoadError::LibraryEntry => {
                f.write_str("entry file must declare a contract, not a library")
            }
            LoadError::AbstractEntry => f.write_str(
                "entry file must declare a contract, not an abstract contract, which is only extended",
            ),
            LoadError::DependencyFails { name, message } => {
                write!(f, "contract '{name}' does not compile on its own: {message}")
            }
            LoadError::ReservedContractName { name } => {
                write!(f, "contract name '{name}' is reserved")
            }
            LoadError::DuplicateDeclaration {
                name,
                declarations,
                imported,
            } => {
                let [previous, current] = &**declarations;
                if previous.1 == *name && current.1 == *name {
                    let (previous, current) = (&previous.0, &current.0);
                    write!(f, "duplicate declaration '{name}' in '{previous}' and '{current}'")?;
                } else {
                    let [previous, current] = [previous, current].map(declaration);
                    write!(f, "duplicate name '{name}' for {previous} and {current}")?;
                }
                match imported {
                    true => f.write_str("; import one of them under another name with `as`"),
                    false => Ok(()),
                }
            }
            LoadError::ImportedTwice {
                name,
                import,
                local,
            } => write!(f, "'{name}' from '{import}' is already imported as '{local}'"),
            LoadError::ReservedAlias { name } => write!(f, "alias '{name}' is reserved"),
            LoadError::ArtifactNameClash {
                kind,
                name,
                declarations,
            } => {
                let [first, second] = declarations.each_ref().map(declaration);
                write!(
                    f,
                    "two {kind} would be named '{name}' in the artifact: {first} and {second}; import one of them in this file under another name with `as`"
                )
            }
            LoadError::ShadowsContract { name } => {
                write!(f, "binding '{name}' shadows a contract namespace")
            }
            LoadError::UnknownType { name, import: None } => {
                write!(f, "unknown type '{name}'; import its defining file")
            }
            LoadError::UnknownContract { name, import: None } => {
                write!(f, "unknown contract '{name}'; import its defining file")
            }
            LoadError::UnknownType {
                name,
                import: Some((import, alias)),
            }
            | LoadError::UnknownContract {
                name,
                import: Some((import, alias)),
            } => match alias {
                Some(alias) => write!(f, "'{name}' is imported from '{import}' as '{alias}'"),
                None => write!(f, "'{name}' is not in the list of names imported from '{import}'"),
            },
            LoadError::UnknownImport {
                name,
                import,
                suggestion,
            } => {
                write!(f, "'{import}' declares no struct, contract or library '{name}'")?;
                match suggestion {
                    Some(suggestion) => write!(f, "; did you mean '{suggestion}'?"),
                    None => Ok(()),
                }
            }
            LoadError::UnknownFunction { name } => write!(f, "unknown function '{name}'"),
            LoadError::NotStaticFunction { name } => write!(f, "'{name}' is not a static function"),
            LoadError::QualifiedVirtualCall { name, member } => write!(
                f,
                "'{name}' names a virtual function of this contract, which a contract extending it \
                 may replace; call it as '{member}(...)'"
            ),
            LoadError::PrivateLibraryFunction { name } => {
                write!(f, "library function '{name}' is private")
            }
            LoadError::UnknownConstant { name } => write!(f, "unknown constant '{name}'"),
            LoadError::NotStructType { name } => write!(f, "'{name}' is not a struct type"),
            LoadError::LibraryInstantiated { name } => {
                write!(f, "library '{name}' cannot be instantiated")
            }
            LoadError::AbstractInstantiated { name } => write!(
                f,
                "abstract contract '{name}' cannot be instantiated; instantiate a contract that extends it"
            ),
            LoadError::SelfInstantiation { name } => write!(
                f,
                "contract '{name}' cannot instantiate itself, since its address would depend on itself; to keep funds in this contract, compare against the input's own script, e.g. `tx.outputs[0].script == tx.input.current.script`"
            ),
            LoadError::ConstructorArgumentCount {
                contract,
                expected,
                got,
            } => write!(
                f,
                "constructor '{contract}' expects {expected} arguments, got {got}"
            ),
            LoadError::ConstructorArgumentType {
                contract,
                parameter,
                expected,
                got,
            } => write!(
                f,
                "constructor '{contract}' argument '{parameter}' expects {expected}, got {got}"
            ),
            LoadError::Inheritance(error) => error.fmt(f),
        }
    }
}

impl error::Error for LoadError {}

/// A struct, contract or library: the file that declares it, and its declared name.
type Declaration = (String, String);

/// The import of a name a file does not see: its path as written, and the name the file imports
/// it under instead, if any.
type Unlisted = (String, Option<String>);

/// `'Name' in 'file'`, for messages.
fn declaration((path, name): &Declaration) -> String {
    format!("'{name}' in '{path}'")
}

// Dependency definitions are copied per module; use a shared symbol table if quadratic copying becomes costly.
struct Module {
    /// The file's own declarations, typed, with the structs and helpers its imports reach.
    contract: Contract,
    /// When the contract extends abstract contracts, `contract` with the members it inherits:
    /// what code generation compiles, and the static helpers an importer copies.
    // TODO(ir): goes with `instance::inherit`, which builds it, once emission reads the HIR.
    merged: Option<Contract>,
    structs: HashSet<String>,
    /// The declaration each struct, contract and library name in `contract` stands for: the
    /// file's own, those its imports make visible, and those it reaches only through them.
    names: BTreeMap<String, Declaration>,
    /// Each name in `names` standing in for a declared name that another declaration takes in
    /// this file, with the import that reaches it, as written, and its span.
    renamed: HashMap<String, (String, Span)>,
    lints: Lints,
    leaves: Vec<back::tapscript::CheckedLeaf>,
}

impl Module {
    /// The names the file declares, which an import can list: its structs in declaration order,
    /// then its contract or library.
    fn declared(&self) -> impl Iterator<Item = &String> {
        let contract = Some(&self.contract.name).filter(|name| !name.is_empty());
        let structs = self.contract.structs.iter().map(|s| &s.name);
        structs
            .filter(|name| self.structs.contains(*name))
            .chain(contract)
    }
}

/// `load()`'s failure: one error, or the diagnostics `prepare::prepare` collected for one
/// file, which may be in the files it inherits from.
pub(crate) enum LoadFailure {
    Message(CompileError),
    /// A diagnostic, and the string the `compile_*` functions return.
    Located(Box<Diagnostic>, String),
    Diagnostics(Vec<Diagnostic>),
}

impl From<LoadError> for LoadFailure {
    fn from(error: LoadError) -> Self {
        LoadFailure::Message(error.into())
    }
}

impl From<CompileError> for LoadFailure {
    fn from(error: CompileError) -> Self {
        LoadFailure::Message(error)
    }
}

/// A program after parsing, import resolution, typing and validation, before code generation.
pub struct Analysis {
    entry: String,
    loaded: Result<Loaded, LoadFailure>,
    /// The text of every file read, by the path diagnostics and symbols name it with.
    sources: BTreeMap<String, String>,
    symbols: Symbols,
    /// Each file's path in the artifact's `source` bundle, where it is not the path it is read by.
    paths: BTreeMap<String, String>,
}

impl Analysis {
    /// Load `entry` and the files it imports, each found by `resolve(importer, import)`.
    fn load(
        entry: String,
        mut read: impl FnMut(&str) -> Result<String, LoadError>,
        mut resolve: impl FnMut(&str, &str) -> Result<String, LoadError>,
        symbols: bool,
    ) -> Self {
        let mut sources = BTreeMap::new();
        let mut table = Symbols::default();
        let mut record = |path: &str| -> Result<String, LoadError> {
            let source = read(path)?;
            sources.insert(path.to_string(), source.clone());
            Ok(source)
        };
        let mut collected = Collected {
            symbols: symbols.then_some(&mut table),
            program: program::Program::default(),
        };
        let loaded = Loaded::load(&entry, &mut record, &mut resolve, &mut collected);
        let program = collected.program;
        if symbols {
            table.resolve(&program);
        }
        let loaded = loaded.map(|loaded| Loaded { program, ..loaded });
        // TODO(ir): emission still reads the loader's AST, so debug builds check that the HIR
        // names and types what it does.
        if let (true, Ok(loaded)) = (cfg!(debug_assertions), &loaded) {
            loaded.check_hir(&loaded.program);
        }
        Analysis {
            entry,
            loaded,
            sources,
            symbols: table,
            paths: BTreeMap::new(),
        }
    }

    fn failed(entry: &str, error: LoadError) -> Self {
        Analysis {
            entry: entry.to_string(),
            loaded: Err(error.into()),
            sources: BTreeMap::new(),
            symbols: Default::default(),
            paths: BTreeMap::new(),
        }
    }

    /// The HIR of every file loaded, and the entry file's id, when every file checked.
    #[cfg_attr(not(test), expect(dead_code, reason = "emission reads the IR next"))]
    pub(crate) fn program(&self) -> Option<(&program::Program, program::FileId)> {
        let program = &self.loaded.as_ref().ok()?.program;
        Some((program, program.file(&self.entry)?))
    }

    /// Every parse, validation and type diagnostic, warnings included, with each lint at its
    /// own level. Independent problems in the entry file each get their own; diagnostics from
    /// imports name the imported file.
    pub fn diagnostics(&self) -> Vec<Diagnostic> {
        self.diagnostics_with(&Default::default())
    }

    /// [`Analysis::diagnostics`] with each lint at its level in `levels`: allowed lints are
    /// left out and denied ones are errors.
    pub fn diagnostics_with(&self, levels: &Levels) -> Vec<Diagnostic> {
        match &self.loaded {
            Ok(loaded) => loaded.warnings(&self.entry, levels, &self.sources),
            Err(error) => error.diagnostics(&self.entry),
        }
    }

    /// The entry file's typed AST, when it analyzed without errors. A contract that extends
    /// abstract contracts lists only its own members.
    pub fn contract(&self) -> Option<&Contract> {
        let loaded = self.loaded.as_ref().ok()?;
        Some(&loaded.modules[&self.entry].contract)
    }

    /// The text of `file`, named as diagnostics and symbols name it, when analysis read it.
    pub fn source(&self, file: &str) -> Option<&str> {
        self.sources.get(file).map(String::as_str)
    }

    /// The definitions and references of every file that parsed and typed, including files that
    /// failed validation.
    pub fn symbols(&self) -> &Symbols {
        &self.symbols
    }

    /// The diagnostics, and for a contract code generation's first error with `options`, which
    /// finds some problems alone, such as the VM's stack and script limits.
    pub fn check(&self, options: crate::CompileOptions) -> Vec<Diagnostic> {
        self.check_with(options, &Default::default())
    }

    /// [`Analysis::check`] with each lint at its level in `levels`.
    pub fn check_with(&self, options: crate::CompileOptions, levels: &Levels) -> Vec<Diagnostic> {
        let mut diagnostics = self.diagnostics_with(levels);
        let failed = diagnostics.iter().any(|d| d.severity == Severity::Error);
        let deployable = |contract: &Contract| !contract.is_library && !contract.is_abstract;
        if !failed && self.contract().is_some_and(deployable) {
            if let Err(errors) = self.compile_with(options, levels) {
                diagnostics.extend(errors);
            }
        }
        diagnostics
    }

    /// Generate the artifact with each lint at its default level.
    pub fn compile(&self, options: crate::CompileOptions) -> Result<ContractJson, Vec<Diagnostic>> {
        self.compile_with(options, &Default::default())
    }

    /// Generate the artifact. Fails with the analysis errors, the entry file's lints `levels`
    /// denies, or code generation's first error.
    pub fn compile_with(
        &self,
        options: crate::CompileOptions,
        levels: &Levels,
    ) -> Result<ContractJson, Vec<Diagnostic>> {
        self.compile_with_contracts(options, levels)
            .map(|(artifact, _)| artifact)
    }

    /// [`Analysis::compile_with`], with the artifact of every contract the entry instantiates,
    /// directly or through another one, once per `codeHash`, in name order. Each is the artifact
    /// that contract's file compiles to as the entry, with the same include paths, so it has the
    /// `codeHash` its parent pins and its `source` holds only the files it reaches.
    pub fn compile_with_contracts(
        &self,
        options: crate::CompileOptions,
        levels: &Levels,
    ) -> Result<(ContractJson, Vec<ContractJson>), Vec<Diagnostic>> {
        let loaded = self
            .loaded
            .as_ref()
            .map_err(|error| error.diagnostics(&self.entry))?;
        let mut contracts = BTreeMap::new();
        let artifact = loaded
            .emit(
                &self.entry,
                &self.sources,
                &self.paths,
                options,
                levels,
                &mut contracts,
            )
            .map_err(|error| match error {
                EmitError::Entry(error) => vec![Diagnostic::error(&self.entry, error.to_string())],
                EmitError::Lints(errors) => errors,
                EmitError::Code(error) => vec![error.diagnostic(&self.entry)],
            })?;
        let mut contracts: Vec<_> = contracts.into_values().collect();
        contracts.sort_by(|a, b| a.name.cmp(&b.name));
        let mut hashes = HashSet::new();
        contracts.retain(|contract| hashes.insert(contract.code_hash.clone()));
        Ok((artifact, contracts))
    }

    /// `compile`, failing with the message the `compile_*` functions return.
    fn compile_message(&self, options: crate::CompileOptions) -> Result<ContractJson, String> {
        let loaded = self
            .loaded
            .as_ref()
            .map_err(|error| error.message(&self.sources))?;
        loaded
            .emit(
                &self.entry,
                &self.sources,
                &self.paths,
                options,
                &Default::default(),
                &mut BTreeMap::new(),
            )
            .map_err(|error| match error {
                EmitError::Entry(error) => format!("{}: {error}", self.entry),
                EmitError::Lints(errors) => render(&errors, &self.sources),
                EmitError::Code(error) => {
                    let file = error.file.as_deref().unwrap_or(&self.entry);
                    let source = self.sources.get(file).map_or("", String::as_str);
                    let message = diagnostics::located(&error.to_string(), error.span, source);
                    match &error.file {
                        Some(file) => format!("{file}: {message}"),
                        None => message,
                    }
                }
            })
    }
}

impl LoadFailure {
    fn diagnostics(&self, entry: &str) -> Vec<Diagnostic> {
        match self {
            LoadFailure::Diagnostics(diagnostics) => diagnostics.clone(),
            LoadFailure::Located(diagnostic, _) => vec![(**diagnostic).clone()],
            // An error `load` has not located is about the entry itself, such as reading it.
            LoadFailure::Message(error) => vec![Diagnostic::error(entry, error.to_string())],
        }
    }

    /// The string the `compile_*` functions return, with each file's text in `sources`.
    fn message(&self, sources: &BTreeMap<String, String>) -> String {
        match self {
            LoadFailure::Message(error) => error.to_string(),
            LoadFailure::Located(_, message) => message.clone(),
            LoadFailure::Diagnostics(diagnostics) => render(diagnostics, sources),
        }
    }
}

/// [`diagnostics::render_errors`] for errors in several files: each run of one file's errors
/// after the file's path, against its text in `sources`.
fn render(diagnostics: &[Diagnostic], sources: &BTreeMap<String, String>) -> String {
    let runs = diagnostics.chunk_by(|a, b| a.file == b.file);
    let runs = runs.filter(|run| run.iter().any(|d| d.severity == Severity::Error));
    let runs = runs.map(|run| {
        let file = &run[0].file;
        let source = sources.get(file).map_or("", String::as_str);
        format!("{file}: {}", diagnostics::render_errors(run, source))
    });
    runs.collect::<Vec<_>>().join("; ")
}

/// Analyze `entry` and its imports from an in-memory map of relative paths to source text,
/// collecting their symbols when `symbols`. `entry` may be a library or abstract contract file.
pub(crate) fn analyze(entry: &str, files: &BTreeMap<String, String>, symbols: bool) -> Analysis {
    let entry = match relative_path(entry) {
        Ok(entry) => entry,
        Err(e) => return Analysis::failed(entry, e),
    };
    let files = match normalize_files(files) {
        Ok(files) => files,
        Err(e) => return Analysis::failed(&entry, e),
    };
    let read = |path: &str| {
        files
            .get(path)
            .cloned()
            .ok_or_else(|| LoadError::SourceNotFound {
                path: path.to_string(),
            })
    };
    let resolve = |importer: &str, import: &str| resolve_in(&files, importer, import);
    Analysis::load(entry, read, resolve, symbols)
}

/// Analyze the entry file at `path` and its imports from the filesystem. An import that is not
/// relative and names no file next to its importer is looked up under each of `include_paths`.
pub(crate) fn analyze_file(path: &Path, include_paths: &[PathBuf], symbols: bool) -> Analysis {
    let entry = path::absolute(path)
        .map_err(|e| LoadError::AbsolutePath {
            message: e.to_string(),
        })
        .and_then(|absolute| normalize(&absolute));
    let read = |path: &str| {
        fs::read_to_string(path).map_err(|e| LoadError::Unreadable {
            path: path.to_string(),
            message: e.to_string(),
        })
    };
    // The bundle path of each file found under an include path, or imported from one.
    let mut included: HashMap<String, String> = HashMap::new();
    let resolve = |importer: &str, import: &str| {
        let mut path = import_path(importer, import)?;
        // Below an include path, a file imports as from the root of `files`, so it cannot leave it.
        let mut bundled = included
            .get(importer)
            .map(|name| import_path(name, import))
            .transpose()?;
        if !is_relative(import) && !Path::new(&path).is_file() {
            if let Ok(name) = normalize(Path::new(import)) {
                let found = include_paths.iter().find_map(|dir| {
                    let file = normalize(&path::absolute(dir.join(&name)).ok()?).ok()?;
                    Path::new(&file).is_file().then_some(file)
                });
                match found {
                    Some(file) => (path, bundled) = (file, Some(name)),
                    None if !include_paths.is_empty() => {
                        let mut searched = vec![path];
                        searched.extend(
                            include_paths
                                .iter()
                                .map(|dir| dir.join(&name).to_string_lossy().into_owned()),
                        );
                        return Err(LoadError::ImportNotFound {
                            import: import.to_string(),
                            searched,
                        });
                    }
                    None => {}
                }
            }
        }
        if let Some(bundled) = bundled {
            included.entry(path.clone()).or_insert(bundled);
        }
        Ok(path)
    };
    let entry = match entry {
        Ok(entry) => entry,
        Err(error) => return Analysis::failed(&path.to_string_lossy(), error),
    };
    let mut analysis = Analysis::load(entry, read, resolve, symbols);
    if let Ok(loaded) = &analysis.loaded {
        match bundle_paths(&analysis.entry, &analysis.sources, &included, loaded) {
            Ok(paths) => analysis.paths = paths,
            Err(error) => analysis.loaded = Err(error),
        }
    }
    analysis
}

/// Each file's path in the artifact's `source` bundle: its path in `included`, or else below the
/// folder holding every other file. Fails on an import that the bundle would resolve to another
/// file, as when two files would share a path.
fn bundle_paths(
    entry: &str,
    sources: &BTreeMap<String, String>,
    included: &HashMap<String, String>,
    loaded: &Loaded,
) -> Result<BTreeMap<String, String>, LoadFailure> {
    let paths = bundle_keys(entry, sources, included);
    if !included.is_empty() {
        // The file each bundle path holds, the entry's first.
        let mut files = BTreeMap::from([(paths[entry].clone(), entry.to_string())]);
        for (path, bundled) in &paths {
            files.entry(bundled.clone()).or_insert_with(|| path.clone());
        }
        for (importer, import, span, path) in &loaded.imports {
            let resolved = resolve_in(&files, &paths[importer], import);
            if resolved.ok().and_then(|bundled| files.get(&bundled)) != Some(path) {
                let (import, path) = (import.clone(), path.clone());
                let bundled = paths[&path].replace('\\', "/");
                let other = files[&paths[&path]].clone();
                let error = if other != path {
                    LoadError::SourcePathShared {
                        import,
                        path,
                        other,
                        bundled,
                    }
                } else {
                    LoadError::ImportNotReproducible {
                        import,
                        path,
                        bundled,
                    }
                };
                let error = CompileError::from(error).at(*span);
                return Err(locate(importer, &sources[importer], error, None));
            }
        }
    }
    Ok(paths
        .into_iter()
        .map(|(path, bundled)| (path, bundled.replace('\\', "/")))
        .collect())
}

/// [`bundle_paths`] without the check, with the platform's separators.
fn bundle_keys(
    entry: &str,
    sources: &BTreeMap<String, String>,
    included: &HashMap<String, String>,
) -> BTreeMap<String, String> {
    let mut base = Path::new(entry)
        .parent()
        .expect("absolute entry")
        .to_path_buf();
    for path in sources.keys().filter(|path| !included.contains_key(*path)) {
        while !Path::new(path).starts_with(&base) {
            base.pop();
        }
    }
    sources
        .keys()
        .map(|path| {
            let bundled = included.get(path).cloned().unwrap_or_else(|| {
                let relative = Path::new(path).strip_prefix(&base).expect("common root");
                relative.to_string_lossy().into_owned()
            });
            (path.clone(), bundled)
        })
        .collect()
}

pub(crate) fn check_sources(entry: &str, files: &BTreeMap<String, String>) -> Vec<Diagnostic> {
    analyze(entry, files, false).check(Default::default())
}

pub(crate) fn compile_sources(
    entry: &str,
    files: &BTreeMap<String, String>,
    options: crate::CompileOptions,
) -> Result<ContractJson, String> {
    analyze(entry, files, false).compile_message(options)
}

fn normalize_files(
    files: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, LoadError> {
    let mut normalized = BTreeMap::new();
    for (path, source) in files {
        let path = relative_path(path)?;
        if normalized.insert(path.clone(), source.clone()).is_some() {
            return Err(LoadError::DuplicateSourcePath { path });
        }
    }
    Ok(normalized)
}

pub(crate) fn compile_file(
    path: &Path,
    options: crate::CompileOptions,
) -> Result<ContractJson, String> {
    analyze_file(path, &[], false).compile_message(options)
}

pub(crate) fn relative_path(path: &str) -> Result<String, LoadError> {
    if path.starts_with('/') || path.contains('\\') || path.contains(':') {
        return Err(LoadError::SourcePathNotRelative {
            path: path.to_string(),
        });
    }
    normalize(Path::new(path))
}

fn normalize(path: &Path) -> Result<String, LoadError> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err(LoadError::PathEscapesRoot {
                        path: path.display().to_string(),
                    });
                }
            }
            _ => normalized.push(component),
        }
    }
    if normalized
        .extension()
        .is_none_or(|extension| extension != "ark")
    {
        return Err(LoadError::NotArkFile {
            path: path.display().to_string(),
        });
    }
    normalized
        .into_os_string()
        .into_string()
        .map_err(|_| LoadError::PathNotUtf8)
}

fn import_path(importer: &str, import: &str) -> Result<String, LoadError> {
    if import.starts_with('/') || import.contains('\\') || import.contains(':') {
        return Err(LoadError::ImportNotRelative {
            import: import.to_string(),
        });
    }
    normalize(
        &Path::new(importer)
            .parent()
            .unwrap_or(Path::new(""))
            .join(import),
    )
}

/// Whether `import` is relative, and so resolves only next to its importer.
fn is_relative(import: &str) -> bool {
    import.starts_with("./") || import.starts_with("../")
}

/// The key of `files` that `import` in `importer` names: the path next to the importer, or, for
/// an import that is not relative and names no file there, its path from the root of `files`
/// when that is a file.
fn resolve_in(
    files: &BTreeMap<String, String>,
    importer: &str,
    import: &str,
) -> Result<String, LoadError> {
    let path = import_path(importer, import)?;
    if is_relative(import) || files.contains_key(&path) {
        return Ok(path);
    }
    let root = normalize(Path::new(import)).ok();
    Ok(root.filter(|root| files.contains_key(root)).unwrap_or(path))
}

/// What loading records of each file that parses, whether or not it checks.
struct Collected<'a> {
    /// The definitions in each file, when an editor asked for them.
    symbols: Option<&'a mut Symbols>,
    program: program::Program,
}

struct Loaded {
    modules: BTreeMap<String, Module>,
    /// Each import as its importer, its text and span, and the path it resolved to.
    imports: Vec<(String, String, Span, String)>,
    program: program::Program,
}

enum EmitError {
    /// The entry declares no contract to compile, as a library or an abstract contract does.
    Entry(LoadError),
    Lints(Vec<Diagnostic>),
    Code(CompileError),
}

impl Loaded {
    /// Load `entry` and its imports, recording each file that parses in `collected`.
    fn load(
        entry: &str,
        read: &mut impl FnMut(&str) -> Result<String, LoadError>,
        resolve: &mut impl FnMut(&str, &str) -> Result<String, LoadError>,
        collected: &mut Collected,
    ) -> Result<Self, LoadFailure> {
        let mut loaded = Loaded {
            modules: BTreeMap::new(),
            imports: Vec::new(),
            program: program::Program::default(),
        };
        let active = &mut Vec::new();
        load(entry, entry, read, resolve, &mut loaded, active, collected)?;
        Ok(loaded)
    }

    /// The lint diagnostics at `levels` of the modules among `files`, the entry's first. A
    /// finding in a body that several modules check, as an abstract contract and each contract
    /// inheriting from it do, is reported once: by the entry when it has it, at its level, and not
    /// at all when that allows it.
    fn warnings(
        &self,
        entry: &str,
        levels: &Levels,
        files: &BTreeMap<String, String>,
    ) -> Vec<Diagnostic> {
        let others = self.modules.keys().filter(|path| *path != entry);
        let paths = iter::once(entry).chain(others.map(String::as_str));
        let mut seen = HashSet::new();
        let mut warnings = Vec::new();
        for path in paths.filter(|path| files.contains_key(*path)) {
            let imported = path != entry;
            let mut sites = Vec::new();
            for (diagnostic, level) in self.modules[path].lints.diagnostics(path, levels, imported)
            {
                let site = (diagnostic.file.clone(), diagnostic.span, diagnostic.lint);
                if seen.contains(&site) {
                    continue;
                }
                // What the entry allows counts as seen; another module's allowed findings do not.
                if level != Level::Allow || !imported {
                    sites.push(site);
                }
                if level != Level::Allow {
                    warnings.push(diagnostic);
                }
            }
            // A module's own findings at one site are each reported.
            seen.extend(sites);
        }
        warnings
    }

    /// `files` are the sources of the modules `entry` reaches, `paths` their bundle paths where
    /// those differ, and `contracts` the artifact of each contract compiled so far for this
    /// artifact, by path.
    fn emit(
        &self,
        entry: &str,
        files: &BTreeMap<String, String>,
        paths: &BTreeMap<String, String>,
        options: crate::CompileOptions,
        levels: &Levels,
        contracts: &mut BTreeMap<String, ContractJson>,
    ) -> Result<ContractJson, EmitError> {
        let root = &self.modules[entry];
        let contract = root.merged.as_ref().unwrap_or(&root.contract);
        if root.contract.is_library {
            return Err(EmitError::Entry(LoadError::LibraryEntry));
        }
        if root.contract.is_abstract {
            return Err(EmitError::Entry(LoadError::AbstractEntry));
        }
        let lints = self.warnings(entry, levels, files);
        let denied: Vec<_> = lints
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .cloned()
            .collect();
        if !denied.is_empty() {
            return Err(EmitError::Lints(denied));
        }
        let bundled = |path: &str| paths.get(path).cloned().unwrap_or_else(|| path.to_string());
        let bundle = SourceBundle {
            entry: bundled(entry),
            files: files
                .iter()
                .map(|(path, source)| (bundled(path), source.clone()))
                .collect(),
        };
        let mut lines = HashMap::new();
        let warnings = lints
            .into_iter()
            .map(|warning| {
                let path = bundled(&warning.file);
                let source = bundle.files.get(&path).map_or("", String::as_str);
                let lines = lines
                    .entry(path.clone())
                    .or_insert_with(|| diagnostics::Lines::new(source));
                let tag = warning.code.as_deref().unwrap_or("general");
                let message = lines.located(&warning.message, warning.span);
                format!("warning[{tag}]: {message} ({path})")
            })
            .collect();
        let file = self.program.file(entry).ok_or_else(|| {
            EmitError::Code(CompileError::from(InternalError::ContractNotLoaded {
                name: entry.to_string(),
            }))
        })?;
        pipeline::emit(
            &self.program,
            file,
            contract,
            &root.leaves,
            bundle,
            warnings,
            options,
            &mut |name| {
                let hash = match root.names.get(name) {
                    Some((path, _)) => {
                        self.code_hash(path, files, paths, options, levels, contracts)
                    }
                    None => Err(InternalError::ContractNotLoaded {
                        name: name.to_string(),
                    }
                    .into()),
                };
                hash.map_err(|error| match instantiation(contract, name) {
                    Some((span, file)) if error.span.is_none() => CompileError {
                        file,
                        ..error.at(span)
                    },
                    _ => error,
                })
            },
        )
        .and_then(|mut json| restore_declared_names(root, &mut json).map(|()| json))
        .map_err(EmitError::Code)
    }

    /// The `codeHash` of the contract declared in `path`, compiled as the entry from the files it
    /// reaches, failing where that compilation fails, with its artifact kept in `contracts` by
    /// path. Imports are acyclic and a contract cannot instantiate itself, so the recursion ends.
    fn code_hash(
        &self,
        path: &str,
        files: &BTreeMap<String, String>,
        paths: &BTreeMap<String, String>,
        options: crate::CompileOptions,
        levels: &Levels,
        contracts: &mut BTreeMap<String, ContractJson>,
    ) -> Result<String, CompileError> {
        if let Some(contract) = contracts.get(path) {
            return Ok(contract.code_hash.clone().expect("emit sets codeHash"));
        }
        let (path, module) = self.modules.get_key_value(path).ok_or_else(|| {
            let name = path.to_string();
            CompileError::from(InternalError::ContractNotLoaded { name })
        })?;
        // The files the contract reaches. On disk, as its own compile keys them, those it reaches
        // through an import found under an include path keep their bundle path, and the others
        // are below their common folder. Where that gives two files one path, its own compile
        // fails, and they keep their paths in this bundle, which holds one file per path.
        // ponytail: scans every import for each file reached, O(files × imports) per contract;
        // index the imports by importer if projects grow to thousands of files. A package file
        // that imports one sibling both relatively and by package path gets a bundle that does not
        // recompile, as its own compile rejects it (#362).
        let mut reached = BTreeMap::new();
        let mut included = HashMap::new();
        let mut pending = vec![(path, false)];
        let mut seen = HashSet::new();
        while let Some((file, through)) = pending.pop() {
            if !seen.insert((file, through)) {
                continue;
            }
            reached.insert(file.clone(), files[file].clone());
            if let Some(bundled) = paths.get(file).filter(|_| through) {
                included.insert(file.clone(), bundled.clone());
            }
            for (_, import, _, dependency) in self.imports.iter().filter(|edge| edge.0 == *file) {
                let found = import_path(file, import).ok().as_ref() != Some(dependency);
                pending.push((dependency, through || found));
            }
        }
        let paths = match paths.is_empty() {
            true => BTreeMap::new(),
            false => {
                let keys: BTreeMap<_, _> = bundle_keys(path, &reached, &included)
                    .into_iter()
                    .map(|(path, bundled)| (path, bundled.replace('\\', "/")))
                    .collect();
                match keys.values().collect::<HashSet<_>>().len() == keys.len() {
                    true => keys,
                    false => reached
                        .keys()
                        .map(|file| (file.clone(), paths[file].clone()))
                        .collect(),
                }
            }
        };
        // Loading prepared this module as an import, without the checks only an entry gets.
        let file = self
            .program
            .file(path)
            .expect("a loaded file is in the HIR");
        let checked = (&self.program, file);
        let compiled = match rules::validate(checked, true).first() {
            Some(issue) => {
                let file = issue.file.as_deref().unwrap_or(path);
                let source = files.get(file).map_or("", String::as_str);
                let message = diagnostics::located(&issue.to_string(), issue.span, source);
                Err(format!("{file}: {message}"))
            }
            None => self
                .emit(path, &reached, &paths, options, levels, contracts)
                .map_err(|error| match error {
                    EmitError::Entry(error) => format!("{path}: {error}"),
                    EmitError::Lints(errors) => render(&errors, files),
                    EmitError::Code(error) => {
                        let file = error.file.as_deref().unwrap_or(path);
                        let source = files.get(file).map_or("", String::as_str);
                        let message = diagnostics::located(&error.to_string(), error.span, source);
                        format!("{file}: {message}")
                    }
                }),
        };
        let artifact = compiled.map_err(|message| {
            CompileError::from(LoadError::DependencyFails {
                name: module.contract.name.clone(),
                message,
            })
        })?;
        let hash = artifact.code_hash.clone().expect("emit sets codeHash");
        contracts.insert(path.clone(), artifact);
        Ok(hash)
    }
}

/// Name each struct and contract in `json`, the artifact of `module`, by its declared name where
/// the module uses a stand-in, so the artifact uses the entry file's names; fail at the import
/// reaching a stand-in when two structs or two contracts would then share a name. The
/// `fingerprint` covers names, so it is recomputed; `codeHash` does not.
fn restore_declared_names(module: &Module, json: &mut ContractJson) -> Result<(), CompileError> {
    let mut names = HashMap::new();
    let structs = json.structs.iter().map(|s| &s.name);
    for (kind, used) in [
        ("structs", structs.collect::<Vec<_>>()),
        ("contracts", json.contracts.keys().collect()),
    ] {
        let mut taken: HashMap<&str, &String> = HashMap::new();
        for local in used {
            let name = match module.renamed.contains_key(local) {
                true => &module.names[local].1,
                false => local,
            };
            if let Some(other) = taken.insert(name, local) {
                let span = module.renamed.get(local).or(module.renamed.get(other));
                let error = LoadError::ArtifactNameClash {
                    kind,
                    name: name.clone(),
                    declarations: Box::new(
                        [&module.names[other], &module.names[local]].map(Clone::clone),
                    ),
                };
                return Err(CompileError::from(error).at(span.expect("one is a stand-in").1));
            }
            if name != local {
                names.insert(local.clone(), name.clone());
            }
        }
    }
    if names.is_empty() {
        return Ok(());
    }
    // The file writes only names it sees, so a stand-in can be only a struct the structs' fields
    // name, or a contract an imported helper instantiates in an Arkade Script.
    for definition in &mut json.structs {
        if let Some(name) = names.get(&definition.name) {
            definition.name = name.clone();
        }
        for field in &mut definition.fields {
            rename_type(&mut field.param_type, &names);
        }
    }
    for group in &mut json.functions {
        for token in group.arkade.iter_mut().flat_map(|arkade| &mut arkade.asm) {
            let child = token.strip_prefix("<CONTRACT:");
            if let Some((local, rest)) = child.and_then(|child| child.split_once('(')) {
                if let Some(name) = names.get(local) {
                    *token = format!("<CONTRACT:{name}({rest}");
                }
            }
        }
    }
    json.contracts = mem::take(&mut json.contracts)
        .into_iter()
        .map(|(local, hash)| (names.get(&local).cloned().unwrap_or(local), hash))
        .collect();
    let updated_at = json.updated_at.take();
    json.fingerprint = None;
    json.fingerprint = Some(hash::sha256(json)?);
    json.updated_at = updated_at;
    Ok(())
}

/// The span of the first `new name(...)` in the functions `contract` compiles, own or inherited:
/// its spend paths, then the helpers they call; with the file an inherited one is in.
fn instantiation(contract: &Contract, name: &str) -> Option<(Span, Option<String>)> {
    let mut compiled: Vec<_> = (contract.functions.iter())
        .filter(|f| contract.has_own_script(f))
        .collect();
    let mut span = None;
    let mut next = 0;
    while let Some(&function) = compiled.get(next) {
        next += 1;
        let mut statements = function.statements.clone();
        let _ = visit_statements(&mut statements, &mut |expression| {
            match &expression.kind {
                ExprKind::ContractInstance { contract_name, .. } if contract_name == name => {
                    span.get_or_insert((expression.span, function.origin.clone()));
                }
                // An imported helper's spans index its own file.
                ExprKind::Call { name: callee, .. }
                    if !compiled.iter().any(|f| f.name == *callee) =>
                {
                    let helper = (contract.functions.iter()).find(|f| f.name == *callee);
                    compiled.extend(helper.filter(|helper| !helper.is_imported()));
                }
                _ => {}
            }
            Ok(())
        });
    }
    span
}

fn load(
    path: &str,
    entry: &str,
    read: &mut impl FnMut(&str) -> Result<String, LoadError>,
    resolve: &mut impl FnMut(&str, &str) -> Result<String, LoadError>,
    loaded: &mut Loaded,
    active: &mut Vec<String>,
    collected: &mut Collected,
) -> Result<(), LoadFailure> {
    if loaded.modules.contains_key(path) {
        return Ok(());
    }
    if active.iter().any(|p| p == path) {
        let chain = active.clone();
        return Err(LoadError::CircularImport {
            chain,
            path: path.to_string(),
        }
        .into());
    }
    // Recursive loading is bounded; use an iterative traversal for deeper projects.
    if active.len() >= MAX_IMPORT_DEPTH {
        return Err(LoadError::ImportTooDeep.into());
    }
    // An unreadable file is an error of the file importing it.
    let source = read(path)?;
    active.push(path.to_string());
    // Each stand-in in this file's AST, with its declared name and the import reaching it.
    let mut stand_ins = HashMap::new();
    let result = (|| -> Result<_, LoadFailure> {
        let source = &source;
        parser::check_pragma(source, env!("CARGO_PKG_VERSION"))
            .map_err(|error| locate(path, source, error, None))?;
        let pairs = parser::try_parse(source).map_err(|error| {
            let diagnostic = parser::parse_error_diagnostic(&error, path, source);
            let error = ParseError::Syntax(Box::new(error));
            LoadFailure::Located(Box::new(diagnostic), format!("{path}: {error}"))
        })?;
        let imports = parser::imports(&pairs).map_err(|error| locate(path, source, error, None))?;
        let mut dependencies = Vec::new();
        // Each dependency's path as its first import spells it, and that import's span.
        let mut spelled = HashMap::new();
        // Each import's dependency, span and the names it selects.
        let mut selections: Vec<(String, Span, parser::Selection)> = Vec::new();
        // LIMITATION: when collecting symbols, a failed import stops loading the rest, though the
        // file's own names are still recorded. Remember failed files, so a diamond of imports
        // does not load one twice, if editors need the later imports' symbols.
        let mut failed = None;
        for (import, span, selection) in imports {
            let at_import = |error: LoadFailure| match error {
                LoadFailure::Message(error) => locate(path, source, error.at(span), None),
                other => other,
            };
            let imported = match resolve(path, &import) {
                Ok(dependency) => {
                    let edge = (path.to_string(), import.clone(), span, dependency.clone());
                    loaded.imports.push(edge);
                    let imported =
                        load(&dependency, entry, read, resolve, loaded, active, collected)
                            .and_then(|()| {
                                let module = &loaded.modules[&dependency];
                                let declared: Vec<_> =
                                    module.declared().map(String::as_str).collect();
                                for name in selection.iter().flatten() {
                                    if !declared.contains(&name.name.as_str()) {
                                        let error = LoadError::UnknownImport {
                                            name: name.name.clone(),
                                            import: import.clone(),
                                            suggestion: codes::closest(&name.name, declared)
                                                .map(str::to_string),
                                        };
                                        return Err(CompileError::from(error).at(name.span).into());
                                    }
                                    if let Some((alias, at)) =
                                        name.alias.as_ref().filter(|(a, _)| reserved(a))
                                    {
                                        let error = LoadError::ReservedAlias {
                                            name: alias.clone(),
                                        };
                                        return Err(CompileError::from(error).at(*at).into());
                                    }
                                }
                                Ok(())
                            });
                    if !dependencies.contains(&dependency) {
                        dependencies.push(dependency.clone());
                        spelled.insert(dependency.clone(), (import.clone(), span));
                    }
                    selections.push((dependency, span, selection));
                    imported
                }
                Err(error) => Err(error.into()),
            };
            match imported.map_err(at_import) {
                Err(error) if collected.symbols.is_some() => {
                    failed = Some(error);
                    break;
                }
                imported => imported?,
            }
        }
        Ok((pairs, dependencies, spelled, selections, failed))
    })()
    // The file is prepared once its imports have loaded, in a frame of its own, so preparing a
    // file does not add to the stack an import chain takes.
    .and_then(|(pairs, dependencies, spelled, selections, mut failed)| {
        let source = &source;
        // The declaration each name this file uses stands for, and the name it uses for each:
        // first the names its imports make visible, then its own, then those it reaches only
        // through its imports.
        let mut names = BTreeMap::new();
        let mut locals = HashMap::new();
        if let Err(error) = import_names(&selections, loaded, &spelled, &mut names, &mut locals) {
            failed.get_or_insert_with(|| locate(path, source, error, None));
        }
        let mut constants = Vec::new();
        for (dependency, module) in dependencies
            .iter()
            .filter_map(|d| Some((d, loaded.modules.get(d)?)))
        {
            let contract = &module.contract;
            let Some(local) = locals.get(&(dependency.clone(), contract.name.clone())) else {
                continue;
            };
            for constant in contract.constants.iter().filter(|c| !c.name.contains('.')) {
                let mut constant = constant.clone();
                constant.name = format!("{local}.{}", constant.name);
                constants.push(constant);
            }
        }
        let parsed = parser::build_ast(pairs, &constants);
        // The HIR evaluates constants itself, so it takes the AST before they are folded.
        let hir_file = parsed.as_ref().ok().map(|contract| {
            collected.program.add(&program::SourceFile {
                path: path.to_string(),
                ast: contract.clone(),
                imports: (selections.iter())
                    .map(|(dependency, _, selection)| (dependency.clone(), selection.clone()))
                    .collect(),
            })
        });
        // A file whose import failed has no bases to check against.
        if let (Some(file), None) = (hir_file, &failed) {
            if let Err(error) = inheritance::check(&collected.program, file) {
                if let Some(symbols) = &mut collected.symbols {
                    symbols.collect(&collected.program, file, &selections);
                }
                return Err(error);
            }
        }
        // The contract this file declares, once it checked against the contracts it extends.
        let extending = hir_file
            .filter(|_| failed.is_none())
            .and_then(|file| collected.program.files[file].contract);
        let inherited = extending.map_or_else(Vec::new, |owner| {
            instance::constants(&collected.program, owner, loaded)
        });
        let inherited_constants = inherited.len();
        let parsed = parsed.and_then(|mut contract| {
            contract.constants.splice(0..0, inherited);
            legacy_ast_folding::resolve(&mut contract)?;
            back::tapscript::leaf::fill(&mut contract)?;
            Ok(contract)
        });
        let mut contract = match parsed {
            Ok(contract) => contract,
            Err(error) => return Err(failed.unwrap_or_else(|| error.into())),
        };
        let own_structs: HashSet<_> = contract.structs.iter().map(|s| s.name.clone()).collect();
        let declared = match failed {
            Some(error) => Err(error),
            None => declare(path, &contract, &mut names, &mut locals).map_err(LoadFailure::from),
        };
        if let Err(error) = declared {
            if let (Some(symbols), Some(file)) = (&mut collected.symbols, hir_file) {
                symbols.collect(&collected.program, file, &selections);
            }
            return Err(error);
        }
        let visible: HashSet<String> = names.keys().cloned().collect();
        let renamed = reached_names(&dependencies, loaded, &spelled, &mut names, &mut locals);
        for (name, (import, _)) in &renamed {
            stand_ins.insert(name.clone(), (names[name].1.clone(), import.clone()));
        }
        // Each dependency's names for the declarations this file names otherwise, with this
        // file's names.
        let renames: HashMap<&String, HashMap<String, String>> = dependencies
            .iter()
            .map(|dependency| (dependency, renames(&loaded.modules[dependency], &locals)))
            .collect();
        let visible_contracts: HashSet<_> = (visible.iter())
            .filter(|name| {
                let (file, declared) = &names[*name];
                loaded
                    .modules
                    .get(file)
                    .is_some_and(|m| m.contract.name == *declared)
            })
            .collect();
        // Each name a dependency declares that this file does not see, with its import's path
        // and the name the file imports it under instead, if any.
        let mut unlisted = HashMap::new();
        for dependency in &dependencies {
            let module = &loaded.modules[dependency];
            for name in module.declared().filter(|name| !visible.contains(*name)) {
                let local = &locals[&(dependency.clone(), name.clone())];
                let alias = visible.contains(local).then(|| local.clone());
                unlisted.insert(name.clone(), (spelled[dependency].0.clone(), alias));
            }
        }
        for function in &mut contract.functions {
            visit_statements(&mut function.statements, &mut |expression| {
                if let ExprKind::GroupControlIs {
                    group: library,
                    asset_id,
                } = &expression.kind
                {
                    // Only a bare name can be a library; other groups stay asset groups.
                    let ExprKind::Name(ast::Path {
                        root: group,
                        segments,
                    }) = &library.as_ref().kind
                    else {
                        return Ok(());
                    };
                    if !segments.is_empty() {
                        return Ok(());
                    }
                    if group == &contract.name || visible_contracts.contains(group) {
                        let names = mem::take(&mut expression.names);
                        expression.names = library.names.iter().copied().chain(names).collect();
                        expression.kind = ExprKind::Call {
                            name: format!("{group}.controlIs"),
                            args: vec![*asset_id.clone()],
                            return_type: None,
                        };
                    }
                }
                Ok(())
            })?;
        }
        let hir_file = hir_file.expect("a file that parsed is in the HIR");
        // `scope::check` sees only this file's own members: an inherited body was checked when its
        // own file loaded, since every base is a direct import.
        let checked = legacy_ast_folding::fold(&mut contract)
            .and_then(|()| scope::check(&collected.program, hir_file, &unlisted));
        if let Err(error) = checked {
            if let Some(symbols) = &mut collected.symbols {
                symbols.collect(&collected.program, hir_file, &selections);
            }
            return Err(error.into());
        }
        let mut seen: HashSet<_> = contract.structs.iter().map(|s| s.name.clone()).collect();
        let mut helpers = BTreeMap::new();
        for dependency in &dependencies {
            let imported = &loaded.modules[dependency].contract;
            let renames = &renames[dependency];
            for definition in &imported.structs {
                let name = renames.get(&definition.name).unwrap_or(&definition.name);
                if seen.insert(name.clone()) {
                    let mut definition = definition.clone();
                    definition.name = name.clone();
                    for field in &mut definition.fields {
                        rename_type(&mut field.param_type, renames);
                    }
                    contract.structs.push(definition);
                }
            }
            let owner = renames.get(&imported.name).unwrap_or(&imported.name);
            // The helpers it inherits are its own to an importer, and run what it resolves the
            // names they call to.
            let merged = loaded.modules[dependency].merged.as_ref();
            for function in (merged.unwrap_or(imported).functions.iter()).filter(|f| f.is_static) {
                let mut function = function.clone();
                function.origin = None;
                rename_function(&mut function, renames)?;
                if !function.is_imported() {
                    function.name = format!("{owner}.{}", function.name);
                    visit_statements(&mut function.statements, &mut |expression| {
                        if let ExprKind::Call { name, .. } = &mut expression.kind {
                            if !name.contains('.') {
                                *name = format!("{owner}.{name}");
                            }
                        }
                        Ok(())
                    })?;
                }
                helpers.insert(function.name.clone(), function);
            }
        }
        let owner = contract.name.clone();
        for function in &mut contract.functions {
            visit_statements(&mut function.statements, &mut |expression| {
                if let ExprKind::Call { name, .. } = &mut expression.kind {
                    if let Some(local) = name.strip_prefix(&format!("{owner}.")) {
                        *name = local.to_string();
                    }
                }
                Ok(())
            })?;
        }
        contract.functions.extend(helpers.into_values());
        if let Some(owner) = extending.filter(|_| !contract.is_abstract) {
            instance::inherit(&mut contract, &collected.program, owner, loaded, &locals)?;
        }
        let require_entrypoint = path == entry && !contract.is_library && !contract.is_abstract;
        let checked = (&collected.program, hir_file);
        let prepared = prepare::prepare(&mut contract, checked, require_entrypoint, path);
        // ponytail: a local typed by a stand-in, such as `let made = S.mk(a);`, keeps the stand-in
        // as its symbol's type, so hover shows `Policy#2` and completion offers no fields; give
        // symbols the readable name and its struct's fields if editors need them.
        if let Some(symbols) = &mut collected.symbols {
            symbols.collect(&collected.program, hir_file, &selections);
        }
        let prepared = prepared.map_err(LoadFailure::Diagnostics)?;
        // The inherited constants, first in the list, are folded into this file's code, and an
        // importer reaches them through the file that declares them.
        contract.constants.drain(..inherited_constants);
        let merged = match extending {
            Some(owner) if contract.is_abstract && collected.program.ancestry(owner).len() > 1 => {
                let mut merged = contract.clone();
                instance::inherit(&mut merged, &collected.program, owner, loaded, &locals)?;
                Some(merged)
            }
            owner => (owner.and_then(|owner| collected.program.instance(owner)))
                .map(|_| contract.clone()),
        };
        contract.functions.retain(|f| f.origin.is_none());
        contract.tapscripts.retain(|t| t.origin.is_none());
        loaded.modules.insert(
            path.to_string(),
            Module {
                contract,
                merged,
                structs: own_structs,
                names,
                renamed,
                lints: prepared.lints,
                leaves: prepared.leaves,
            },
        );
        Ok(())
    });
    active.pop();
    result.map_err(|error| {
        let mut failure = match error {
            LoadFailure::Message(error) => {
                let code = if error.is_internal() {
                    "internal"
                } else {
                    "validation"
                };
                locate(path, &source, error, Some(code))
            }
            other => other,
        };
        let readable = |message: &mut String| *message = readable(message, &stand_ins);
        match &mut failure {
            LoadFailure::Located(diagnostic, message) => {
                readable(&mut diagnostic.message);
                readable(message);
            }
            LoadFailure::Diagnostics(diagnostics) => {
                for diagnostic in diagnostics {
                    readable(&mut diagnostic.message);
                }
            }
            LoadFailure::Message(_) => {}
        }
        failure
    })
}

/// `message` with each stand-in of `stand_ins` written as its declared name and the import that
/// reaches it: `'P#2[2]'` reads `'P[2]' from './wrap.ark'`, and a bare `P#2` reads
/// `'P' from './wrap.ark'`.
fn readable(message: &str, stand_ins: &HashMap<String, (String, String)>) -> String {
    let mut out = String::new();
    let mut rest = message;
    while let Some(at) = rest.find('#') {
        let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let start = rest[..at].trim_end_matches(word).len();
        let digits = rest[at + 1..].trim_start_matches(|c: char| c.is_ascii_digit());
        let end = rest.len() - digits.len();
        let Some((declared, import)) = stand_ins.get(&rest[start..end]) else {
            out.push_str(&rest[..=at]);
            rest = &rest[at + 1..];
            continue;
        };
        // A quoted stand-in keeps what follows it in the quotes, such as `[2]` or `.member`.
        let quoted = rest[..start].ends_with('\'');
        let close = rest[end..].find('\'').filter(|_| quoted);
        let suffix = close.map_or("", |close| &rest[end..end + close]);
        out.push_str(&rest[..start - usize::from(close.is_some())]);
        out.push_str(&format!("'{declared}{suffix}' from '{import}'"));
        rest = &rest[close.map_or(end, |close| end + close + 1)..];
    }
    out + rest
}

/// `error` in the file at `path`, with `code`; import errors have none.
fn locate(path: &str, source: &str, error: CompileError, code: Option<&str>) -> LoadFailure {
    let message = diagnostics::located(&error.to_string(), error.span, source);
    let mut diagnostic = Diagnostic::error(path, error.to_string()).with_span(error.span);
    diagnostic.code = code.map(str::to_string);
    LoadFailure::Located(Box::new(diagnostic), format!("{path}: {message}"))
}

/// Add the names `selections`, a file's imports, make visible to the file's `names` and
/// `locals`, failing at a name that would stand for two declarations, or at a declaration the
/// file would see under two names.
fn import_names(
    selections: &[(String, Span, parser::Selection)],
    loaded: &Loaded,
    spelled: &HashMap<String, (String, Span)>,
    names: &mut BTreeMap<String, Declaration>,
    locals: &mut HashMap<Declaration, String>,
) -> Result<(), CompileError> {
    for (dependency, span, selection) in selections {
        let Some(module) = loaded.modules.get(dependency) else {
            continue;
        };
        let listed: Vec<_> = match selection {
            None => module
                .declared()
                .map(|name| (name, name.as_str(), *span))
                .collect(),
            Some(listed) => listed
                .iter()
                .map(|name| {
                    let (local, at) = name.local();
                    (&name.name, local, at)
                })
                .collect(),
        };
        for (name, local, at) in listed {
            let declaration = (dependency.clone(), name.clone());
            let error = match (names.get(local), locals.get(&declaration)) {
                (Some(previous), _) if *previous != declaration => {
                    LoadError::DuplicateDeclaration {
                        name: local.to_string(),
                        declarations: Box::new([previous.clone(), declaration]),
                        imported: true,
                    }
                }
                (_, Some(other)) if other != local => LoadError::ImportedTwice {
                    name: name.clone(),
                    import: spelled[dependency].0.clone(),
                    local: other.clone(),
                },
                _ => {
                    names.insert(local.to_string(), declaration.clone());
                    locals.insert(declaration, local.to_string());
                    continue;
                }
            };
            return Err(CompileError::from(error).at(at));
        }
    }
    Ok(())
}

/// Name each declaration `dependencies` reach that the file does not name yet: by its declared
/// name, or when the file uses that, by a stand-in no identifier can spell. Returns each
/// stand-in with the import reaching its declaration, as written, and its span.
fn reached_names(
    dependencies: &[String],
    loaded: &Loaded,
    spelled: &HashMap<String, (String, Span)>,
    names: &mut BTreeMap<String, Declaration>,
    locals: &mut HashMap<Declaration, String>,
) -> HashMap<String, (String, Span)> {
    let mut renamed = HashMap::new();
    for dependency in dependencies {
        for declaration in loaded.modules[dependency].names.values() {
            if locals.contains_key(declaration) {
                continue;
            }
            let declared = &declaration.1;
            let mut name = declared.clone();
            if names.contains_key(declared) {
                name = (2..)
                    .map(|n| format!("{declared}#{n}"))
                    .find(|n| !names.contains_key(n))
                    .expect("a free name");
                renamed.insert(name.clone(), spelled[dependency].clone());
            }
            names.insert(name.clone(), declaration.clone());
            locals.insert(declaration.clone(), name);
        }
    }
    renamed
}

/// Each of `module`'s names that a file with `locals` uses another name for, with that name.
fn renames(module: &Module, locals: &HashMap<Declaration, String>) -> HashMap<String, String> {
    module
        .names
        .iter()
        .map(|(name, declaration)| (name, &locals[declaration]))
        .filter(|(name, local)| name != local)
        .map(|(name, local)| (name.clone(), local.clone()))
        .collect()
}

/// Reject a reserved contract name, then add `contract`'s declarations in `path` to the file's
/// `names` and `locals`, rejecting a name the file already uses.
fn declare(
    path: &str,
    contract: &Contract,
    names: &mut BTreeMap<String, Declaration>,
    locals: &mut HashMap<Declaration, String>,
) -> Result<(), CompileError> {
    if ast::is_builtin_type(&contract.name)
        || ast::is_builtin_struct(&contract.name)
        || matches!(contract.name.as_str(), "tx" | "this")
    {
        let name = contract.name.clone();
        let error = LoadError::ReservedContractName { name };
        return Err(CompileError::from(error).at(contract.span));
    }
    for (name, span) in contract
        .structs
        .iter()
        .map(|s| (&s.name, s.span))
        .chain((!contract.name.is_empty()).then_some((&contract.name, contract.span)))
    {
        let declaration = (path.to_string(), name.clone());
        if let Some(previous) = names.insert(name.clone(), declaration.clone()) {
            let error = LoadError::DuplicateDeclaration {
                name: name.clone(),
                imported: previous.0 != path,
                declarations: Box::new([previous, declaration]),
            };
            return Err(CompileError::from(error).at(span));
        }
        locals.insert(declaration, name.clone());
    }
    Ok(())
}

/// Whether no struct, contract or library can be imported under `alias`.
fn reserved(alias: &str) -> bool {
    ast::is_builtin_type(alias)
        || ast::is_builtin_struct(alias)
        || ast::RESERVED_PLACEHOLDERS.contains(&alias)
        || rules::is_reserved_word(alias)
}

/// Rename the struct in `ty` by `names`.
fn rename_type(ty: &mut ast::TypeName, names: &HashMap<String, String>) {
    match ty {
        ast::TypeName::Named(name) => {
            if let Some(local) = names.get(name) {
                *name = local.clone();
            }
        }
        ast::TypeName::Array(element, _) => rename_type(element, names),
    }
}

/// Rename the struct in `ty` by `names`.
fn rename_ark_type(ty: &mut ArkType, names: &HashMap<String, String>) {
    match ty {
        ArkType::Struct(name) => {
            if let Some(local) = names.get(name) {
                *name = local.clone();
            }
        }
        ArkType::Array(element, _) => rename_ark_type(element, names),
        _ => {}
    }
}

/// Rename by `names` the structs, contracts and libraries that `function`, a typed helper of
/// another file, names: in its types, struct literals, `new`, `Owner.member` calls and its own
/// name.
fn rename_function(
    function: &mut ast::Function,
    names: &HashMap<String, String>,
) -> Result<(), CompileError> {
    if names.is_empty() {
        return Ok(());
    }
    let qualified = |name: &mut String| {
        if let Some((owner, member)) = name.split_once('.') {
            if let Some(local) = names.get(owner) {
                *name = format!("{local}.{member}");
            }
        }
    };
    qualified(&mut function.name);
    for parameter in &mut function.parameters {
        rename_type(&mut parameter.param_type, names);
    }
    if let Some(ty) = &mut function.return_type {
        rename_type(ty, names);
    }
    rename_declared_types(&mut function.statements, names);
    visit_statements(&mut function.statements, &mut |expression| {
        rename_ark_type(&mut expression.ty, names);
        match &mut expression.kind {
            ExprKind::Call {
                name, return_type, ..
            } => {
                qualified(name);
                if let Some(ty) = return_type {
                    rename_type(ty, names);
                }
            }
            ExprKind::StructLiteral {
                name: Some(name), ..
            }
            | ExprKind::ContractInstance {
                contract_name: name,
                ..
            } => {
                if let Some(local) = names.get(name) {
                    *name = local.clone();
                }
            }
            _ => {}
        }
        Ok(())
    })
}

/// Rename the structs the locals of `statements` declare by `names`.
fn rename_declared_types(statements: &mut [LocatedStatement], names: &HashMap<String, String>) {
    for statement in statements {
        match &mut statement.statement {
            Statement::Declaration { declared_type, .. }
            | Statement::LetBinding {
                declared_type: Some(declared_type),
                ..
            } => rename_type(declared_type, names),
            Statement::IfElse {
                then_body,
                else_body,
                ..
            } => {
                rename_declared_types(then_body, names);
                rename_declared_types(else_body.as_deref_mut().unwrap_or_default(), names);
            }
            Statement::ForIn { body, .. }
            | Statement::ForCount { body, .. }
            | Statement::ForRange { body, .. } => rename_declared_types(body, names),
            _ => {}
        }
    }
}

fn visit_statements(
    statements: &mut [LocatedStatement],
    visit: &mut impl FnMut(&mut Expression) -> Result<(), LoadError>,
) -> Result<(), CompileError> {
    for statement in statements {
        match &mut statement.statement {
            Statement::Call(expr)
            | Statement::Return(Some(expr))
            | Statement::Require(expr)
            | Statement::LetBinding { value: expr, .. } => visit_expression(expr, visit)?,
            Statement::VarAssign { target, value } => {
                if let ast::AssignmentTarget::ArrayIndex { index, .. }
                | ast::AssignmentTarget::Access(index) = target
                {
                    visit_expression(index, visit)?;
                }
                visit_expression(value, visit)?;
            }
            Statement::IfElse {
                condition,
                then_body,
                else_body,
            } => {
                visit_expression(condition, visit)?;
                visit_statements(then_body, visit)?;
                if let Some(body) = else_body {
                    visit_statements(body, visit)?;
                }
            }
            Statement::ForIn { iterable, body, .. } => {
                visit_expression(iterable, visit)?;
                visit_statements(body, visit)?;
            }
            Statement::ForCount { count, body } => {
                visit_expression(count, visit)?;
                visit_statements(body, visit)?;
            }
            Statement::ForRange {
                start, end, body, ..
            } => {
                visit_expression(start, visit)?;
                visit_expression(end, visit)?;
                visit_statements(body, visit)?;
            }
            Statement::Return(None) | Statement::Declaration { .. } => {}
        }
    }
    Ok(())
}

fn visit_expression(
    expr: &mut Expression,
    visit: &mut impl FnMut(&mut Expression) -> Result<(), LoadError>,
) -> Result<(), CompileError> {
    for child in ast::child_exprs_mut(expr) {
        visit_expression(child, visit)?;
    }
    let span = expr.span;
    visit(expr).map_err(|error| CompileError::from(error).at(span))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::diagnostics::{Diagnostic, Severity};

    fn check_one(source: &str) -> Vec<Diagnostic> {
        let files: BTreeMap<_, _> = [("main.ark".to_string(), source.to_string())].into();
        super::check_sources("main.ark", &files)
    }

    #[test]
    fn valid_contract_has_no_diagnostics() {
        let source = "contract Vault(pubkey owner) {\n  function spend(signature sig) {\n    require(checkSig(sig, owner));\n  }\n}\n";
        assert_eq!(check_one(source), vec![]);
    }

    #[test]
    fn three_independent_errors_yield_three_diagnostics() {
        let source = "contract Bad(pubkey owner, pubkey owner) {\n  function spend(signature sig, signature sig) { require(checkSig(sig, owner)); }\n  function spend(signature s) { require(checkSig(s, owner)); }\n}\n";
        let diagnostics = check_one(source);
        assert_eq!(diagnostics.len(), 3, "{diagnostics:?}");
        assert!(diagnostics.iter().all(|d| d.severity == Severity::Error));
        assert!(diagnostics.iter().any(|d| d
            .message
            .contains("duplicate constructor parameter 'owner'")));
        assert!(diagnostics
            .iter()
            .any(|d| d.message.contains("duplicate function name 'spend'")));
        assert!(diagnostics
            .iter()
            .any(|d| d.message.contains("duplicate parameter 'sig'")));
    }

    #[test]
    fn semantic_diagnostics_carry_a_precise_byte_span() {
        let source = "contract V(pubkey owner) {\n  function spend(signature sig) { require(checkSig(sig, owner)); }\n  function spend(signature s) { require(checkSig(s, owner)); }\n}\n";
        let diagnostics = check_one(source);
        let duplicate = diagnostics
            .iter()
            .find(|d| d.message.contains("duplicate function name"))
            .expect("duplicate function name diagnostic");
        let span = duplicate.span.expect("semantic diagnostics carry a span");
        assert!(
            span.start < span.end,
            "span must be a real range, not a point"
        );
        assert_eq!(&source[span.start..span.end], "spend");
    }

    #[test]
    fn syntax_error_has_a_span_and_a_plain_message() {
        let source = "contract Vault(pubkey owner) {\n  function spend(signature sig) {\n    require(checkSig(sig, owner))\n  }\n}\n";
        let [diagnostic]: [_; 1] = check_one(source).try_into().unwrap();
        assert_eq!(diagnostic.severity, Severity::Error);
        assert_eq!(diagnostic.message, "expected ';'");
        let span = diagnostic.span.expect("syntax errors carry a span");
        assert!(span.start < span.end, "span must cover at least one byte");
        assert!(span.end <= source.len());
    }

    #[test]
    fn syntax_error_spans_cover_a_whole_character_even_at_end_of_input() {
        for (source, expected) in [
            ("contract V(pubkey o) {\n  function f(signature s) {\n    require(checkSig(s, o)) é\n  }\n}\n", "é"),
            ("contract A(pubkey o) {\n", "{"),
        ] {
            let [diagnostic]: [_; 1] = check_one(source).try_into().unwrap();
            let span = diagnostic.span.expect("syntax errors carry a span");
            assert_eq!(source.get(span.start..span.end), Some(expected), "{source:?}");
        }
    }

    #[test]
    fn a_library_is_checked_directly_without_a_wrapper() {
        let library = "library Rules {\n  function preservesValue() {\n    require(tx.outputs[0].value >= tx.inputs[0].value);\n  }\n}\n";
        let files: BTreeMap<_, _> = [("lib/rules.ark".to_string(), library.to_string())].into();
        assert_eq!(super::check_sources("lib/rules.ark", &files), vec![]);

        let broken = library.replace("tx.inputs[0].value", "missing");
        let files: BTreeMap<_, _> = [("lib/rules.ark".to_string(), broken)].into();
        let [diagnostic]: [_; 1] = super::check_sources("lib/rules.ark", &files)
            .try_into()
            .unwrap();
        assert_eq!(diagnostic.file, "lib/rules.ark");
        assert!(
            !diagnostic.message.contains("__arkade_lsp_check__"),
            "{}",
            diagnostic.message
        );
    }

    #[test]
    fn check_reports_an_entry_not_present_in_files_instead_of_going_silent() {
        let files: BTreeMap<_, _> = [("main.ark".to_string(), "irrelevant".to_string())].into();
        let [diagnostic]: [_; 1] = super::check_sources("missing.ark", &files)
            .try_into()
            .unwrap();
        assert_eq!(diagnostic.severity, Severity::Error);
        assert!(
            diagnostic.message.contains("missing.ark"),
            "{}",
            diagnostic.message
        );
    }

    #[test]
    fn dependency_warnings_are_reported_in_the_dependency() {
        let main = "import \"other.ark\";\ncontract V(pubkey owner) {\n  function spend(signature sig) {\n    require(checkSig(sig, owner));\n  }\n}\n";
        let other = "contract Other(pubkey owner, int unused) {\n  function spend(signature sig) {\n    require(checkSig(sig, owner));\n  }\n}\n";
        let files: BTreeMap<_, _> = [
            ("main.ark".to_string(), main.to_string()),
            ("other.ark".to_string(), other.to_string()),
        ]
        .into();
        let [diagnostic]: [_; 1] = super::check_sources("main.ark", &files).try_into().unwrap();
        assert_eq!(diagnostic.severity, Severity::Warning);
        assert_eq!(diagnostic.file, "other.ark");
        assert!(
            diagnostic.message.contains("'unused'"),
            "{}",
            diagnostic.message
        );
    }

    #[test]
    fn a_dependency_failure_is_located_in_the_dependency() {
        let main = "import \"lib.ark\";\ncontract V(pubkey owner) {\n  function spend(signature sig) {\n    require(checkSig(sig, owner));\n  }\n}\n";
        let broken_lib = "library L {\n  function helper() {\n    require(missing);\n  }\n}\n";
        let files: BTreeMap<_, _> = [
            ("main.ark".to_string(), main.to_string()),
            ("lib.ark".to_string(), broken_lib.to_string()),
        ]
        .into();
        let [diagnostic]: [_; 1] = super::check_sources("main.ark", &files).try_into().unwrap();
        assert_eq!(diagnostic.severity, Severity::Error);
        assert_eq!(diagnostic.file, "lib.ark");
        let span = diagnostic
            .span
            .expect("dependency diagnostics carry a span");
        assert_eq!(&broken_lib[span.start..span.end], "missing");

        let error = super::compile_sources("main.ark", &files, Default::default()).unwrap_err();
        assert!(
            error.starts_with("lib.ark: validation error: line 3, column 13: "),
            "{error}"
        );
    }

    #[test]
    fn a_dependency_syntax_failure_keeps_its_file_and_span() {
        let files = BTreeMap::from([
            (
                "main.ark".into(),
                "import \"lib.ark\"; contract C() { function spend() { require(true); } }".into(),
            ),
            ("lib.ark".into(), "// é 🐴\nlibrary Broken(".into()),
        ]);
        let [diagnostic]: [_; 1] = super::check_sources("main.ark", &files).try_into().unwrap();
        assert_eq!(diagnostic.file, "lib.ark");
        assert_eq!(diagnostic.severity, Severity::Error);
        let span = diagnostic.span.unwrap();
        assert_eq!(&files["lib.ark"][span.start..span.end], "(");
        let error = super::compile_sources("main.ark", &files, Default::default()).unwrap_err();
        assert!(error.starts_with("lib.ark: Parse error:"), "{error}");
    }

    #[test]
    fn a_dependency_loader_failure_keeps_its_file() {
        let files = BTreeMap::from([
            (
                "main.ark".into(),
                "import \"lib.ark\"; contract C() { function spend() { require(true); } }".into(),
            ),
            (
                "lib.ark".into(),
                "library AssetId { function value() int { return 1; } }".into(),
            ),
        ]);
        let [diagnostic]: [_; 1] = super::check_sources("main.ark", &files).try_into().unwrap();
        assert_eq!(diagnostic.file, "lib.ark");
        assert_eq!(diagnostic.message, "contract name 'AssetId' is reserved");
        let span = diagnostic.span.unwrap();
        assert_eq!(&files["lib.ark"][span.start..span.end], "AssetId");
    }
}
