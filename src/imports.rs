//! Program loading: reads an entry file and its relative imports, resolves names across files,
//! and prepares each module once, producing an [`Analysis`] that reports diagnostics and emits
//! the entry's artifact. Imports are acyclic, and each contract and struct name is declared in
//! one file.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{self, Component, Path, PathBuf};
use std::{error, fmt, fs};

use crate::compiler::error::InternalError;
use crate::diagnostics::{self, CompileError, Diagnostic, Severity, Span};
use crate::lint::{Levels, Lints};
use crate::models::{
    self, Contract, ContractJson, ExprKind, Expression, LocatedStatement, SourceBundle, Statement,
};
use crate::parser::ParseError;
use crate::symbols::Symbols;
use crate::{compiler, parser, types, validator};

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
    CircularImport {
        chain: Vec<String>,
        path: String,
    },
    ImportTooDeep,
    LibraryEntry,
    AbstractEntry,
    AbstractInstantiated {
        name: String,
    },
    OverrideWithoutBase {
        kind: &'static str,
        name: String,
    },
    LibraryExtended {
        name: String,
    },
    NotAbstractBase {
        name: String,
    },
    ExtendedTwice {
        name: String,
    },
    DuplicateMember {
        kind: &'static str,
        name: String,
    },
    SignatureMismatch(Box<SignatureMismatch>),
    MissingOverride {
        kind: &'static str,
        name: String,
    },
    DeclarationReplacesBody {
        kind: &'static str,
        name: String,
    },
    AmbiguousBody {
        kind: &'static str,
        name: String,
        first: String,
        second: String,
        contract: String,
    },
    MissingBody {
        kind: &'static str,
        name: String,
        owner: String,
        path: String,
        winner: Option<String>,
    },
    InheritedNameClash {
        name: String,
        first_kind: &'static str,
        first_owner: String,
        second_kind: &'static str,
        second_owner: String,
    },
    ConstantCollision {
        constant: String,
        kind: &'static str,
        name: String,
        owner: String,
    },
    BaseArgumentCount {
        base: String,
        expected: usize,
        actual: usize,
    },
    BaseArgumentNotBindable {
        base: String,
        parameter: String,
    },
    BaseArgumentType {
        base: String,
        parameter: String,
        expected: String,
        actual: String,
    },
    BaseBoundTwice {
        base: String,
    },
    BaseNeverBound {
        base: String,
    },
    InheritedInputShadowed {
        parameter: String,
        kind: &'static str,
        name: String,
        owner: String,
        path: String,
    },
    TweakBaseNotPubkey {
        base: String,
        value: String,
    },
    DependencyFails {
        name: String,
        message: String,
    },
    ReservedContractName {
        name: String,
    },
    DuplicateDeclaration {
        name: String,
        previous: String,
        path: String,
    },
    ShadowsContract {
        name: String,
    },
    UnknownType {
        name: String,
    },
    UnknownContract {
        name: String,
    },
    UnknownFunction {
        name: String,
    },
    NotStaticFunction {
        name: String,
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
        expected: models::TypeName,
        got: String,
    },
}

/// A member whose signature differs between two contracts of a hierarchy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignatureMismatch {
    kind: &'static str,
    name: String,
    signature: String,
    owner: String,
    expected: String,
    expected_owner: String,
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
                "entry file must declare a contract, not an abstract contract, which is only \
                 extended",
            ),
            LoadError::AbstractInstantiated { name } => write!(
                f,
                "abstract contract '{name}' cannot be instantiated; instantiate a contract that \
                 extends it"
            ),
            LoadError::OverrideWithoutBase { kind, name } => write!(
                f,
                "{kind} '{name}' is marked `override` but inherits no body to replace"
            ),
            LoadError::LibraryExtended { name } => write!(
                f,
                "library '{name}' cannot be extended; only an abstract contract can"
            ),
            LoadError::NotAbstractBase { name } => write!(
                f,
                "contract '{name}' is not abstract; only an abstract contract can be extended"
            ),
            LoadError::ExtendedTwice { name } => write!(f, "'{name}' is extended twice"),
            LoadError::DuplicateMember { kind, name } => write!(
                f,
                "duplicate {kind} name '{name}'; each {kind} must have a unique name"
            ),
            LoadError::SignatureMismatch(mismatch) => {
                let SignatureMismatch {
                    kind,
                    name,
                    signature,
                    owner,
                    expected,
                    expected_owner,
                } = mismatch.as_ref();
                write!(
                    f,
                    "{kind} '{name}' takes {signature} in '{owner}' but {expected} in \
                     '{expected_owner}'"
                )
            }
            LoadError::MissingOverride { kind, name } => write!(
                f,
                "{kind} '{name}' replaces an inherited body; mark it `override`"
            ),
            LoadError::DeclarationReplacesBody { kind, name } => write!(
                f,
                "{kind} '{name}' already has an inherited body, which a declaration cannot \
                 replace"
            ),
            LoadError::AmbiguousBody {
                kind,
                name,
                first,
                second,
                contract,
            } => write!(
                f,
                "{kind} '{name}' has bodies in '{first}' and '{second}', and neither extends the \
                 other; override it in '{contract}'"
            ),
            LoadError::MissingBody {
                kind,
                name,
                owner,
                path,
                winner,
            } => {
                write!(f, "{kind} '{name}' declared in '{owner}' ({path}) has no body")?;
                match winner {
                    Some(winner) => write!(
                        f,
                        "; the body in '{winner}' does not extend '{owner}'"
                    ),
                    None => Ok(()),
                }
            }
            LoadError::InheritedNameClash {
                name,
                first_kind,
                first_owner,
                second_kind,
                second_owner,
            } => write!(
                f,
                "'{name}' is both a {first_kind} in '{first_owner}' and a {second_kind} in \
                 '{second_owner}'"
            ),
            LoadError::ConstantCollision {
                constant,
                kind,
                name,
                owner,
            } => write!(
                f,
                "constant '{constant}' collides with {kind} '{name}' in '{owner}'"
            ),
            LoadError::BaseArgumentCount {
                base,
                expected,
                actual,
            } => write!(
                f,
                "base '{base}' expects {expected} arguments, got {actual}"
            ),
            LoadError::BaseArgumentNotBindable { base, parameter } => write!(
                f,
                "base '{base}' argument '{parameter}' must be a constructor parameter, a \
                 constant or a literal"
            ),
            LoadError::BaseArgumentType {
                base,
                parameter,
                expected,
                actual,
            } => write!(
                f,
                "base '{base}' argument '{parameter}' expects {expected}, got {actual}"
            ),
            LoadError::BaseBoundTwice { base } => {
                write!(f, "base '{base}' is bound more than once")
            }
            LoadError::BaseNeverBound { base } => write!(
                f,
                "base '{base}' is never bound; pass its arguments, as in `{base}(...)`"
            ),
            LoadError::InheritedInputShadowed {
                parameter,
                kind,
                name,
                owner,
                path,
            } => write!(
                f,
                "constructor parameter '{parameter}' shadows input '{parameter}' of {kind} \
                 '{name}', inherited from '{owner}' ({path})"
            ),
            LoadError::TweakBaseNotPubkey { base, value } => write!(
                f,
                "tweak base '{base}' is bound to {value}, not to a constructor pubkey"
            ),
            LoadError::DependencyFails { name, message } => write!(
                f,
                "contract '{name}' does not compile on its own: {message}"
            ),
            LoadError::ReservedContractName { name } => {
                write!(f, "contract name '{name}' is reserved")
            }
            LoadError::DuplicateDeclaration {
                name,
                previous,
                path,
            } => write!(
                f,
                "duplicate declaration '{name}' in '{previous}' and '{path}'"
            ),
            LoadError::ShadowsContract { name } => {
                write!(f, "binding '{name}' shadows a contract namespace")
            }
            LoadError::UnknownType { name } => {
                write!(f, "unknown type '{name}'; import its defining file")
            }
            LoadError::UnknownContract { name } => {
                write!(f, "unknown contract '{name}'; import its defining file")
            }
            LoadError::UnknownFunction { name } => write!(f, "unknown function '{name}'"),
            LoadError::NotStaticFunction { name } => write!(f, "'{name}' is not a static function"),
            LoadError::PrivateLibraryFunction { name } => {
                write!(f, "library function '{name}' is private")
            }
            LoadError::UnknownConstant { name } => write!(f, "unknown constant '{name}'"),
            LoadError::NotStructType { name } => write!(f, "'{name}' is not a struct type"),
            LoadError::LibraryInstantiated { name } => {
                write!(f, "library '{name}' cannot be instantiated")
            }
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
        }
    }
}

impl error::Error for LoadError {}

// Dependency definitions are copied per module; use a shared symbol table if quadratic copying becomes costly.
struct Module {
    contract: Contract,
    structs: HashSet<String>,
    lints: Lints,
    leaves: Vec<compiler::tapscript::CheckedLeaf>,
    source: String,
    /// An abstract contract's own members, constants and `is` clause, before typing, for the
    /// contracts extending it.
    section: Option<Contract>,
    /// The paths of the abstract contracts it extends directly, in `is` order.
    bases: Vec<String>,
}

/// `load()`'s failure: one error, or the diagnostics `compiler::prepare` collected for one
/// file and the files its inherited members came from.
pub(crate) enum LoadFailure {
    Message(CompileError),
    /// A diagnostic, and the string the `compile_*` functions return.
    Located(Box<Diagnostic>, String),
    /// Diagnostics, and the string the `compile_*` functions return.
    Diagnostics(Vec<Diagnostic>, String),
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
    /// Whether `entry` is a filesystem path, whose bundle is rebased onto the files' common root.
    filesystem: bool,
}

impl Analysis {
    fn load(
        entry: String,
        mut read: impl FnMut(&str) -> Result<String, LoadError>,
        filesystem: bool,
        symbols: bool,
    ) -> Self {
        let mut sources = BTreeMap::new();
        let mut table = Symbols::default();
        let mut record = |path: &str| -> Result<String, LoadError> {
            let source = read(path)?;
            sources.insert(path.to_string(), source.clone());
            Ok(source)
        };
        let loaded = Loaded::load(&entry, &mut record, symbols.then_some(&mut table));
        Analysis {
            entry,
            loaded,
            sources,
            symbols: table,
            filesystem,
        }
    }

    fn failed(entry: &str, error: LoadError, filesystem: bool) -> Self {
        Analysis {
            entry: entry.to_string(),
            loaded: Err(error.into()),
            sources: BTreeMap::new(),
            symbols: Default::default(),
            filesystem,
        }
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
            Ok(loaded) => loaded.warnings(&self.entry, levels),
            Err(error) => error.diagnostics(&self.entry),
        }
    }

    /// The entry file's typed AST, when it analyzed without errors. The members it inherits from
    /// abstract contracts are merged in, with spans past the end of the entry's text. A local,
    /// loop variable or helper parameter of theirs named like one of the entry's constructor
    /// parameters ends in U+FDD0 there, which keeps the two apart; diagnostics drop it.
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
        let loaded = self
            .loaded
            .as_ref()
            .map_err(|error| error.diagnostics(&self.entry))?;
        loaded
            .emit(
                &self.entry,
                &self.sources,
                self.filesystem,
                options,
                levels,
                &mut BTreeMap::new(),
            )
            .map_err(|error| match error {
                EmitError::Entry(error) => vec![Diagnostic::error(&self.entry, error.to_string())],
                EmitError::Lints(errors) => errors,
                EmitError::Code(error, file) => vec![error.diagnostic(&file)],
            })
    }

    /// `compile`, failing with the message the `compile_*` functions return.
    fn compile_message(&self, options: crate::CompileOptions) -> Result<ContractJson, String> {
        let loaded = self.loaded.as_ref().map_err(LoadFailure::message)?;
        loaded
            .emit(
                &self.entry,
                &self.sources,
                self.filesystem,
                options,
                &Default::default(),
                &mut BTreeMap::new(),
            )
            .map_err(|error| match error {
                EmitError::Entry(error) => format!("{}: {error}", self.entry),
                EmitError::Lints(errors) => render(&errors, |file| &self.sources[file]),
                EmitError::Code(error, file) => {
                    let source = &self.sources[&file];
                    let message = diagnostics::located(&error.to_string(), error.span, source);
                    match file == self.entry {
                        true => message,
                        false => format!("{file}: {message}"),
                    }
                }
            })
    }
}

impl LoadFailure {
    fn diagnostics(&self, entry: &str) -> Vec<Diagnostic> {
        match self {
            LoadFailure::Diagnostics(diagnostics, _) => diagnostics.clone(),
            LoadFailure::Located(diagnostic, _) => vec![(**diagnostic).clone()],
            // An error `load` has not located is about the entry itself, such as reading it.
            LoadFailure::Message(error) => vec![Diagnostic::error(entry, error.to_string())],
        }
    }

    fn message(&self) -> String {
        match self {
            LoadFailure::Message(error) => error.to_string(),
            LoadFailure::Located(_, message) | LoadFailure::Diagnostics(_, message) => {
                message.clone()
            }
        }
    }
}

/// Analyze `entry` and its imports from an in-memory map of relative paths to source text,
/// collecting their symbols when `symbols`. `entry` may be a library file.
pub(crate) fn analyze(entry: &str, files: &BTreeMap<String, String>, symbols: bool) -> Analysis {
    let entry = match relative_path(entry) {
        Ok(entry) => entry,
        Err(e) => return Analysis::failed(entry, e, false),
    };
    let files = match normalize_files(files) {
        Ok(files) => files,
        Err(e) => return Analysis::failed(&entry, e, false),
    };
    let read = |path: &str| {
        files
            .get(path)
            .cloned()
            .ok_or_else(|| LoadError::SourceNotFound {
                path: path.to_string(),
            })
    };
    Analysis::load(entry, read, false, symbols)
}

pub(crate) fn analyze_file(path: &Path, symbols: bool) -> Analysis {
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
    match entry {
        Ok(entry) => Analysis::load(entry, read, true, symbols),
        Err(error) => Analysis::failed(&path.to_string_lossy(), error, true),
    }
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
    analyze_file(path, false).compile_message(options)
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

struct Loaded {
    modules: BTreeMap<String, Module>,
}

enum EmitError {
    /// The entry declares no deployable contract.
    Entry(LoadError),
    Lints(Vec<Diagnostic>),
    /// A code generation error, and the file it is in.
    Code(CompileError, String),
}

/// The errors of `diagnostics` as the `compile_*` functions report them: each run in one file
/// after that file's name, located in its text from `source`.
fn render<'a>(diagnostics: &[Diagnostic], source: impl Fn(&str) -> &'a str) -> String {
    let errors: Vec<_> = diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    errors
        .chunk_by(|a, b| a.file == b.file)
        .map(|run| {
            let file = &run[0].file;
            let run: Vec<_> = run.iter().map(|d| (*d).clone()).collect();
            let rendered = diagnostics::render_errors(&run, source(file));
            format!("{file}: {rendered}")
        })
        .collect::<Vec<_>>()
        .join("; ")
}
impl Loaded {
    fn load(
        entry: &str,
        read: &mut impl FnMut(&str) -> Result<String, LoadError>,
        symbols: Option<&mut Symbols>,
    ) -> Result<Self, LoadFailure> {
        let mut loaded = Loaded {
            modules: BTreeMap::new(),
        };
        load(
            entry,
            entry,
            read,
            &mut loaded,
            &mut Vec::new(),
            &mut HashMap::new(),
            symbols,
        )?;
        Ok(loaded)
    }

    /// Each module's lint diagnostics at `levels`. A file's lint can fire both in the file and
    /// in each contract inheriting the member it is in, so it is reported once, at the entry's
    /// level when the entry inherits it, and not at all when the entry allows it.
    fn warnings(&self, entry: &str, levels: &Levels) -> Vec<Diagnostic> {
        let lints = |path: &str| {
            self.modules[path]
                .lints
                .diagnostics(path, levels, path != entry)
        };
        let key = |d: &Diagnostic| (d.file.clone(), d.span, d.code.clone());
        let entry_lints = lints(entry);
        let mut seen: HashSet<_> = self.modules[entry].lints.sites(entry).into_iter().collect();
        let mut warnings = Vec::new();
        for path in self.modules.keys() {
            match path == entry {
                true => warnings.extend(entry_lints.iter().cloned()),
                false => warnings.extend(lints(path).into_iter().filter(|d| seen.insert(key(d)))),
            }
        }
        warnings
    }

    /// `files` are the sources of every module, and `hashes` the `codeHash` of each contract
    /// compiled so far for this artifact.
    fn emit(
        &self,
        entry: &str,
        files: &BTreeMap<String, String>,
        filesystem: bool,
        options: crate::CompileOptions,
        levels: &Levels,
        hashes: &mut BTreeMap<String, String>,
    ) -> Result<ContractJson, EmitError> {
        let root = &self.modules[entry];
        if root.contract.is_library {
            return Err(EmitError::Entry(LoadError::LibraryEntry));
        }
        if root.contract.is_abstract {
            return Err(EmitError::Entry(LoadError::AbstractEntry));
        }
        let lints = self.warnings(entry, levels);
        let denied: Vec<_> = lints
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .cloned()
            .collect();
        if !denied.is_empty() {
            return Err(EmitError::Lints(denied));
        }
        let mut bundle = SourceBundle {
            entry: entry.to_string(),
            files: files.clone(),
        };
        let mut base = PathBuf::new();
        if filesystem {
            base = Path::new(entry)
                .parent()
                .expect("absolute entry")
                .to_path_buf();
            for path in bundle.files.keys() {
                while !Path::new(path).starts_with(&base) {
                    base.pop();
                }
            }
            bundle.entry = Path::new(entry)
                .strip_prefix(&base)
                .expect("common root")
                .to_string_lossy()
                .replace('\\', "/");
            bundle.files = bundle
                .files
                .into_iter()
                .map(|(path, source)| {
                    (
                        Path::new(&path)
                            .strip_prefix(&base)
                            .expect("common root")
                            .to_string_lossy()
                            .replace('\\', "/"),
                        source,
                    )
                })
                .collect();
        }
        let warnings = lints
            .into_iter()
            .map(|warning| {
                let path = Path::new(&warning.file)
                    .strip_prefix(&base)
                    .expect("common root")
                    .to_string_lossy()
                    .replace('\\', "/");
                let source = bundle.files.get(&path).map(String::as_str).unwrap_or("");
                let tag = warning.code.as_deref().unwrap_or("general");
                let message = diagnostics::located(&warning.message, warning.span, source);
                format!("warning[{tag}]: {message} ({path})")
            })
            .collect();
        compiler::emit(
            &root.contract,
            &root.leaves,
            bundle,
            warnings,
            options,
            &mut |name| {
                let hash = self.code_hash(name, files, filesystem, options, levels, hashes);
                hash.map_err(|error| match instantiation(&root.contract, name) {
                    Some(span) => error.at(span),
                    None => error,
                })
            },
        )
        .map_err(|mut error| {
            let span = error.span.and_then(|span| root.contract.origin(span));
            match span {
                Some((file, span)) => {
                    error.span = Some(span);
                    EmitError::Code(error, file.to_string())
                }
                None => EmitError::Code(error, entry.to_string()),
            }
        })
    }

    /// The `codeHash` of contract `name` compiled as the entry, failing where that compilation
    /// fails, and cached in `hashes`. Imports are acyclic and a contract cannot instantiate
    /// itself, so the recursion ends.
    fn code_hash(
        &self,
        name: &str,
        files: &BTreeMap<String, String>,
        filesystem: bool,
        options: crate::CompileOptions,
        levels: &Levels,
        hashes: &mut BTreeMap<String, String>,
    ) -> Result<String, CompileError> {
        if let Some(hash) = hashes.get(name) {
            return Ok(hash.clone());
        }
        let (path, module) = self
            .modules
            .iter()
            .find(|(_, module)| module.contract.name == name)
            .ok_or_else(|| {
                let name = name.to_string();
                CompileError::from(InternalError::ContractNotLoaded { name })
            })?;
        let source = |file: &str| files.get(file).map_or("", String::as_str);
        // Loading prepared this module as an import, without the checks only an entry gets.
        let compiled = match validator::validate_ast(&module.contract, true).first() {
            Some(issue) => Err(format!(
                "{path}: {}",
                diagnostics::located(&issue.to_string(), issue.span, source(path))
            )),
            None => self
                .emit(path, files, filesystem, options, levels, hashes)
                .map_err(|error| match error {
                    EmitError::Entry(error) => format!("{path}: {error}"),
                    EmitError::Lints(errors) => render(&errors, source),
                    EmitError::Code(error, file) => format!(
                        "{file}: {}",
                        diagnostics::located(&error.to_string(), error.span, source(&file))
                    ),
                }),
        };
        let hash = compiled
            .map_err(|message| {
                CompileError::from(LoadError::DependencyFails {
                    name: name.to_string(),
                    message,
                })
            })?
            .code_hash
            .expect("emit sets codeHash");
        hashes.insert(name.to_string(), hash.clone());
        Ok(hash)
    }
}

/// The span of the first `new name(...)` in `contract`'s own functions.
fn instantiation(contract: &Contract, name: &str) -> Option<Span> {
    let mut span = None;
    for function in contract.functions.iter().filter(|f| !f.is_imported()) {
        let mut statements = function.statements.clone();
        let _ = visit_statements(&mut statements, &mut |expression| {
            if matches!(&expression.kind, ExprKind::ContractInstance { contract_name, .. } if contract_name == name)
            {
                span.get_or_insert(expression.span);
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
    loaded: &mut Loaded,
    active: &mut Vec<String>,
    declarations: &mut HashMap<String, String>,
    mut symbols: Option<&mut Symbols>,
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
    let result = (|| -> Result<(), LoadFailure> {
        let source = &source;
        parser::check_pragma(source, env!("CARGO_PKG_VERSION"))
            .map_err(|error| locate(path, source, error, None))?;
        let pairs = parser::try_parse(source).map_err(|error| {
            let diagnostic = parser::parse_error_diagnostic(&error, path, source);
            let error = ParseError::Syntax(Box::new(error));
            LoadFailure::Located(Box::new(diagnostic), format!("{path}: {error}"))
        })?;
        let imports =
            parser::imports(&pairs).map_err(|error| locate(path, source, error.into(), None))?;
        let mut dependencies = Vec::new();
        // LIMITATION: when collecting symbols, a failed import stops loading the rest, though the
        // file's own names are still recorded. Remember failed files, so a diamond of imports
        // does not load one twice, if editors need the later imports' symbols.
        let mut failed = None;
        for (import, span) in imports {
            let at_import = |error: LoadFailure| match error {
                LoadFailure::Message(error) => locate(path, source, error.at(span), None),
                other => other,
            };
            let imported = match import_path(path, &import) {
                Ok(dependency) => {
                    let imported = load(
                        &dependency,
                        entry,
                        read,
                        loaded,
                        active,
                        declarations,
                        symbols.as_deref_mut(),
                    );
                    if !dependencies.contains(&dependency) {
                        dependencies.push(dependency);
                    }
                    imported
                }
                Err(error) => Err(error.into()),
            };
            match imported.map_err(at_import) {
                Err(error) if symbols.is_some() => {
                    failed = Some(error);
                    break;
                }
                imported => imported?,
            }
        }
        let mut constants = Vec::new();
        for module in dependencies.iter().filter_map(|d| loaded.modules.get(d)) {
            let contract = &module.contract;
            for constant in contract.constants.iter().filter(|c| !c.name.contains('.')) {
                let mut constant = constant.clone();
                constant.name = format!("{}.{}", contract.name, constant.name);
                constants.push(constant);
            }
        }
        let inherited = inherited_constants(&parser::bases(&pairs), &dependencies, loaded);
        let inherited_names: HashSet<_> = inherited.iter().map(|c| c.name.clone()).collect();
        constants.extend(inherited);
        let mut contract = match parser::build_ast(pairs, &constants) {
            Ok(contract) => contract,
            Err(error) => return Err(failed.unwrap_or_else(|| error.into())),
        };
        let own_structs: HashSet<_> = contract.structs.iter().map(|s| s.name.clone()).collect();
        let declared = match failed {
            Some(error) => Err(error),
            None => declare(path, &contract, declarations).map_err(LoadFailure::from),
        };
        // Inherited constants fold into this file's code and are then the defining file's.
        let own_constants = |contract: &mut Contract| {
            contract
                .constants
                .retain(|c| !inherited_names.contains(&c.name))
        };
        if let Err(error) = declared {
            // The contract is not typed yet, so an inferred `let` gets no type in its symbol.
            if let Some(symbols) = &mut symbols {
                own_constants(&mut contract);
                symbols.collect(path, source, &contract, &own_structs, &dependencies, &[]);
            }
            return Err(error);
        }
        let mut visible_structs = own_structs.clone();
        let mut visible_contracts = HashMap::new();
        for dependency in &dependencies {
            let module = &loaded.modules[dependency];
            visible_structs.extend(module.structs.clone());
            if !module.contract.name.is_empty() {
                visible_contracts.insert(module.contract.name.clone(), &module.contract);
            }
        }
        for function in &mut contract.functions {
            visit_statements(&mut function.statements, &mut |expression| {
                if let ExprKind::GroupControlIs { group, asset_id } = &expression.kind {
                    // Only a bare name can be a library; other groups stay asset groups.
                    let ExprKind::Name(models::Path {
                        root: group,
                        segments,
                    }) = &group.as_ref().kind
                    else {
                        return Ok(());
                    };
                    if !segments.is_empty() {
                        return Ok(());
                    }
                    if group == &contract.name || visible_contracts.contains_key(group) {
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
        let checked = compiler::fold_constants(&mut contract).and_then(|uses| {
            visible_contracts.insert(contract.name.clone(), &contract);
            validate_scope(&contract, &visible_structs, &visible_contracts).map(|()| uses)
        });
        let constant_uses = match checked {
            Ok(uses) => uses,
            Err(error) => {
                // The contract is not typed yet, so an inferred `let` gets no type in its symbol.
                if let Some(symbols) = &mut symbols {
                    own_constants(&mut contract);
                    symbols.collect(path, source, &contract, &own_structs, &dependencies, &[]);
                }
                return Err(error.into());
            }
        };
        let mut seen: HashSet<_> = contract.structs.iter().map(|s| s.name.clone()).collect();
        let mut helpers = BTreeMap::new();
        for dependency in &dependencies {
            let imported = &loaded.modules[dependency].contract;
            let unseen = imported
                .structs
                .iter()
                .filter(|s| seen.insert(s.name.clone()));
            contract.structs.extend(unseen.cloned());
            // An abstract contract's inherited helpers are called through their own contract.
            let own = |f: &&models::Function| f.is_imported() || imported.origin(f.span).is_none();
            for function in imported
                .functions
                .iter()
                .filter(|f| f.is_static)
                .filter(own)
            {
                let mut function = function.clone();
                if !function.is_imported() {
                    function.name = format!("{}.{}", imported.name, function.name);
                    visit_statements(&mut function.statements, &mut |expression| {
                        if let ExprKind::Call { name, .. } = &mut expression.kind {
                            if !name.contains('.') {
                                *name = format!("{}.{}", imported.name, name);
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
        let section = contract.is_abstract.then(|| {
            let mut section = contract.clone();
            own_constants(&mut section);
            section
        });
        let bases = match inherit(&mut contract, path, source.len(), &dependencies, loaded) {
            Ok(bases) => bases,
            Err(error) => {
                if let Some(symbols) = &mut symbols {
                    own_constants(&mut contract);
                    symbols.collect(path, source, &contract, &own_structs, &dependencies, &[]);
                }
                return Err(error);
            }
        };
        let require_entrypoint = path == entry && !contract.is_library && !contract.is_abstract;
        let prepared = compiler::prepare(&mut contract, require_entrypoint, path);
        own_constants(&mut contract);
        if let Some(symbols) = &mut symbols {
            symbols.collect(
                path,
                source,
                &contract,
                &own_structs,
                &dependencies,
                &constant_uses,
            );
        }
        let prepared = prepared.map_err(|diagnostics| {
            let text = |file: &str| match file == path {
                true => source.as_str(),
                false => loaded.modules[file].source.as_str(),
            };
            let message = render(&diagnostics, text);
            LoadFailure::Diagnostics(diagnostics, message)
        })?;
        loaded.modules.insert(
            path.to_string(),
            Module {
                contract,
                structs: own_structs,
                lints: prepared.lints,
                leaves: prepared.leaves,
                source: source.clone(),
                section,
                bases,
            },
        );
        Ok(())
    })();
    active.pop();
    result.map_err(|error| match error {
        LoadFailure::Message(error) => {
            let code = if error.is_internal() {
                "internal"
            } else {
                "validation"
            };
            locate(path, &source, error, Some(code))
        }
        other => other,
    })
}

/// `error` in the file at `path`, with `code`; import errors have none.
fn locate(path: &str, source: &str, error: CompileError, code: Option<&str>) -> LoadFailure {
    let message = diagnostics::located(&error.to_string(), error.span, source);
    let mut diagnostic = Diagnostic::error(path, error.to_string()).with_span(error.span);
    diagnostic.code = code.map(str::to_string);
    LoadFailure::Located(Box::new(diagnostic), format!("{path}: {message}"))
}

/// Reject a reserved contract name, then record `contract`'s declarations as made in `path`,
/// rejecting a name another file declared.
fn declare(
    path: &str,
    contract: &Contract,
    declarations: &mut HashMap<String, String>,
) -> Result<(), CompileError> {
    if models::is_builtin_type(&contract.name)
        || models::is_builtin_struct(&contract.name)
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
        if let Some(previous) = declarations.insert(name.clone(), path.to_string()) {
            let error = LoadError::DuplicateDeclaration {
                name: name.clone(),
                previous,
                path: path.to_string(),
            };
            return Err(CompileError::from(error).at(span));
        }
    }
    Ok(())
}

/// The constants of the abstract contracts `bases` names and of those they extend, which this
/// file uses unqualified. Each is at the span of the base that brings it in; a base that names
/// no abstract contract is reported by [`inherit`].
fn inherited_constants(
    bases: &[(String, Span)],
    dependencies: &[String],
    loaded: &Loaded,
) -> Vec<models::Constant> {
    let mut order = Vec::new();
    let mut constants = Vec::new();
    for (name, span) in bases {
        let Some(base) = dependencies.iter().find(|d| {
            let module = loaded.modules.get(*d);
            module.is_some_and(|m| m.contract.name == *name && m.contract.is_abstract)
        }) else {
            continue;
        };
        let visited = order.len();
        extension_order(base, loaded, &mut order);
        for path in &order[visited..] {
            let section = loaded.modules[path]
                .section
                .as_ref()
                .expect("abstract section");
            for constant in section.constants.iter().filter(|c| !c.name.contains('.')) {
                let mut constant = constant.clone();
                constant.span = *span;
                constants.push(constant);
            }
        }
    }
    constants
}

/// Push the abstract contract at `path` after every contract it extends, each once.
fn extension_order(path: &str, loaded: &Loaded, order: &mut Vec<String>) {
    if order.iter().any(|p| p == path) {
        return;
    }
    for base in &loaded.modules[path].bases {
        extension_order(base, loaded, order);
    }
    order.push(path.to_string());
}

/// What a member is; one name can declare a member of each kind, as an Arkade Script function
/// and a tapscript of one spend group do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Function,
    Helper,
    Tapscript,
}

impl Kind {
    fn describe(self) -> &'static str {
        match self {
            Kind::Function => "function",
            Kind::Helper => "private function",
            Kind::Tapscript => "tapscript",
        }
    }
}

/// A function or tapscript that one contract of a hierarchy declares.
#[derive(Clone, Copy)]
enum Member<'a> {
    Function(&'a models::Function),
    Tapscript(&'a models::NamedTapscript),
}

impl<'a> Member<'a> {
    fn name(&self) -> &'a str {
        match self {
            Member::Function(f) => &f.name,
            Member::Tapscript(t) => &t.name,
        }
    }

    fn span(&self) -> Span {
        match self {
            Member::Function(f) => f.span,
            Member::Tapscript(t) => t.span,
        }
    }

    fn kind(&self) -> Kind {
        match self {
            Member::Function(f) if f.is_private => Kind::Helper,
            Member::Function(_) => Kind::Function,
            Member::Tapscript(_) => Kind::Tapscript,
        }
    }

    fn has_body(&self) -> bool {
        match self {
            Member::Function(f) => f.has_body,
            Member::Tapscript(t) => t.has_body,
        }
    }

    fn is_override(&self) -> bool {
        match self {
            Member::Function(f) => f.is_override,
            Member::Tapscript(t) => t.is_override,
        }
    }

    /// Its parameter types and, for a helper, whether it is static and its result type.
    fn signature(&self) -> String {
        let types = |parameters: &[models::Parameter]| {
            let types: Vec<_> = parameters
                .iter()
                .map(|p| p.param_type.to_string())
                .collect();
            format!("({})", types.join(", "))
        };
        match self {
            Member::Function(f) => {
                let modifier = if f.is_static { "static " } else { "" };
                let result = f.return_type.as_ref().map(|ty| format!(" {ty}"));
                format!(
                    "{modifier}{}{}",
                    types(&f.parameters),
                    result.unwrap_or_default()
                )
            }
            Member::Tapscript(t) => types(&t.inputs),
        }
    }
}

/// One contract of a hierarchy: an abstract contract's section, or the extending contract's own
/// members.
struct Section<'a> {
    path: &'a str,
    contract: &'a Contract,
    /// The sections its `is` clause names, in order.
    bases: Vec<usize>,
    /// Every section it extends, directly or through another.
    ancestors: HashSet<usize>,
}

/// What a base parameter is in the contract inheriting it.
#[derive(Clone)]
enum Bound {
    Parameter(String),
    Literal(String),
}

/// Merge into `contract` the members it inherits from the abstract contracts its `is` clause
/// names, returning their paths. A contract that is not abstract inherits each winning body with
/// every base parameter replaced by its argument; an abstract one inherits only declarations,
/// since its bases may be unbound. `length` is the length of this file's text.
fn inherit(
    contract: &mut Contract,
    path: &str,
    length: usize,
    dependencies: &[String],
    loaded: &Loaded,
) -> Result<Vec<String>, LoadFailure> {
    let own = contract.clone();
    let error =
        |error: LoadError, span: Span| LoadFailure::from(CompileError::from(error).at(span));
    if own.bases.is_empty() {
        let functions = own.functions.iter().map(Member::Function);
        let mut members = functions.chain(own.tapscripts.iter().map(Member::Tapscript));
        return match members.find(Member::is_override) {
            Some(m) => {
                let kind = m.kind().describe();
                let name = m.name().to_string();
                Err(error(
                    LoadError::OverrideWithoutBase { kind, name },
                    m.span(),
                ))
            }
            None => Ok(Vec::new()),
        };
    }
    let mut direct: Vec<String> = Vec::new();
    for base in &own.bases {
        let name = &base.name;
        let found = dependencies.iter().find(|d| {
            let module = loaded.modules.get(*d);
            module.is_some_and(|m| m.contract.name == *name)
        });
        let name = name.clone();
        let Some(found) = found else {
            return Err(error(LoadError::UnknownContract { name }, base.span));
        };
        let target = &loaded.modules[found].contract;
        let problem = if target.is_library {
            LoadError::LibraryExtended { name }
        } else if !target.is_abstract {
            LoadError::NotAbstractBase { name }
        } else if direct.contains(found) {
            LoadError::ExtendedTwice { name }
        } else {
            direct.push(found.clone());
            continue;
        };
        return Err(error(problem, base.span));
    }
    let mut order = Vec::new();
    for base in &direct {
        extension_order(base, loaded, &mut order);
    }
    let index = |path: &String| order.iter().position(|p| p == path).expect("walked base");
    let mut sections: Vec<_> = order
        .iter()
        .map(|path| {
            let module = &loaded.modules[path];
            Section {
                path,
                contract: module.section.as_ref().expect("abstract section"),
                bases: module.bases.iter().map(index).collect(),
                ancestors: HashSet::new(),
            }
        })
        .collect();
    sections.push(Section {
        path,
        contract: &own,
        bases: direct.iter().map(index).collect(),
        ancestors: HashSet::new(),
    });
    for i in 0..sections.len() {
        let mut ancestors = HashSet::new();
        for &j in &sections[i].bases {
            ancestors.insert(j);
            ancestors.extend(sections[j].ancestors.iter().copied());
        }
        sections[i].ancestors = ancestors;
    }
    let me = sections.len() - 1;
    let name_of = |i: usize| &sections[i].contract.name;
    // This file locates an error at its own member or clause, or else at its name.
    let at = |i: usize, span: Span| if i == me { span } else { own.span };

    let mut members = Vec::new();
    for (i, section) in sections.iter().enumerate() {
        let functions = section
            .contract
            .functions
            .iter()
            .filter(|f| !f.is_imported());
        let tapscripts = section.contract.tapscripts.iter().map(Member::Tapscript);
        members.extend(
            functions
                .map(Member::Function)
                .chain(tapscripts)
                .map(|m| (i, m)),
        );
    }
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut identities = HashMap::new();
    for (k, (_, member)) in members.iter().enumerate() {
        let group = *identities
            .entry((member.name(), member.kind()))
            .or_insert_with(|| {
                groups.push(Vec::new());
                groups.len() - 1
            });
        groups[group].push(k);
    }
    let mut chosen = HashSet::new();
    for group in &groups {
        let (first_owner, first) = members[group[0]];
        let (kind, name) = (first.kind().describe(), first.name());
        for (n, &k) in group.iter().enumerate() {
            let (i, member) = members[k];
            if group[..n].iter().any(|&other| members[other].0 == i) {
                let kind = match member.kind() {
                    Kind::Tapscript => "tapscript",
                    _ => "function",
                };
                let name = name.to_string();
                let duplicate = LoadError::DuplicateMember { kind, name };
                return Err(error(duplicate, at(i, member.span())));
            }
            if member.signature() != first.signature() {
                let mismatch = LoadError::SignatureMismatch(Box::new(SignatureMismatch {
                    kind,
                    name: name.to_string(),
                    signature: member.signature(),
                    owner: name_of(i).clone(),
                    expected: first.signature(),
                    expected_owner: name_of(first_owner).clone(),
                }));
                return Err(error(mismatch, at(i, member.span())));
            }
            let replaces = group.iter().any(|&other| {
                let (j, other) = members[other];
                other.has_body() && sections[i].ancestors.contains(&j)
            });
            let name = name.to_string();
            let problem = match (member.is_override(), replaces, member.has_body()) {
                (true, false, _) => LoadError::OverrideWithoutBase { kind, name },
                (false, true, true) => LoadError::MissingOverride { kind, name },
                (false, true, false) => LoadError::DeclarationReplacesBody { kind, name },
                _ => continue,
            };
            return Err(error(problem, at(i, member.span())));
        }
        let bodies: Vec<_> = group
            .iter()
            .copied()
            .filter(|&k| members[k].1.has_body())
            .collect();
        let extends = |i: usize, j: usize| sections[i].ancestors.contains(&j);
        let winner = bodies.iter().copied().find(|&k| {
            let i = members[k].0;
            bodies
                .iter()
                .all(|&other| other == k || extends(i, members[other].0))
        });
        // An abstract contract leaves an unresolved choice to the contracts extending it.
        if winner.is_none() && !own.is_abstract {
            for (n, &a) in bodies.iter().enumerate() {
                for &b in &bodies[n + 1..] {
                    let (i, j) = (members[a].0, members[b].0);
                    if !extends(i, j) && !extends(j, i) {
                        let ambiguous = LoadError::AmbiguousBody {
                            kind,
                            name: name.to_string(),
                            first: name_of(i).clone(),
                            second: name_of(j).clone(),
                            contract: own.name.clone(),
                        };
                        return Err(error(ambiguous, own.span));
                    }
                }
            }
        }
        if !own.is_abstract {
            for &k in group.iter().filter(|&&k| !members[k].1.has_body()) {
                let i = members[k].0;
                if winner.is_some_and(|w| extends(members[w].0, i)) {
                    continue;
                }
                let missing = LoadError::MissingBody {
                    kind,
                    name: name.to_string(),
                    owner: name_of(i).clone(),
                    path: sections[i].path.to_string(),
                    winner: winner.map(|w| name_of(members[w].0).clone()),
                };
                return Err(error(missing, own.span));
            }
        }
        chosen.insert(winner.unwrap_or(group[0]));
    }

    // Inherited constants and helpers share one namespace with this contract's own names.
    let mut functions: HashMap<&str, usize> = HashMap::new();
    for (k, &(i, member)) in members.iter().enumerate() {
        if !chosen.contains(&k) || member.kind() == Kind::Tapscript {
            continue;
        }
        if let Some(&other) = functions.get(member.name()) {
            let (j, other) = members[other];
            if i != me || j != me {
                let span = if i == me {
                    member.span()
                } else {
                    at(j, other.span())
                };
                let clash = LoadError::InheritedNameClash {
                    name: member.name().to_string(),
                    first_kind: other.kind().describe(),
                    first_owner: name_of(j).clone(),
                    second_kind: member.kind().describe(),
                    second_owner: name_of(i).clone(),
                };
                return Err(error(clash, span));
            }
        }
        functions.insert(member.name(), k);
    }
    for constant in own.constants.iter().filter(|c| !c.name.contains('.')) {
        let collision = members.iter().enumerate().find(|(k, (i, member))| {
            chosen.contains(k) && *i != me && member.name() == constant.name
        });
        if let Some((_, &(i, member))) = collision {
            let collision = LoadError::ConstantCollision {
                constant: constant.name.clone(),
                kind: member.kind().describe(),
                name: member.name().to_string(),
                owner: name_of(i).clone(),
            };
            return Err(error(collision, constant.span));
        }
    }

    // Each base with parameters is bound once, by positional arguments that are this file's
    // constructor parameters or literals, constants already folded.
    let clauses: Vec<(usize, usize, &models::Base)> = sections
        .iter()
        .enumerate()
        .flat_map(|(i, s)| {
            let bases = s.bases.iter().zip(&s.contract.bases);
            bases.map(move |(&j, base)| (i, j, base))
        })
        .collect();
    let scope = types::build_scope_with_structs(&own.parameters, &own.structs);
    for &(_, j, base) in clauses.iter().filter(|c| c.0 == me) {
        let Some(args) = &base.args else {
            continue;
        };
        let parameters = &sections[j].contract.parameters;
        let name = &base.name;
        if args.len() != parameters.len() {
            let count = LoadError::BaseArgumentCount {
                base: name.clone(),
                expected: parameters.len(),
                actual: args.len(),
            };
            return Err(error(count, base.span));
        }
        for (arg, parameter) in args.iter().zip(parameters) {
            let bindable = match &arg.kind {
                ExprKind::Literal(_) => true,
                ExprKind::Name(path) => {
                    path.segments.is_empty() && own.parameters.iter().any(|p| p.name == path.root)
                }
                _ => false,
            };
            let mut typed = arg.clone();
            types::annotate_expression(&mut typed, &scope, &own.structs);
            let (base, parameter_name) = (name.clone(), parameter.name.clone());
            let problem = if !bindable {
                LoadError::BaseArgumentNotBindable {
                    base,
                    parameter: parameter_name,
                }
            } else if typed.ty != types::ArkType::Unknown
                && !parameter.param_type.ark_type().accepts(&typed.ty)
            {
                LoadError::BaseArgumentType {
                    base,
                    parameter: parameter_name,
                    expected: parameter.param_type.to_string(),
                    actual: typed.ty.as_str(),
                }
            } else {
                continue;
            };
            return Err(error(problem, arg.span));
        }
    }
    for (j, section) in sections.iter().enumerate().take(me) {
        if section.contract.parameters.is_empty() {
            continue;
        }
        let name = &section.contract.name;
        let binders = clauses
            .iter()
            .filter(|c| c.1 == j && c.2.args.is_some())
            .count();
        let named = clauses.iter().find(|c| c.0 == me && c.1 == j);
        let span = named.map_or(own.span, |c| c.2.span);
        let base = name.clone();
        if binders > 1 {
            return Err(error(LoadError::BaseBoundTwice { base }, span));
        }
        if binders == 0 && !own.is_abstract {
            return Err(error(LoadError::BaseNeverBound { base }, span));
        }
    }
    let mut bound: Vec<HashMap<String, Bound>> = vec![HashMap::new(); sections.len()];
    if !own.is_abstract {
        // A binder extends what it binds, so it comes later in `order` and is resolved first.
        for j in (0..me).rev() {
            let Some(&(i, _, base)) = clauses.iter().find(|c| c.1 == j && c.2.args.is_some())
            else {
                continue;
            };
            let args = base.args.as_deref().unwrap_or_default();
            for (parameter, arg) in sections[j].contract.parameters.iter().zip(args) {
                let value = match &arg.kind {
                    ExprKind::Literal(value) => Some(Bound::Literal(value.clone())),
                    ExprKind::Name(name) if i == me => Some(Bound::Parameter(name.root.clone())),
                    ExprKind::Name(name) => bound[i].get(&name.root).cloned(),
                    _ => None,
                };
                let value = value.ok_or_else(|| {
                    let base = base.name.clone();
                    CompileError::from(InternalError::UnboundBaseArgument { base })
                })?;
                bound[j].insert(parameter.name.clone(), value);
            }
        }
    }

    // Each file's text follows this file's and the one before it, so a span names one file.
    let mut offsets = vec![0; sections.len()];
    let mut inherited = Vec::new();
    let mut next = length + 1;
    for (i, section) in sections.iter().enumerate().take(me) {
        offsets[i] = next;
        let mut declaration = section.contract.declaration;
        shift(&mut declaration, next);
        // An abstract contract inherits declarations only, which no attribute is about.
        let mut attributes = match own.is_abstract {
            true => Vec::new(),
            false => section.contract.attributes.clone(),
        };
        // Its `@expect` is about its own text, which this contract does not inherit whole, such
        // as its parameters, so here it only allows.
        for attribute in attributes.iter_mut().filter(|a| a.name == "expect") {
            attribute.name = "allow".to_string();
        }
        shift_attributes(&mut attributes, next);
        inherited.push(models::Inherited {
            offset: next,
            file: section.path.to_string(),
            declaration,
            attributes,
        });
        next += loaded.modules[section.path].source.len() + 1;
    }
    // An inherited body resolves names in its own file's scope, so none it binds may be one of
    // this contract's constructor parameters.
    let reserved: HashSet<&str> = own.parameters.iter().map(|p| p.name.as_str()).collect();
    let mut functions = Vec::new();
    let mut tapscripts = Vec::new();
    for (k, &(i, member)) in members.iter().enumerate() {
        if !chosen.contains(&k) {
            continue;
        }
        // The inputs of a spend path reach the artifact beside the constructor's, which share no
        // name, as shadowing ensures in one file.
        let inputs = match member {
            _ if i == me || own.is_abstract => &[][..],
            Member::Function(function) if !function.is_private => &function.parameters[..],
            Member::Tapscript(tapscript) => &tapscript.inputs[..],
            Member::Function(_) => &[],
        };
        let clash = inputs
            .iter()
            .find_map(|input| own.parameters.iter().find(|p| p.name == input.name));
        if let Some(parameter) = clash {
            let shadowed = LoadError::InheritedInputShadowed {
                parameter: parameter.name.clone(),
                kind: member.kind().describe(),
                name: member.name().to_string(),
                owner: name_of(i).clone(),
                path: sections[i].path.to_string(),
            };
            return Err(error(shadowed, parameter.span));
        }
        match member {
            Member::Function(function) => {
                let mut function = function.clone();
                if i != me {
                    let declare = own.is_abstract;
                    inherit_function(&mut function, declare, &bound[i], &reserved, offsets[i])?;
                }
                functions.push(function);
            }
            Member::Tapscript(tapscript) => {
                let mut tapscript = tapscript.clone();
                if i != me {
                    let inherited =
                        inherit_tapscript(&mut tapscript, own.is_abstract, &bound[i], offsets[i]);
                    if let Err(error) = inherited {
                        let file = sections[i].path;
                        let error = CompileError::from(error).at(member.span());
                        let source = &loaded.modules[file].source;
                        return Err(locate(file, source, error, Some("validation")));
                    }
                }
                tapscripts.push(tapscript);
            }
        }
    }
    functions.extend(own.functions.iter().filter(|f| f.is_imported()).cloned());
    if !own.is_abstract {
        // The library helpers an inherited body calls.
        for section in &sections[..me] {
            for helper in section
                .contract
                .functions
                .iter()
                .filter(|f| f.is_imported())
            {
                if !functions.iter().any(|f| f.name == helper.name) {
                    functions.push(helper.clone());
                }
            }
        }
    }
    contract.functions = functions;
    contract.tapscripts = tapscripts;
    contract.inherited = inherited;
    Ok(direct)
}

/// Make `function`, written in another file, a member of the contract inheriting it: a
/// declaration when `declare`, else its body with each name it binds that `reserved` holds
/// marked, then each base parameter replaced as `bound` binds it. Its spans move by `offset`.
fn inherit_function(
    function: &mut models::Function,
    declare: bool,
    bound: &HashMap<String, Bound>,
    reserved: &HashSet<&str>,
    offset: usize,
) -> Result<(), CompileError> {
    if declare {
        function.statements.clear();
        function.attributes.clear();
        function.has_body = false;
    }
    let mut names: HashSet<String> = function.parameters.iter().map(|p| p.name.clone()).collect();
    for_each_binding(&mut function.statements, &mut |name| {
        names.insert(name.clone());
    });
    names.retain(|name| reserved.contains(name.as_str()));
    let mark = |name: &mut String| {
        if names.contains(name.as_str()) {
            name.push(models::RENAMED);
        }
    };
    function
        .parameters
        .iter_mut()
        .for_each(|p| mark(&mut p.name));
    for_each_binding(&mut function.statements, &mut |name| mark(name));
    let literals = bound
        .iter()
        .filter_map(|(name, bound)| match bound {
            Bound::Literal(value) => Some((name.clone(), value.clone())),
            Bound::Parameter(_) => None,
        })
        .collect();
    compiler::constants::fold_statements(&mut function.statements, &literals, &mut Vec::new())?;
    visit_statements(&mut function.statements, &mut |expression| {
        if let ExprKind::Name(path) | ExprKind::ArrayIndex { array: path, .. } =
            &mut expression.kind
        {
            // A name the body binds is never a base parameter, so this marks only its own.
            mark(&mut path.root);
            if let Some(Bound::Parameter(name)) = bound.get(&path.root) {
                path.root = name.clone();
            }
        }
        shift(&mut expression.span, offset);
        Ok(())
    })?;
    shift_statements(&mut function.statements, offset);
    shift(&mut function.span, offset);
    shift(&mut function.declaration, offset);
    shift_attributes(&mut function.attributes, offset);
    for parameter in &mut function.parameters {
        shift(&mut parameter.span, offset);
    }
    Ok(())
}

/// [`inherit_function`] for a tapscript, failing when a tweak base is bound to a value, since
/// only a constructor pubkey can be one.
fn inherit_tapscript(
    tapscript: &mut models::NamedTapscript,
    declare: bool,
    bound: &HashMap<String, Bound>,
    offset: usize,
) -> Result<(), LoadError> {
    use models::{KeyExpr, TapItem, TapOperand};
    if declare {
        tapscript.items.clear();
        tapscript.item_spans.clear();
        tapscript.attributes.clear();
        tapscript.has_body = false;
    }
    let operand = |operand: &mut TapOperand| {
        let TapOperand::Name(path) = operand else {
            return;
        };
        match bound.get(&path.root) {
            Some(Bound::Parameter(name)) => path.root = name.clone(),
            Some(Bound::Literal(value)) => *operand = TapOperand::Literal(value.clone()),
            None => {}
        }
    };
    for item in &mut tapscript.items {
        match item {
            TapItem::Hash { hash, .. } => operand(hash),
            TapItem::Older { value, .. } | TapItem::After { value, .. } => operand(value),
            TapItem::Sig { keys, .. } => {
                for key in keys {
                    match key {
                        KeyExpr::Ident(path) => match bound.get(&path.root) {
                            Some(Bound::Parameter(name)) => path.root = name.clone(),
                            Some(Bound::Literal(value)) => *key = KeyExpr::Literal(value.clone()),
                            None => {}
                        },
                        KeyExpr::Tweak { base, .. } => match bound.get(base) {
                            Some(Bound::Parameter(name)) => *base = name.clone(),
                            Some(Bound::Literal(value)) => {
                                return Err(LoadError::TweakBaseNotPubkey {
                                    base: base.clone(),
                                    value: value.clone(),
                                });
                            }
                            None => {}
                        },
                        KeyExpr::Literal(_) => {}
                    }
                }
            }
        }
    }
    shift(&mut tapscript.span, offset);
    shift(&mut tapscript.declaration, offset);
    shift_attributes(&mut tapscript.attributes, offset);
    for span in tapscript
        .inputs
        .iter_mut()
        .map(|i| &mut i.span)
        .chain(&mut tapscript.item_spans)
    {
        shift(span, offset);
    }
    Ok(())
}

/// Apply `f` to each name `statements` bind, and to each name they assign to, which a local or
/// parameter binds.
fn for_each_binding(statements: &mut [LocatedStatement], f: &mut impl FnMut(&mut String)) {
    use models::AssignmentTarget::{ArrayIndex, Binding};
    for statement in statements {
        match &mut statement.statement {
            Statement::LetBinding { name, .. } | Statement::Declaration { name, .. } => f(name),
            Statement::VarAssign {
                target: Binding(path) | ArrayIndex { array: path, .. },
                ..
            } => f(&mut path.root),
            Statement::IfElse {
                then_body,
                else_body,
                ..
            } => {
                for_each_binding(then_body, f);
                for_each_binding(else_body.as_deref_mut().unwrap_or_default(), f);
            }
            Statement::ForIn {
                index_var,
                value_var,
                body,
                ..
            } => {
                f(index_var);
                f(value_var);
                for_each_binding(body, f);
            }
            Statement::ForRange {
                index_var, body, ..
            } => {
                f(index_var);
                for_each_binding(body, f);
            }
            Statement::ForCount { body, .. } => for_each_binding(body, f),
            _ => {}
        }
    }
}

fn shift(span: &mut Span, offset: usize) {
    span.start += offset;
    span.end += offset;
}

fn shift_attributes(attributes: &mut [models::Attribute], offset: usize) {
    for attribute in attributes {
        shift(&mut attribute.span, offset);
        shift(&mut attribute.name_span, offset);
        for arg in &mut attribute.args {
            let (models::AttributeArg::Name(_, span) | models::AttributeArg::Text(_, span)) = arg;
            shift(span, offset);
        }
    }
}

/// Move the spans `statements` and their nested blocks hold, but not their expressions', by
/// `offset`.
fn shift_statements(statements: &mut [LocatedStatement], offset: usize) {
    for statement in statements {
        shift(&mut statement.span, offset);
        for span in statement.names.iter_mut().chain(&mut statement.branches) {
            shift(span, offset);
        }
        shift_attributes(&mut statement.attributes, offset);
        match &mut statement.statement {
            Statement::IfElse {
                then_body,
                else_body,
                ..
            } => {
                shift_statements(then_body, offset);
                shift_statements(else_body.as_deref_mut().unwrap_or_default(), offset);
            }
            Statement::ForIn { body, .. }
            | Statement::ForCount { body, .. }
            | Statement::ForRange { body, .. } => shift_statements(body, offset),
            _ => {}
        }
    }
}

fn validate_scope(
    contract: &Contract,
    structs: &HashSet<String>,
    contracts: &HashMap<String, &Contract>,
) -> Result<(), CompileError> {
    let at = |result: Result<(), LoadError>, span| {
        result.map_err(|error| CompileError::from(error).at(span))
    };
    let check_binding = |name: &str| {
        if contracts.contains_key(name) {
            Err(LoadError::ShadowsContract {
                name: name.to_string(),
            })
        } else {
            Ok(())
        }
    };
    for constant in &contract.constants {
        at(check_binding(&constant.name), constant.span)?;
    }
    let check_type = |ty: &models::TypeName| {
        let base = ty.base_name();
        if models::is_builtin_type(base)
            || models::is_builtin_struct(base)
            || structs.contains(base)
        {
            Ok(())
        } else {
            Err(LoadError::UnknownType {
                name: base.to_string(),
            })
        }
    };
    for parameter in contract
        .parameters
        .iter()
        .chain(contract.structs.iter().flat_map(|s| &s.fields))
        .chain(contract.functions.iter().flat_map(|f| &f.parameters))
        .chain(contract.tapscripts.iter().flat_map(|t| &t.inputs))
    {
        at(check_type(&parameter.param_type), parameter.span)?;
    }
    for parameter in contract
        .parameters
        .iter()
        .chain(contract.functions.iter().flat_map(|f| &f.parameters))
        .chain(contract.tapscripts.iter().flat_map(|t| &t.inputs))
    {
        at(check_binding(&parameter.name), parameter.span)?;
    }
    for function in &contract.functions {
        if let Some(ty) = &function.return_type {
            at(check_type(ty), function.span)?;
        }
        let mut scope = types::build_scope_with_structs(&contract.parameters, &contract.structs);
        scope.extend(types::build_scope_with_structs(
            &function.parameters,
            &contract.structs,
        ));
        let mut body = function.statements.clone();
        validate_local_types(&body, &check_type, &check_binding)?;
        visit_statements(&mut body, &mut |expression| {
            match &expression.kind {
                ExprKind::Call { name, .. } if name.contains('.') => {
                    let (owner, member) = name.split_once('.').expect("qualified name");
                    let target =
                        contracts
                            .get(owner)
                            .ok_or_else(|| LoadError::UnknownContract {
                                name: owner.to_string(),
                            })?;
                    let function = target
                        .functions
                        .iter()
                        .find(|f| f.name == member)
                        .ok_or_else(|| LoadError::UnknownFunction { name: name.clone() })?;
                    if !function.is_static {
                        return Err(LoadError::NotStaticFunction { name: name.clone() });
                    }
                    // Static but unexported is reachable only for a library's private helpers.
                    if !function.is_exported && owner != contract.name {
                        return Err(LoadError::PrivateLibraryFunction { name: name.clone() });
                    }
                }
                ExprKind::Name(path)
                    if !path.segments.is_empty() && contracts.contains_key(&path.root) =>
                {
                    return Err(LoadError::UnknownConstant { name: path.key() });
                }
                ExprKind::StructLiteral {
                    name: Some(name), ..
                } => {
                    check_type(&models::TypeName::Named(name.clone()))?;
                    if models::is_builtin_type(name) {
                        return Err(LoadError::NotStructType { name: name.clone() });
                    }
                }
                ExprKind::ContractInstance {
                    contract_name,
                    args,
                } => {
                    let name = contract_name.clone();
                    let Some(target) = contracts.get(contract_name) else {
                        return Err(LoadError::UnknownContract { name });
                    };
                    if target.is_library {
                        return Err(LoadError::LibraryInstantiated { name });
                    }
                    if target.is_abstract {
                        return Err(LoadError::AbstractInstantiated { name });
                    }
                    if contract_name == &contract.name {
                        return Err(LoadError::SelfInstantiation { name });
                    }
                    if args.len() != target.parameters.len() {
                        return Err(LoadError::ConstructorArgumentCount {
                            contract: name,
                            expected: target.parameters.len(),
                            got: args.len(),
                        });
                    }
                    for (arg, param) in args.iter().zip(&target.parameters) {
                        let mut arg = arg.clone();
                        types::annotate_expression(&mut arg, &scope, &contract.structs);
                        let actual = arg.ty;
                        if actual != types::ArkType::Unknown
                            && !param.param_type.ark_type().accepts(&actual)
                        {
                            return Err(LoadError::ConstructorArgumentType {
                                contract: name,
                                parameter: param.name.clone(),
                                expected: param.param_type.clone(),
                                got: actual.as_str(),
                            });
                        }
                    }
                }
                _ => {}
            }
            Ok(())
        })?;
    }
    Ok(())
}

fn validate_local_types(
    statements: &[LocatedStatement],
    check: &impl Fn(&models::TypeName) -> Result<(), LoadError>,
    binding: &impl Fn(&str) -> Result<(), LoadError>,
) -> Result<(), CompileError> {
    for statement in statements {
        let at = |result: Result<(), LoadError>| {
            result.map_err(|error| CompileError::from(error).at(statement.span))
        };
        match &statement.statement {
            Statement::Declaration {
                name,
                declared_type,
            } => {
                at(binding(name))?;
                at(check(declared_type))?;
            }
            Statement::LetBinding {
                name,
                declared_type,
                ..
            } => {
                at(binding(name))?;
                if let Some(ty) = declared_type {
                    at(check(ty))?;
                }
            }
            Statement::IfElse {
                then_body,
                else_body,
                ..
            } => {
                validate_local_types(then_body, check, binding)?;
                if let Some(body) = else_body {
                    validate_local_types(body, check, binding)?;
                }
            }
            Statement::ForIn {
                index_var,
                value_var,
                body,
                ..
            } => {
                at(binding(index_var))?;
                at(binding(value_var))?;
                validate_local_types(body, check, binding)?;
            }
            Statement::ForRange {
                index_var, body, ..
            } => {
                at(binding(index_var))?;
                validate_local_types(body, check, binding)?;
            }
            Statement::ForCount { body, .. } => {
                validate_local_types(body, check, binding)?;
            }
            _ => {}
        }
    }
    Ok(())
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
                if let models::AssignmentTarget::ArrayIndex { index, .. }
                | models::AssignmentTarget::Access(index) = target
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
    for child in models::child_exprs_mut(expr) {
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
