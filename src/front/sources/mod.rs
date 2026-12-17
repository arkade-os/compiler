//! Program loading: reads an entry file and its imports, resolves names across files,
//! and checks each module once, producing a [`ModuleGraph`] that reports diagnostics and emits
//! the entry's artifact. Imports are acyclic. Each module's AST names every struct, contract and
//! library by the name its file uses, which is unique in that file; code a module takes from an
//! import is renamed to those names.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::{error, fmt, iter, mem};

use crate::diagnostics::{self, Diagnostic, Span};
use crate::front::check;
use crate::front::constants::{leaf, legacy_ast_folding};
use crate::front::lints::{Level, Levels, Lints};
use crate::front::program;
use crate::front::rules;
use crate::front::syntax::ast;
use crate::front::syntax::ast::{Contract, ExprKind, Expression, LocatedStatement, Statement};
use crate::front::syntax::parser;
use crate::front::syntax::parser::ParseError;
use crate::front::tapscript::CheckedLeaf;
use crate::front::Error;
use crate::language::types::ArkType;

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
    TestContractEntry,
    TestContractImported {
        import: String,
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
    TestContractInstantiated {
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
            LoadError::TestContractEntry => f.write_str(
                "entry file declares a test contract, which compiles only into a test artifact, with \
                 `--tests`, `compile_tests` or `compileTests`",
            ),
            LoadError::TestContractImported { import } => write!(
                f,
                "'{import}' declares a test contract, which only a test contract can import"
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
            LoadError::TestContractInstantiated { name } => {
                write!(f, "test contract '{name}' cannot be instantiated")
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
pub(crate) struct LoadedFile {
    /// The file's own declarations, typed, with the structs and helpers its imports reach.
    pub(crate) contract: Contract,
    /// When the contract extends abstract contracts, `contract` with the members it inherits:
    /// what code generation compiles, and the static helpers an importer copies.
    // TODO(ir): goes with `instance::inherit`, which builds it, once emission reads the HIR.
    pub(crate) merged: Option<Contract>,
    pub(crate) own_structs: HashSet<String>,
    /// The declaration each struct, contract and library name in `contract` stands for: the
    /// file's own, those its imports make visible, and those it reaches only through them.
    pub(crate) names: BTreeMap<String, Declaration>,
    /// Each name in `names` standing in for a declared name that another declaration takes in
    /// this file, with the import that reaches it, as written, and its span.
    pub(crate) stand_ins: HashMap<String, (String, Span)>,
    pub(crate) lints: Lints,
    pub(crate) leaves: Vec<CheckedLeaf>,
}

impl LoadedFile {
    /// The names the file declares, which an import can list: its structs in declaration order,
    /// then its contract or library.
    fn declared(&self) -> impl Iterator<Item = &String> {
        let contract = Some(&self.contract.name).filter(|name| !name.is_empty());
        let structs = self.contract.structs.iter().map(|s| &s.name);
        structs
            .filter(|name| self.own_structs.contains(*name))
            .chain(contract)
    }
}

/// `load()`'s failure: one error, or the diagnostics `check::check_module` collected for one
/// file, which may be in the files it inherits from.
pub(crate) enum LoadFailure {
    Error(Error),
    /// A diagnostic, and the string the `compile_*` functions return.
    Located(Box<Diagnostic>, String),
    Diagnostics(Vec<Diagnostic>),
}

impl From<LoadError> for LoadFailure {
    fn from(error: LoadError) -> Self {
        LoadFailure::Error(error.into())
    }
}

impl From<Error> for LoadFailure {
    fn from(error: Error) -> Self {
        LoadFailure::Error(error)
    }
}

pub(crate) fn relative_path(path: &str) -> Result<String, LoadError> {
    if path.starts_with('/') || path.contains('\\') || path.contains(':') {
        return Err(LoadError::SourcePathNotRelative {
            path: path.to_string(),
        });
    }
    normalize(Path::new(path))
}

pub(crate) fn normalize(path: &Path) -> Result<String, LoadError> {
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

pub(crate) fn import_path(importer: &str, import: &str) -> Result<String, LoadError> {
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
pub(crate) fn is_relative(import: &str) -> bool {
    import.starts_with("./") || import.starts_with("../")
}

/// The key of `files` that `import` in `importer` names: the path next to the importer, or, for
/// an import that is not relative and names no file there, its path from the root of `files`
/// when that is a file.
pub(crate) fn resolve_in(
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

/// Told of each file that parses, whether or not it checks, with the imports it selects.
pub(crate) type OnFile<'a> =
    &'a mut dyn FnMut(&program::Program, program::FileId, &[(String, Span, parser::Selection)]);

/// What loading records of each file that parses, whether or not it checks.
pub(crate) struct Collected<'a> {
    /// Set when an editor asked for the files' symbols.
    pub(crate) on_file: Option<OnFile<'a>>,
    pub(crate) program: program::Program,
}

pub(crate) struct ModuleGraph {
    pub(crate) modules: BTreeMap<String, LoadedFile>,
    /// Each import as its importer, its text and span, and the path it resolved to.
    pub(crate) imports: Vec<(String, String, Span, String)>,
    pub(crate) program: program::Program,
}

impl ModuleGraph {
    /// Load `entry` and its imports, recording each file that parses in `collected`.
    pub(crate) fn load(
        entry: &str,
        read: &mut impl FnMut(&str) -> Result<String, LoadError>,
        resolve: &mut impl FnMut(&str, &str) -> Result<String, LoadError>,
        collected: &mut Collected,
    ) -> Result<Self, LoadFailure> {
        let mut loaded = ModuleGraph {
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
    pub(crate) fn lint_diagnostics(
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
}

fn load(
    path: &str,
    entry: &str,
    read: &mut impl FnMut(&str) -> Result<String, LoadError>,
    resolve: &mut impl FnMut(&str, &str) -> Result<String, LoadError>,
    loaded: &mut ModuleGraph,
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
        let pairs = parser::parse_pairs(source).map_err(|error| {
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
                LoadFailure::Error(error) => locate(path, source, error.at(span), None),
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
                                            suggestion: diagnostics::closest_name(
                                                &name.name, declared,
                                            )
                                            .map(str::to_string),
                                        };
                                        return Err(Error::from(error).at(name.span).into());
                                    }
                                    if let Some((alias, at)) =
                                        name.alias.as_ref().filter(|(a, _)| reserved(a))
                                    {
                                        let error = LoadError::ReservedAlias {
                                            name: alias.clone(),
                                        };
                                        return Err(Error::from(error).at(*at).into());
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
                Err(error) if collected.on_file.is_some() => {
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
        // Only a test contract reaches a test contract, so no test enters what a contract compiles.
        if parsed.as_ref().is_ok_and(|contract| !contract.is_test) {
            let test = |d: &&String| loaded.modules.get(*d).is_some_and(|m| m.contract.is_test);
            if let Some(dependency) = dependencies.iter().find(test) {
                let (import, span) = &spelled[dependency];
                let error = LoadError::TestContractImported {
                    import: import.clone(),
                };
                failed.get_or_insert_with(|| {
                    locate(path, source, Error::from(error).at(*span), None)
                });
            }
        }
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
                if let Some(on_file) = &mut collected.on_file {
                    on_file(&collected.program, file, &selections);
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
            legacy_ast_folding::evaluate_declarations(&mut contract)?;
            leaf::fill_tap_items(&mut contract)?;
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
            if let (Some(on_file), Some(file)) = (&mut collected.on_file, hir_file) {
                on_file(&collected.program, file, &selections);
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
                        let names = mem::take(&mut expression.name_spans);
                        expression.name_spans =
                            library.name_spans.iter().copied().chain(names).collect();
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
            if let Some(on_file) = &mut collected.on_file {
                on_file(&collected.program, hir_file, &selections);
            }
            return Err(error.into());
        }
        let mut seen: HashSet<_> = contract.structs.iter().map(|s| s.name.clone()).collect();
        let program = &collected.program;
        let bases: HashSet<&String> = (extending.filter(|_| contract.is_test))
            .map(|owner| program.ancestry(owner))
            .unwrap_or_default()
            .into_iter()
            .map(|base| &program.files[program.defs[base].file].path)
            .collect();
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
            // names they call to. A test contract also calls the private helpers of the contracts
            // it extends.
            let merged = loaded.modules[dependency].merged.as_ref();
            let base = bases.contains(dependency);
            let lent = |f: &&ast::Function| {
                f.is_static || base && f.is_private && f.has_body && f.origin.is_none()
            };
            for function in (merged.unwrap_or(imported).functions.iter()).filter(lent) {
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
        let require_entrypoint =
            path == entry && !contract.is_library && !contract.is_abstract && !contract.is_test;
        let checked = (&collected.program, hir_file);
        let prepared = check::check_module(&mut contract, checked, require_entrypoint, path);
        // ponytail: a local typed by a stand-in, such as `let made = S.mk(a);`, keeps the stand-in
        // as its symbol's type, so hover shows `Policy#2` and completion offers no fields; give
        // symbols the readable name and its struct's fields if editors need them.
        if let Some(on_file) = &mut collected.on_file {
            on_file(&collected.program, hir_file, &selections);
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
            owner => {
                (owner.and_then(|owner| collected.program.derived(owner))).map(|_| contract.clone())
            }
        };
        contract.functions.retain(|f| f.origin.is_none());
        contract.tapscripts.retain(|t| t.origin.is_none());
        loaded.modules.insert(
            path.to_string(),
            LoadedFile {
                contract,
                merged,
                own_structs,
                names,
                stand_ins: renamed,
                lints: prepared.lints,
                leaves: prepared.leaves,
            },
        );
        Ok(())
    });
    active.pop();
    result.map_err(|error| {
        let mut failure = match error {
            LoadFailure::Error(error) => locate(path, &source, error, Some("validation")),
            other => other,
        };
        let readable = |message: &mut String| *message = name_stand_ins(message, &stand_ins);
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
            LoadFailure::Error(_) => {}
        }
        failure
    })
}

/// `message` with each stand-in of `stand_ins` written as its declared name and the import that
/// reaches it: `'P#2[2]'` reads `'P[2]' from './wrap.ark'`, and a bare `P#2` reads
/// `'P' from './wrap.ark'`.
fn name_stand_ins(message: &str, stand_ins: &HashMap<String, (String, String)>) -> String {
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
pub(crate) fn locate(path: &str, source: &str, error: Error, code: Option<&str>) -> LoadFailure {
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
    loaded: &ModuleGraph,
    spelled: &HashMap<String, (String, Span)>,
    names: &mut BTreeMap<String, Declaration>,
    locals: &mut HashMap<Declaration, String>,
) -> Result<(), Error> {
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
            return Err(Error::from(error).at(at));
        }
    }
    Ok(())
}

/// Name each declaration `dependencies` reach that the file does not name yet: by its declared
/// name, or when the file uses that, by a stand-in no identifier can spell. Returns each
/// stand-in with the import reaching its declaration, as written, and its span.
fn reached_names(
    dependencies: &[String],
    loaded: &ModuleGraph,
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
fn renames(module: &LoadedFile, locals: &HashMap<Declaration, String>) -> HashMap<String, String> {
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
) -> Result<(), Error> {
    if ast::is_builtin_type(&contract.name)
        || ast::is_builtin_struct(&contract.name)
        || matches!(contract.name.as_str(), "tx" | "this")
    {
        let name = contract.name.clone();
        let error = LoadError::ReservedContractName { name };
        return Err(Error::from(error).at(contract.span));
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
            return Err(Error::from(error).at(span));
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
pub(crate) fn rename_type(ty: &mut ast::TypeName, names: &HashMap<String, String>) {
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
) -> Result<(), Error> {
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

pub(crate) fn visit_statements(
    statements: &mut [LocatedStatement],
    visit: &mut impl FnMut(&mut Expression) -> Result<(), LoadError>,
) -> Result<(), Error> {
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
) -> Result<(), Error> {
    for child in ast::child_exprs_mut(expr) {
        visit_expression(child, visit)?;
    }
    let span = expr.span;
    visit(expr).map_err(|error| Error::from(error).at(span))
}
