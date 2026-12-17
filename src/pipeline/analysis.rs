//! A program loaded and checked, and the artifact it compiles to: [`Analysis`], built from files
//! in memory or on disk.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{self, Path, PathBuf};

use super::link::EmitError;
use crate::diagnostics::{self, Diagnostic, Severity};
use crate::front;
use crate::front::lints::Levels;
use crate::front::program;
use crate::front::sources::{
    import_path, is_relative, locate, normalize, relative_path, resolve_in, Collected, LoadError,
    LoadFailure, ModuleGraph, OnFile,
};
use crate::front::syntax::ast::Contract;
use crate::products::artifact::{ContractJson, TestArtifact};
use crate::symbols::Symbols;

/// A program after parsing, import resolution, typing and validation, before code generation.
pub struct Analysis {
    entry: String,
    loaded: Result<ModuleGraph, LoadFailure>,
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
        let mut collect = |program: &program::Program, file, imports: &[_]| {
            table.record_file(program, file, imports);
        };
        let on_file: Option<OnFile> = match symbols {
            true => Some(&mut collect),
            false => None,
        };
        let mut collected = Collected {
            on_file,
            program: program::Program::default(),
        };
        let loaded = ModuleGraph::load(&entry, &mut record, &mut resolve, &mut collected);
        let program = collected.program;
        if symbols {
            table.add_references(&program);
        }
        let loaded = loaded.map(|loaded| ModuleGraph { program, ..loaded });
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
    pub(crate) fn hir(&self) -> Option<(&program::Program, program::FileId)> {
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
            Ok(loaded) => loaded.lint_diagnostics(&self.entry, levels, &self.sources),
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
        let deployable = |contract: &Contract| {
            !contract.is_library && !contract.is_abstract && !contract.is_test
        };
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
        self.emit(|loaded, contracts| {
            let (sources, paths) = (&self.sources, &self.paths);
            loaded.compile_entry(&self.entry, sources, paths, options, levels, contracts)
        })
    }

    /// The test artifact of the entry file, with each lint at its default level: see
    /// [`Analysis::compile_tests_with`].
    pub fn compile_tests(
        &self,
        options: crate::CompileOptions,
    ) -> Result<TestArtifact, Vec<Diagnostic>> {
        self.compile_tests_with(options, &Default::default())
            .map(|(artifact, _)| artifact)
    }

    /// The test artifact: the tests of the entry file's contract, library or test contract, each
    /// compiled unoptimized whatever `options` says, with the artifact of every contract a test
    /// instantiates, compiled with `options` as [`Analysis::compile_with_contracts`] compiles
    /// them. An abstract contract or a file without tests has an empty `tests`. Fails as
    /// [`Analysis::compile_with`] does.
    pub fn compile_tests_with(
        &self,
        options: crate::CompileOptions,
        levels: &Levels,
    ) -> Result<(TestArtifact, Vec<ContractJson>), Vec<Diagnostic>> {
        self.emit(|loaded, contracts| {
            let (sources, paths) = (&self.sources, &self.paths);
            loaded.compile_tests_entry(&self.entry, sources, paths, options, levels, contracts)
        })
    }

    /// What `emit` compiles from the loaded program, with the artifact of every contract it
    /// compiled on the way, once per `codeHash`, in name order.
    fn emit<T>(
        &self,
        emit: impl FnOnce(&ModuleGraph, &mut BTreeMap<String, ContractJson>) -> Result<T, EmitError>,
    ) -> Result<(T, Vec<ContractJson>), Vec<Diagnostic>> {
        let loaded = self
            .loaded
            .as_ref()
            .map_err(|error| error.diagnostics(&self.entry))?;
        let mut contracts = BTreeMap::new();
        let artifact = emit(loaded, &mut contracts).map_err(|error| match error {
            EmitError::NotDeployable(error) => {
                vec![Diagnostic::error(&self.entry, error.to_string())]
            }
            EmitError::DeniedLints(errors) => errors,
            EmitError::Codegen(error) => vec![error.diagnostic(&self.entry)],
        })?;
        let mut contracts: Vec<_> = contracts.into_values().collect();
        contracts.sort_by(|a, b| a.name.cmp(&b.name));
        let mut hashes = HashSet::new();
        contracts.retain(|contract| hashes.insert(contract.code_hash.clone()));
        Ok((artifact, contracts))
    }

    /// `compile`, failing with the message the `compile_*` functions return.
    pub(crate) fn compile_message(
        &self,
        options: crate::CompileOptions,
    ) -> Result<ContractJson, String> {
        let loaded = self
            .loaded
            .as_ref()
            .map_err(|error| error.message(&self.sources))?;
        loaded
            .compile_entry(
                &self.entry,
                &self.sources,
                &self.paths,
                options,
                &Default::default(),
                &mut BTreeMap::new(),
            )
            .map_err(|error| match error {
                EmitError::NotDeployable(error) => format!("{}: {error}", self.entry),
                EmitError::DeniedLints(errors) => render(&errors, &self.sources),
                EmitError::Codegen(error) => {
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
            LoadFailure::Error(error) => vec![Diagnostic::error(entry, error.to_string())],
        }
    }

    /// The string the `compile_*` functions return, with each file's text in `sources`.
    fn message(&self, sources: &BTreeMap<String, String>) -> String {
        match self {
            LoadFailure::Error(error) => error.to_string(),
            LoadFailure::Located(_, message) => message.clone(),
            LoadFailure::Diagnostics(diagnostics) => render(diagnostics, sources),
        }
    }
}

/// [`diagnostics::render_errors`] for errors in several files: each run of one file's errors
/// after the file's path, against its text in `sources`.
pub(super) fn render(diagnostics: &[Diagnostic], sources: &BTreeMap<String, String>) -> String {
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
    loaded: &ModuleGraph,
) -> Result<BTreeMap<String, String>, LoadFailure> {
    let paths = bundle_paths_unchecked(entry, sources, included);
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
                let error = front::Error::from(error).at(*span);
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
pub(super) fn bundle_paths_unchecked(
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
