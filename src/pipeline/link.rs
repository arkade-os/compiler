//! Emission of the entry contract, with the artifact of every contract it instantiates compiled
//! first so its `codeHash` can be pinned, and the declared names restored in the artifact.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::mem;

use super::analysis::{bundle_paths_unchecked, render};
use super::codegen;
use crate::diagnostics::{self, Diagnostic, Severity, Span};
use crate::error::{CompileError, InternalError};
use crate::front::lints::Levels;
use crate::front::program::body::{Expr, Res};
use crate::front::program::{DefKind, FileId, Program};
use crate::front::rules;
use crate::front::sources::{import_path, rename_type, LoadError, LoadedFile, ModuleGraph};
use crate::front::syntax::ast::StructDefinition;
use crate::products::artifact::hash;
use crate::products::artifact::{
    ArkadeScript, ContractJson, SourceBundle, TestArtifact, TestFunctionGroup,
};

pub(super) enum EmitError {
    /// The entry declares no contract to compile, as a library or an abstract contract does.
    NotDeployable(LoadError),
    DeniedLints(Vec<Diagnostic>),
    Codegen(CompileError),
}

impl ModuleGraph {
    /// `files` are the sources of the modules `entry` reaches, `paths` their bundle paths where
    /// those differ, and `contracts` the artifact of each contract compiled so far for this
    /// artifact, by path.
    pub(super) fn compile_entry(
        &self,
        entry: &str,
        files: &BTreeMap<String, String>,
        paths: &BTreeMap<String, String>,
        options: crate::CompileOptions,
        levels: &Levels,
        contracts: &mut BTreeMap<String, ContractJson>,
    ) -> Result<ContractJson, EmitError> {
        let root = &self.modules[entry];
        if root.contract.is_library {
            return Err(EmitError::NotDeployable(LoadError::LibraryEntry));
        }
        if root.contract.is_abstract {
            return Err(EmitError::NotDeployable(LoadError::AbstractEntry));
        }
        if root.contract.is_test {
            return Err(EmitError::NotDeployable(LoadError::TestContractEntry));
        }
        let (bundle, warnings) = self.bundle(entry, files, paths, levels)?;
        let file = self.program.file(entry).ok_or_else(|| {
            EmitError::Codegen(CompileError::from(InternalError::ContractNotLoaded {
                name: entry.to_string(),
            }))
        })?;
        codegen::build_artifact(
            &self.program,
            file,
            &root.leaves,
            bundle,
            warnings,
            options,
            &mut |name| {
                let hash = match self.program.files[file].names.get(name) {
                    Some(&child) => {
                        let path = &self.program.files[self.program.defs[child].file].path;
                        self.compile_child(path, files, paths, options, levels, contracts)
                    }
                    None => Err(InternalError::ContractNotLoaded {
                        name: name.to_string(),
                    }
                    .into()),
                };
                hash.map_err(
                    |error| match first_new_site(&self.program, file, name, false) {
                        Some((span, file)) if error.span.is_none() => CompileError {
                            file,
                            ..error.at(span)
                        },
                        _ => error,
                    },
                )
            },
        )
        .and_then(|mut json| restore_declared_names(root, &mut json).map(|()| json))
        .map_err(EmitError::Codegen)
    }

    /// The tests of `entry` and, for a concrete contract, its spend groups. Both share the
    /// names and child contracts of one artifact.
    pub(super) fn compile_tests_entry(
        &self,
        entry: &str,
        files: &BTreeMap<String, String>,
        paths: &BTreeMap<String, String>,
        options: crate::CompileOptions,
        levels: &Levels,
        contracts: &mut BTreeMap<String, ContractJson>,
    ) -> Result<TestArtifact, EmitError> {
        let root = &self.modules[entry];
        let (bundle, warnings) = self.bundle(entry, files, paths, levels)?;
        let file = self.program.file(entry).ok_or_else(|| {
            EmitError::Codegen(CompileError::from(InternalError::ContractNotLoaded {
                name: entry.to_string(),
            }))
        })?;
        let mut child_hash = |name: &str, tests| {
            let hash = match self.program.files[file].names.get(name) {
                Some(&child) => {
                    let path = &self.program.files[self.program.defs[child].file].path;
                    self.compile_child(path, files, paths, options, levels, contracts)
                }
                None => Err(InternalError::ContractNotLoaded {
                    name: name.to_string(),
                }
                .into()),
            };
            hash.map_err(
                |error| match first_new_site(&self.program, file, name, tests) {
                    Some((span, file)) if error.span.is_none() => CompileError {
                        file,
                        ..error.at(span)
                    },
                    _ => error,
                },
            )
        };
        let mut artifact =
            codegen::build_tests(&self.program, file, bundle, paths, warnings, &mut |name| {
                child_hash(name, true)
            })
            .map_err(EmitError::Codegen)?;
        let contract = &root.contract;
        if !contract.is_library && !contract.is_abstract && !contract.is_test {
            let spend = codegen::build_artifact(
                &self.program,
                file,
                &root.leaves,
                artifact.source.take().expect("build_tests sets source"),
                Vec::new(),
                options,
                &mut |name| child_hash(name, false),
            )
            .map_err(EmitError::Codegen)?;
            artifact.source = spend.source;
            artifact.compiler = spend.compiler;
            artifact.spend_groups = spend
                .functions
                .into_iter()
                .map(|mut group| {
                    let source_map = group
                        .arkade
                        .as_mut()
                        .map(|script| mem::take(&mut script.source_map));
                    TestFunctionGroup { group, source_map }
                })
                .collect();
            // Both paths use the same local names and child cache. Merge before restoring
            // declared names so distinct declarations that would collide are diagnosed.
            artifact.contracts.extend(spend.contracts);
            let used: HashSet<_> = spend.structs.iter().map(|s| &s.name).collect();
            artifact.structs.retain(|s| !used.contains(&s.name));
            artifact.structs.splice(..0, spend.structs);
        }
        let scripts = artifact
            .spend_groups
            .iter_mut()
            .filter_map(|function| function.group.arkade.as_mut())
            .chain(artifact.tests.iter_mut().map(|test| &mut test.arkade));
        restore_names(
            root,
            &mut artifact.structs,
            scripts,
            &mut artifact.contracts,
        )
        .map_err(EmitError::Codegen)?;
        Ok(artifact)
    }

    /// The `source` bundle of `entry`, the files it reaches by their bundle paths in `paths`, and
    /// the entry's lints at `levels` as warnings; failing on a lint `levels` denies.
    fn bundle(
        &self,
        entry: &str,
        files: &BTreeMap<String, String>,
        paths: &BTreeMap<String, String>,
        levels: &Levels,
    ) -> Result<(SourceBundle, Vec<String>), EmitError> {
        let lints = self.lint_diagnostics(entry, levels, files);
        let denied: Vec<_> = lints
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .cloned()
            .collect();
        if !denied.is_empty() {
            return Err(EmitError::DeniedLints(denied));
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
        Ok((bundle, warnings))
    }

    /// The `codeHash` of the contract declared in `path`, compiled as the entry from the files it
    /// reaches, failing where that compilation fails, with its artifact kept in `contracts` by
    /// path. Imports are acyclic and a contract cannot instantiate itself, so the recursion ends.
    fn compile_child(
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
                let keys: BTreeMap<_, _> = bundle_paths_unchecked(path, &reached, &included)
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
        let compiled = match rules::check(checked, true).first() {
            Some(issue) => {
                let file = issue.file.as_deref().unwrap_or(path);
                let source = files.get(file).map_or("", String::as_str);
                let message = diagnostics::located(&issue.to_string(), issue.span, source);
                Err(format!("{file}: {message}"))
            }
            None => self
                .compile_entry(path, &reached, &paths, options, levels, contracts)
                .map_err(|error| match error {
                    EmitError::NotDeployable(error) => format!("{path}: {error}"),
                    EmitError::DeniedLints(errors) => render(&errors, files),
                    EmitError::Codegen(error) => {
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
fn restore_declared_names(
    module: &LoadedFile,
    json: &mut ContractJson,
) -> Result<(), CompileError> {
    let scripts = json
        .functions
        .iter_mut()
        .filter_map(|group| group.arkade.as_mut());
    if !restore_names(module, &mut json.structs, scripts, &mut json.contracts)? {
        return Ok(());
    }
    let updated_at = json.updated_at.take();
    json.fingerprint = None;
    json.fingerprint = Some(hash::sha256(json)?);
    json.updated_at = updated_at;
    Ok(())
}

/// [`restore_declared_names`] for the parts of an artifact that name structs and contracts;
/// whether it renamed any.
fn restore_names<'a>(
    module: &LoadedFile,
    structs: &mut [StructDefinition],
    scripts: impl Iterator<Item = &'a mut ArkadeScript>,
    contracts: &mut BTreeMap<String, String>,
) -> Result<bool, CompileError> {
    let mut names = HashMap::new();
    for (kind, used) in [
        (
            "structs",
            structs.iter().map(|s| &s.name).collect::<Vec<_>>(),
        ),
        ("contracts", contracts.keys().collect()),
    ] {
        let mut taken: HashMap<&str, &String> = HashMap::new();
        for local in used {
            let name = match module.stand_ins.contains_key(local) {
                true => &module.names[local].1,
                false => local,
            };
            if let Some(other) = taken.insert(name, local) {
                let span = module.stand_ins.get(local).or(module.stand_ins.get(other));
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
        return Ok(false);
    }
    for definition in structs {
        if let Some(name) = names.get(&definition.name) {
            definition.name = name.clone();
        }
        for field in &mut definition.fields {
            rename_type(&mut field.param_type, &names);
        }
    }
    for script in scripts {
        // An inherited input can name a struct hidden from the entry file.
        for input in &mut script.inputs {
            let ty = &mut input.param_type;
            let end = ty.find('[').unwrap_or(ty.len());
            if let Some(name) = names.get(&ty[..end]) {
                ty.replace_range(..end, name);
            }
        }
        for token in &mut script.asm {
            let child = token.strip_prefix("<CONTRACT:");
            if let Some((local, rest)) = child.and_then(|child| child.split_once('(')) {
                if let Some(name) = names.get(local) {
                    *token = format!("<CONTRACT:{name}({rest}");
                }
            }
        }
    }
    *contracts = mem::take(contracts)
        .into_iter()
        .map(|(local, hash)| (names.get(&local).cloned().unwrap_or(local), hash))
        .collect();
    Ok(true)
}

/// The span of the first `new name(...)` in the functions `entry`'s contract compiles, own or
/// inherited: its spending paths, or with `tests` its tests, then the helpers they call; with the
/// file an inherited one is in.
fn first_new_site(
    program: &Program,
    entry: FileId,
    name: &str,
    tests: bool,
) -> Option<(Span, Option<String>)> {
    let target = Res::Def(*program.files[entry].names.get(name)?);
    let contract = program.files[entry].contract?;
    let derived = program.derived(contract);
    let mut compiled = match tests {
        true => (program.children(contract, DefKind::Function))
            .filter(|function| program.tests.contains(function))
            .collect(),
        false => program.script_functions(contract),
    };
    let mut next = 0;
    while let Some(&function) = compiled.get(next) {
        next += 1;
        let (body, map) = &program.bodies[&function];
        for (id, expr) in body.exprs.iter() {
            match expr {
                Expr::ContractInstance { contract, .. } if *contract == target => {
                    let file = program.defs[function].file;
                    let origin = (file != entry).then(|| program.files[file].path.clone());
                    return Some((map.exprs[&id], origin));
                }
                Expr::Call {
                    function: Res::Def(callee),
                    name,
                    ..
                } => {
                    let callee = program.dispatch(derived, *callee, name);
                    let owner = program.owner(callee);
                    // An imported helper's site is not this contract's to report, nor for a
                    // test a base's, which the test's own span stands in for.
                    let own = owner == contract || !tests && program.extends(contract, owner);
                    if own && !compiled.contains(&callee) {
                        compiled.push(callee);
                    }
                }
                _ => {}
            }
        }
    }
    None
}
