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
use crate::front::program::{FileId, Program};
use crate::front::rules;
use crate::front::sources::{import_path, rename_type, LoadError, LoadedFile, ModuleGraph};
use crate::products::artifact::hash;
use crate::products::artifact::{ContractJson, SourceBundle};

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
                hash.map_err(|error| match first_new_site(&self.program, file, name) {
                    Some((span, file)) if error.span.is_none() => CompileError {
                        file,
                        ..error.at(span)
                    },
                    _ => error,
                })
            },
        )
        .and_then(|mut json| restore_declared_names(root, &mut json).map(|()| json))
        .map_err(EmitError::Codegen)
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
    let mut names = HashMap::new();
    let structs = json.structs.iter().map(|s| &s.name);
    for (kind, used) in [
        ("structs", structs.collect::<Vec<_>>()),
        ("contracts", json.contracts.keys().collect()),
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

/// The span of the first `new name(...)` in the functions `entry`'s contract compiles, own or
/// inherited: its spending paths, then the helpers they call; with the file an inherited one is in.
fn first_new_site(program: &Program, entry: FileId, name: &str) -> Option<(Span, Option<String>)> {
    let target = Res::Def(*program.files[entry].names.get(name)?);
    let contract = program.files[entry].contract?;
    let derived = program.derived(contract);
    let mut compiled = program.script_functions(contract);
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
                    // An imported helper's site is not this contract's to report.
                    let own = owner == contract || program.extends(contract, owner);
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
