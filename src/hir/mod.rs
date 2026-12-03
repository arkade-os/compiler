//! The high-level IR: every declaration of a program, each with a [`DefId`], and the names each
//! file can use for them. Names resolve once, here, instead of by comparing strings in each pass.

#[expect(dead_code, reason = "passes read bodies as they move onto the HIR")]
pub(crate) mod body;
mod consts;
mod lower;
pub(crate) mod ty;
pub(crate) mod typeck;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::ops::{Index, IndexMut};

use crate::compiler::constants::ConstantError;
use crate::diagnostics::Span;
use crate::models::{self, Contract};
use crate::parser::Selection;
use body::{Body, BodySourceMap, Res, TapBody, Type};

/// An index into an [`Arena`] of `T`.
pub(crate) struct Idx<T> {
    raw: usize,
    item: PhantomData<fn() -> T>,
}

impl<T> Clone for Idx<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Idx<T> {}

impl<T> PartialEq for Idx<T> {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl<T> Eq for Idx<T> {}

impl<T> Hash for Idx<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl<T> Idx<T> {
    fn new(raw: usize) -> Self {
        Idx {
            raw,
            item: PhantomData,
        }
    }
}

impl<T> fmt::Debug for Idx<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}", self.raw)
    }
}

pub(crate) struct Arena<T> {
    items: Vec<T>,
}

impl<T> Default for Arena<T> {
    fn default() -> Self {
        Arena { items: Vec::new() }
    }
}

impl<T> Arena<T> {
    pub(crate) fn alloc(&mut self, item: T) -> Idx<T> {
        self.items.push(item);
        Idx::new(self.items.len() - 1)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (Idx<T>, &T)> {
        self.items
            .iter()
            .enumerate()
            .map(|(raw, item)| (Idx::new(raw), item))
    }
}

impl<T> Index<Idx<T>> for Arena<T> {
    type Output = T;

    fn index(&self, index: Idx<T>) -> &T {
        &self.items[index.raw]
    }
}

impl<T> IndexMut<Idx<T>> for Arena<T> {
    fn index_mut(&mut self, index: Idx<T>) -> &mut T {
        &mut self.items[index.raw]
    }
}

pub(crate) type FileId = Idx<File>;
pub(crate) type DefId = Idx<Def>;

pub(crate) struct File {
    pub(crate) path: String,
    /// The structs, contracts and libraries the file can name, by the name it uses: its own,
    /// then those its imports list.
    pub(crate) scope: BTreeMap<String, DefId>,
    pub(crate) structs: Vec<DefId>,
    pub(crate) contract: Option<DefId>,
}

impl File {
    /// The structs, then the contract or library, the file declares, which an import can list.
    fn declared(&self) -> impl Iterator<Item = DefId> + '_ {
        self.structs.iter().copied().chain(self.contract)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum DefKind {
    Contract,
    Library,
    Struct,
    Field,
    /// A constructor parameter.
    Parameter,
    Function,
    Tapscript,
    Constant,
}

pub(crate) struct Def {
    pub(crate) kind: DefKind,
    pub(crate) name: String,
    pub(crate) file: FileId,
    pub(crate) span: Span,
}

/// One file: its AST as parsed and the imports it lists, each resolved to the imported file's
/// path.
pub(crate) struct SourceFile {
    pub(crate) path: String,
    pub(crate) ast: Contract,
    pub(crate) imports: Vec<(String, Selection)>,
}

#[derive(Default)]
pub(crate) struct Program {
    pub(crate) files: Arena<File>,
    pub(crate) defs: Arena<Def>,
    /// Each contract's and struct's members by kind and name; a function and a tapscript may
    /// share a name.
    members: HashMap<(DefId, DefKind, String), DefId>,
    /// The type each parameter, field and constant declares, and each function's result.
    pub(crate) types: HashMap<DefId, Type>,
    /// Each function's body and each constant's value.
    pub(crate) bodies: HashMap<DefId, (Body, BodySourceMap)>,
    pub(crate) tapscripts: HashMap<DefId, (TapBody, BodySourceMap)>,
    /// The value of each constant, or the error evaluating it.
    pub(crate) constants: HashMap<DefId, Result<String, ConstantError>>,
    /// The types in each function's body.
    pub(crate) typeck: HashMap<DefId, typeck::Types>,
}

impl Program {
    /// The program of `modules`, the files that parsed, whether or not they check.
    pub(crate) fn new(modules: &[SourceFile]) -> Self {
        let mut program = Program::default();
        let files: HashMap<&str, FileId> = modules
            .iter()
            .map(|module| (module.path.as_str(), program.declare(module)))
            .collect();
        for module in modules {
            let file = files[module.path.as_str()];
            program.files[file].scope = program.scope(file, module, &files);
        }
        let types: Vec<_> = modules
            .iter()
            .flat_map(|module| program.declared_types(files[module.path.as_str()], module))
            .collect();
        program.types.extend(types);
        let mut bodies = Vec::new();
        let mut tapscripts = Vec::new();
        for module in modules {
            let file = files[module.path.as_str()];
            bodies.extend(program.lower(file, module));
            tapscripts.extend(program.lower_tapscripts(file, module));
        }
        program.bodies.extend(bodies);
        program.tapscripts.extend(tapscripts);
        program.constants = consts::evaluate(&program);
        let functions = (program.bodies.iter())
            .filter(|(&def, _)| program.defs[def].kind == DefKind::Function)
            .map(|(&def, (body, _))| (def, typeck::function(&program, def, body)));
        let typeck: HashMap<_, _> = functions.collect();
        program.typeck = typeck;
        program
    }

    /// The types `module`'s declarations in `file` state.
    fn declared_types(&self, file: FileId, module: &SourceFile) -> Vec<(DefId, Type)> {
        let owner = self.files[file].contract;
        let ty = |ty| lower::declared_type(self, file, owner, ty);
        let mut types = Vec::new();
        for (&def, definition) in self.files[file].structs.iter().zip(&module.ast.structs) {
            for field in &definition.fields {
                let field_def = self.member(def, DefKind::Field, &field.name);
                types.extend(field_def.map(|field_def| (field_def, ty(&field.param_type))));
            }
        }
        let Some(owner) = owner else {
            return types;
        };
        let contract = &module.ast;
        let parameters =
            (contract.parameters.iter()).map(|p| (DefKind::Parameter, &p.name, &p.param_type));
        let constants = (contract.constants.iter())
            .filter(|c| !c.name.contains('.'))
            .map(|c| (DefKind::Constant, &c.name, &c.const_type));
        let results = (contract.functions.iter())
            .filter_map(|f| Some((DefKind::Function, &f.name, f.return_type.as_ref()?)));
        for (kind, name, declared) in parameters.chain(constants).chain(results) {
            if let Some(def) = self.member(owner, kind, name) {
                types.push((def, ty(declared)));
            }
        }
        types
    }

    /// The bodies of `module`'s functions and constants, which `file` declares.
    fn lower(&self, file: FileId, module: &SourceFile) -> Vec<(DefId, (Body, BodySourceMap))> {
        let Some(owner) = self.files[file].contract else {
            return Vec::new();
        };
        let member = |kind, name| {
            let def = self.member(owner, kind, name);
            def.expect("every member is declared")
        };
        let functions = module.ast.functions.iter().map(|function| {
            let def = member(DefKind::Function, &function.name);
            (def, lower::function(self, file, owner, function))
        });
        let constants = module
            .ast
            .constants
            .iter()
            .filter(|c| !c.name.contains('.'));
        let constants = constants.map(|constant| {
            let def = member(DefKind::Constant, &constant.name);
            (def, lower::constant(self, file, owner, &constant.value))
        });
        functions.chain(constants).collect()
    }

    /// The names `file` uses: its own declarations, then those `module`'s imports list.
    fn scope(
        &self,
        file: FileId,
        module: &SourceFile,
        files: &HashMap<&str, FileId>,
    ) -> BTreeMap<String, DefId> {
        let named = |def: DefId| (self.defs[def].name.clone(), def);
        let mut scope: BTreeMap<_, _> = self.files[file].declared().map(named).collect();
        // An import whose file failed to parse, or a name it does not declare, adds nothing.
        for (import, selection) in &module.imports {
            let Some(&imported) = files.get(import.as_str()) else {
                continue;
            };
            let imported = &self.files[imported];
            match selection {
                None => scope.extend(imported.declared().map(named)),
                Some(names) => scope.extend(names.iter().filter_map(|name| {
                    let mut declared = imported.declared();
                    let def = declared.find(|&def| self.defs[def].name == name.name)?;
                    Some((name.local().0.to_string(), def))
                })),
            }
        }
        scope
    }

    /// The leaf bodies of `module`'s tapscripts, which `file` declares.
    fn lower_tapscripts(
        &self,
        file: FileId,
        module: &SourceFile,
    ) -> Vec<(DefId, (TapBody, BodySourceMap))> {
        let Some(owner) = self.files[file].contract else {
            return Vec::new();
        };
        let lower = |tapscript: &models::NamedTapscript| {
            let def = self.member(owner, DefKind::Tapscript, &tapscript.name);
            let def = def.expect("every tapscript is declared");
            (def, lower::tapscript(self, file, owner, tapscript))
        };
        module.ast.tapscripts.iter().map(lower).collect()
    }

    /// The file and name span of what `res` declares, in a body of `file` with `map`; `None`
    /// for what the operator supplies.
    pub(crate) fn target(
        &self,
        file: FileId,
        res: Res,
        map: &BodySourceMap,
    ) -> Option<(&str, Span)> {
        match res {
            Res::Local(local) => Some((self.files[file].path.as_str(), map.locals[&local])),
            Res::Def(def) => {
                let def = &self.defs[def];
                Some((self.files[def.file].path.as_str(), def.span))
            }
            Res::Operator(_) | Res::Err => None,
        }
    }

    /// The source map of each function, constant and tapscript body, in declaration order.
    pub(crate) fn source_maps(&self) -> impl Iterator<Item = (DefId, &BodySourceMap)> {
        self.defs.iter().filter_map(|(def, _)| {
            let body = self.bodies.get(&def).map(|(_, map)| map);
            let map = body.or_else(|| self.tapscripts.get(&def).map(|(_, map)| map))?;
            Some((def, map))
        })
    }

    /// `kind` named `name` in `owner`.
    pub(crate) fn member(&self, owner: DefId, kind: DefKind, name: &str) -> Option<DefId> {
        self.members.get(&(owner, kind, name.to_string())).copied()
    }

    fn declare(&mut self, module: &SourceFile) -> FileId {
        let file = self.files.alloc(File {
            path: module.path.clone(),
            scope: BTreeMap::new(),
            structs: Vec::new(),
            contract: None,
        });
        let contract = &module.ast;
        for definition in &contract.structs {
            let span = definition.span;
            let owner = self.def(DefKind::Struct, &definition.name, file, span, None);
            for field in &definition.fields {
                self.def(DefKind::Field, &field.name, file, field.span, Some(owner));
            }
            self.files[file].structs.push(owner);
        }
        if !contract.name.is_empty() {
            let kind = if contract.is_library {
                DefKind::Library
            } else {
                DefKind::Contract
            };
            let owner = self.def(kind, &contract.name, file, contract.span, None);
            for (kind, name, span) in members(contract) {
                self.def(kind, name, file, span, Some(owner));
            }
            self.files[file].contract = Some(owner);
        }
        file
    }

    fn def(
        &mut self,
        kind: DefKind,
        name: &str,
        file: FileId,
        span: Span,
        parent: Option<DefId>,
    ) -> DefId {
        let def = self.defs.alloc(Def {
            kind,
            name: name.to_string(),
            file,
            span,
        });
        if let Some(owner) = parent {
            self.members.insert((owner, kind, name.to_string()), def);
        }
        def
    }
}

/// The members `contract` declares itself, with their kinds and name spans.
pub(crate) fn members(contract: &Contract) -> impl Iterator<Item = (DefKind, &String, Span)> {
    let parameters = contract.parameters.iter();
    let functions = contract.functions.iter().filter(|f| !f.is_imported());
    let tapscripts = contract.tapscripts.iter();
    let constants = contract.constants.iter().filter(|c| !c.name.contains('.'));
    parameters
        .map(|p| (DefKind::Parameter, &p.name, p.span))
        .chain(functions.map(|f| (DefKind::Function, &f.name, f.span)))
        .chain(tapscripts.map(|t| (DefKind::Tapscript, &t.name, t.span)))
        .chain(constants.map(|c| (DefKind::Constant, &c.name, c.span)))
}
