//! The high-level IR: every declaration of a program, each with a [`DefId`], and the names each
//! file can use for them. Names resolve once, here, instead of by comparing strings in each pass.

#[expect(dead_code, reason = "passes read bodies as they move onto the HIR")]
pub(crate) mod body;
mod inherit;
#[cfg(test)]
mod interpret;
mod lower;
#[cfg(test)]
mod tests;
pub(crate) mod ty;

use crate::front::constants;
use crate::front::types::typeck;
use std::collections::{BTreeMap, HashMap, HashSet};

use crate::diagnostics::Span;
use crate::front::syntax::ast::{Attribute, AttributeArg, Contract, Function};
use crate::front::syntax::parser::Selection;
use crate::language::constants::ConstantError;
use crate::language::types::TypeName;
use crate::support::arena::{Arena, Idx};
use body::{Body, BodySourceMap, Key, Res, Root, StmtId, TapBody, TapCheck, TypeRef};
pub(crate) use inherit::{Base, Binding, Derived, Literal, SuperTarget};

pub(crate) type FileId = Idx<File>;
pub(crate) type DefId = Idx<Def>;

pub(crate) struct File {
    pub(crate) path: String,
    /// The structs, contracts and libraries the file can name, by the name it uses: its own,
    /// then those its imports list.
    pub(crate) scope: BTreeMap<String, DefId>,
    /// `scope`, and each declaration the file reaches only through its imports, by its name or,
    /// where the file uses that name, by a stand-in such as `Policy#2`.
    // TODO(ir): the loader names declarations so; goes once messages name a declaration by its
    // file instead.
    pub(crate) names: BTreeMap<String, DefId>,
    pub(crate) structs: Vec<DefId>,
    pub(crate) contract: Option<DefId>,
    /// See [`Contract::attributed`].
    pub(crate) attributes: Vec<(Span, Vec<Attribute>)>,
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
    paths: HashMap<String, FileId>,
    pub(crate) defs: Arena<Def>,
    /// Each contract's and struct's members by kind and name; a function and a tapscript may
    /// share a name.
    members: HashMap<(DefId, DefKind, String), DefId>,
    /// The type each parameter, field and constant declares, and each function's result.
    pub(crate) declared_types: HashMap<DefId, TypeRef>,
    /// Each of `declared_types` as its declaration spells it.
    pub(crate) written_types: HashMap<DefId, TypeName>,
    /// The members of each contract and library, and the fields of each struct.
    children: HashMap<DefId, Vec<DefId>>,
    /// The private functions, which are spent only through leaves that tweak a key to them.
    pub(crate) private: HashSet<DefId>,
    /// The static helpers, which cannot read the constructor.
    pub(crate) statics: HashSet<DefId>,
    /// The static helpers another file may call.
    pub(crate) exported: HashSet<DefId>,
    /// The test functions, which compile only into a test artifact.
    pub(crate) tests: HashSet<DefId>,
    /// The test contracts, which hold tests and are never deployed, instantiated or extended.
    pub(crate) test_contracts: HashSet<DefId>,
    /// Each test's `@fails` attributes, which name the `require` it expects to fail.
    pub(crate) fails: HashMap<DefId, Vec<Attribute>>,
    /// Each function's body and each constant's value.
    pub(crate) bodies: HashMap<DefId, (Body, BodySourceMap)>,
    pub(crate) tapscripts: HashMap<DefId, (TapBody, BodySourceMap)>,
    /// The value of each constant, or the error evaluating it.
    pub(crate) constants: HashMap<DefId, Result<String, ConstantError>>,
    /// The types in each function's body.
    pub(crate) body_types: HashMap<DefId, typeck::Types>,
    /// The abstract contracts.
    pub(crate) abstracts: HashSet<DefId>,
    /// The functions and tapscripts declared without a body.
    pub(crate) bodiless: HashSet<DefId>,
    /// The functions and tapscripts marked `override`.
    pub(crate) overrides: HashSet<DefId>,
    /// The functions and tapscripts marked `virtual`.
    pub(crate) virtuals: HashSet<DefId>,
    /// The helpers of abstract contracts that stay in their files; see [`Program::extend`].
    pub(crate) file_scoped: HashSet<DefId>,
    /// Each contract's `is` clause.
    pub(crate) bases: HashMap<DefId, Vec<Base>>,
    /// See [`Program::ancestry`].
    ancestries: HashMap<DefId, Vec<DefId>>,
    /// The bases each `override(A, B)` names, by the function or tapscript it marks.
    pub(crate) override_lists: HashMap<DefId, Vec<Base>>,
    /// See [`Program::inherited_member`].
    inherited_members: HashMap<(DefId, DefKind, String), DefId>,
    /// See [`Program::derived`].
    derived: HashMap<DefId, Derived>,
}

impl Program {
    /// Whether `function` compiles to an Arkade Script of its own: for a function without a
    /// modifier, when `derived` is `None` or keeps it (declaring or inheriting it, not reaching an
    /// overridden parent body only via `super.`); and for a private function that returns no value,
    /// once a tapscript that `derived`, or else its own contract, keeps tweaks a key to a function
    /// that runs `function`.
    pub(crate) fn has_own_script(&self, derived: Option<&Derived>, function: DefId) -> bool {
        if self.tests.contains(&function) {
            return false;
        }
        if !self.private.contains(&function) {
            // `inherits` reads `inherited_members`, which excludes overridden ancestors.
            return derived.is_none_or(|d| {
                self.owner(function) == d.contract || self.inherits(d.contract, function)
            });
        }
        if self.statics.contains(&function) || self.declared_types.contains_key(&function) {
            return false;
        }
        let contract = derived.map_or_else(|| self.owner(function), |i| i.contract);
        // Checked on its own, a contract tweaks to the body it keeps, as an instance would.
        let own = Derived {
            contract,
            bindings: HashMap::new(),
        };
        let view = Some(derived.unwrap_or(&own));
        let runs = |f: DefId| self.dispatch(view, f, &self.defs[f].name) == function;
        let tweaks =
            |key: &Key| matches!(key, Key::Tweak { function: Res::Def(f), .. } if runs(*f));
        let tapscripts = self.children(contract, DefKind::Tapscript);
        let tapscripts = tapscripts.chain(self.inherited(contract, DefKind::Tapscript));
        let leaves = tapscripts.filter_map(|tapscript| self.tapscripts.get(&tapscript));
        leaves
            .flat_map(|(body, _)| &body.requires)
            .any(|r| matches!(&r.check, TapCheck::Sig { keys, .. } if keys.iter().any(tweaks)))
    }

    /// The message `test`'s `@fails` names, and where the attribute is; none for a malformed one,
    /// which the rules report.
    pub(crate) fn fails_message(&self, test: DefId) -> Option<(&str, Span)> {
        let attribute = self.fails.get(&test)?.first()?;
        match &attribute.args[..] {
            [AttributeArg::Text(message, _)] => Some((message, attribute.span)),
            _ => None,
        }
    }

    /// Whether `function` is checked as an entry, as an Arkade Script runs alone: a spend path with
    /// its own script, or a test.
    pub(crate) fn is_entry(&self, derived: Option<&Derived>, function: DefId) -> bool {
        self.tests.contains(&function) || self.has_own_script(derived, function)
    }

    /// Add `source`, a file that parsed, whether or not it checks; the files it imports were
    /// added before it.
    pub(crate) fn add(&mut self, source: &SourceFile) -> FileId {
        let file = self.declare(source);
        self.paths.insert(source.path.clone(), file);
        self.files[file].scope = self.scope(file, source);
        self.files[file].names = self.names(file, source);
        self.extend(file, source);
        for (def, ty, written) in self.declared_types(file, source) {
            self.declared_types.insert(def, ty);
            self.written_types.insert(def, written);
        }
        let bodies = self.lower(file, source);
        self.bodies.extend(bodies);
        let tapscripts = self.lower_tapscripts(file, source);
        self.tapscripts.extend(tapscripts);
        let constants = (self.defs.iter())
            .filter(|(_, def)| def.file == file && def.kind == DefKind::Constant)
            .map(|(def, _)| def);
        let values = constants::evaluate(self, constants.collect::<Vec<_>>());
        self.constants.extend(values);
        let functions = (self.bodies.iter())
            .filter(|(&def, _)| {
                self.defs[def].file == file && self.defs[def].kind == DefKind::Function
            })
            .map(|(&def, (body, _))| (def, typeck::function(self, def, body)));
        let typeck: Vec<_> = functions.collect();
        self.body_types.extend(typeck);
        self.record_derived(file);
        file
    }

    /// The file at `path`, once added.
    pub(crate) fn file(&self, path: &str) -> Option<FileId> {
        self.paths.get(path).copied()
    }

    /// The types `source`'s declarations in `file` state, resolved and as written.
    fn declared_types(&self, file: FileId, source: &SourceFile) -> Vec<(DefId, TypeRef, TypeName)> {
        let owner = self.files[file].contract;
        let ty =
            |def, ty: &TypeName| (def, lower::declared_type(self, file, owner, ty), ty.clone());
        let mut types = Vec::new();
        for (&def, definition) in self.files[file].structs.iter().zip(&source.ast.structs) {
            let fields = self.children(def, DefKind::Field).zip(&definition.fields);
            types.extend(fields.map(|(field, written)| ty(field, &written.param_type)));
        }
        let Some(owner) = owner else {
            return types;
        };
        let contract = &source.ast;
        let parameters = self
            .children(owner, DefKind::Parameter)
            .zip(&contract.parameters);
        types.extend(parameters.map(|(def, p)| ty(def, &p.param_type)));
        let constants = self.children(owner, DefKind::Constant);
        let constants = constants.zip(&contract.constants);
        types.extend(constants.map(|(def, c)| ty(def, &c.const_type)));
        let functions = self.functions(owner, contract);
        let results = functions.filter_map(|(def, f)| Some(ty(def, f.return_type.as_ref()?)));
        types.extend(results);
        types
    }

    /// `function`'s body, its spans and its statements.
    pub(crate) fn function_body(
        &self,
        function: DefId,
    ) -> Option<(&Body, &BodySourceMap, &[StmtId])> {
        let (body, map) = self.bodies.get(&function)?;
        match &body.root {
            Root::Statements(statements) => Some((body, map, statements)),
            Root::Value(_) => None,
        }
    }

    /// Each function `owner` declares, with its syntax in `ast`.
    fn functions<'a>(
        &'a self,
        owner: DefId,
        ast: &'a Contract,
    ) -> impl Iterator<Item = (DefId, &'a Function)> {
        self.children(owner, DefKind::Function).zip(&ast.functions)
    }

    /// The bodies of `source`'s functions and constants, which `file` declares.
    fn lower(&self, file: FileId, source: &SourceFile) -> Vec<(DefId, (Body, BodySourceMap))> {
        let Some(owner) = self.files[file].contract else {
            return Vec::new();
        };
        let ast = &source.ast;
        let functions = self.functions(owner, ast);
        let functions = functions.map(|(def, f)| (def, lower::function(self, file, owner, def, f)));
        let constants = self.children(owner, DefKind::Constant).zip(&ast.constants);
        let constants =
            constants.map(|(def, c)| (def, lower::value(self, file, owner, &c.value, false)));
        functions.chain(constants).collect()
    }

    /// `file`'s scope, and what its imports reach by their own names, as the loader names them.
    fn names(&self, file: FileId, source: &SourceFile) -> BTreeMap<String, DefId> {
        let mut names = self.files[file].scope.clone();
        let mut dependencies: Vec<FileId> = Vec::new();
        for (import, _) in &source.imports {
            if let Some(imported) = self.file(import).filter(|f| !dependencies.contains(f)) {
                dependencies.push(imported);
            }
        }
        let mut named: HashSet<DefId> = names.values().copied().collect();
        for dependency in dependencies {
            for &def in self.files[dependency].names.values() {
                if !named.insert(def) {
                    continue;
                }
                let declared = &self.defs[def].name;
                let mut name = declared.clone();
                if names.contains_key(declared) {
                    let mut stand_ins = (2..).map(|n| format!("{declared}#{n}"));
                    name = stand_ins
                        .find(|n| !names.contains_key(n))
                        .expect("a free name");
                }
                names.insert(name, def);
            }
        }
        names
    }

    /// The names `file` uses: its own declarations, then those `source`'s imports list.
    fn scope(&self, file: FileId, source: &SourceFile) -> BTreeMap<String, DefId> {
        let named = |def: DefId| (self.defs[def].name.clone(), def);
        let mut scope: BTreeMap<_, _> = self.files[file].declared().map(named).collect();
        // An import whose file failed to parse, or a name it does not declare, adds nothing.
        for (import, selection) in &source.imports {
            let Some(imported) = self.file(import) else {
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

    /// The leaf bodies of `source`'s tapscripts, which `file` declares.
    fn lower_tapscripts(
        &self,
        file: FileId,
        source: &SourceFile,
    ) -> Vec<(DefId, (TapBody, BodySourceMap))> {
        let Some(owner) = self.files[file].contract else {
            return Vec::new();
        };
        let tapscripts = self
            .children(owner, DefKind::Tapscript)
            .zip(&source.ast.tapscripts);
        tapscripts
            .map(|(def, tapscript)| (def, lower::tapscript(self, file, owner, tapscript)))
            .collect()
    }

    /// The file and name span of what `res` declares, in a body of `file` with `map`; `None`
    /// for what the operator supplies.
    pub(crate) fn definition_site(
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

    /// The source map of each function, constant and tapscript body, in declaration order, then
    /// of each argument of an `is` clause, with the contract whose clause it is in.
    pub(crate) fn source_maps(&self) -> impl Iterator<Item = (DefId, &BodySourceMap)> {
        let bodies = self.defs.iter().filter_map(|(def, _)| {
            let body = self.bodies.get(&def).map(|(_, map)| map);
            let map = body.or_else(|| self.tapscripts.get(&def).map(|(_, map)| map))?;
            Some((def, map))
        });
        let arguments = self.bases.iter().flat_map(|(&owner, bases)| {
            let arguments = bases.iter().flat_map(|base| base.args.iter().flatten());
            arguments.map(move |(_, map)| (owner, map))
        });
        bodies.chain(arguments)
    }

    /// `kind` named `name` in `owner`.
    pub(crate) fn member(&self, owner: DefId, kind: DefKind, name: &str) -> Option<DefId> {
        self.members.get(&(owner, kind, name.to_string())).copied()
    }

    fn declare(&mut self, source: &SourceFile) -> FileId {
        let file = self.files.alloc(File {
            path: source.path.clone(),
            scope: BTreeMap::new(),
            names: BTreeMap::new(),
            structs: Vec::new(),
            contract: None,
            attributes: (source.ast.attributed().into_iter())
                .map(|(span, attributes)| (span, attributes.to_vec()))
                .collect(),
        });
        let contract = &source.ast;
        for definition in &contract.structs {
            let span = definition.span;
            let owner = self.def(DefKind::Struct, &definition.name, file, span, None);
            let fields = (definition.fields.iter())
                .map(|field| self.def(DefKind::Field, &field.name, file, field.span, Some(owner)));
            let fields = fields.collect();
            self.children.insert(owner, fields);
            self.files[file].structs.push(owner);
        }
        if !contract.name.is_empty() {
            let kind = if contract.is_library {
                DefKind::Library
            } else {
                DefKind::Contract
            };
            let owner = self.def(kind, &contract.name, file, contract.span, None);
            let members = (members(contract).collect::<Vec<_>>().into_iter())
                .map(|(kind, name, span)| self.def(kind, name, file, span, Some(owner)));
            let members: Vec<_> = members.collect();
            let functions = members
                .iter()
                .filter(|&&m| self.defs[m].kind == DefKind::Function);
            for (&def, function) in functions.zip(&contract.functions) {
                if function.is_private {
                    self.private.insert(def);
                }
                if function.is_static {
                    self.statics.insert(def);
                }
                if function.is_exported {
                    self.exported.insert(def);
                }
                if function.is_test {
                    self.tests.insert(def);
                    let fails = function.attributes.iter().filter(|a| a.name == "fails");
                    let fails: Vec<_> = fails.cloned().collect();
                    if !fails.is_empty() {
                        self.fails.insert(def, fails);
                    }
                }
            }
            let callable = (members.iter())
                .filter(|&&m| matches!(self.defs[m].kind, DefKind::Function | DefKind::Tapscript));
            let own = contract.functions.iter();
            let tapscripts = contract
                .tapscripts
                .iter()
                .map(|t| (t.has_body, t.is_override, t.is_virtual));
            let declared = own
                .map(|f| (f.has_body, f.is_override, f.is_virtual))
                .chain(tapscripts);
            for (&def, (has_body, is_override, is_virtual)) in callable.zip(declared) {
                if !has_body {
                    self.bodiless.insert(def);
                }
                if is_override {
                    self.overrides.insert(def);
                }
                if is_virtual {
                    self.virtuals.insert(def);
                }
            }
            if contract.is_abstract {
                self.abstracts.insert(owner);
            }
            if contract.is_test {
                self.test_contracts.insert(owner);
            }
            self.children.insert(owner, members);
            self.files[file].contract = Some(owner);
        }
        file
    }

    /// The members of a contract or library, or the fields of a struct, in declaration order.
    pub(crate) fn children(&self, owner: DefId, kind: DefKind) -> impl Iterator<Item = DefId> + '_ {
        let children = self.children.get(&owner).into_iter().flatten().copied();
        children.filter(move |&child| self.defs[child].kind == kind)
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
            // A duplicate is an error; the first declaration keeps the name, as in the loader.
            self.members
                .entry((owner, kind, name.to_string()))
                .or_insert(def);
        }
        def
    }
}

/// The members `contract` declares, with their kinds and name spans.
fn members(contract: &Contract) -> impl Iterator<Item = (DefKind, &String, Span)> {
    let parameters = contract.parameters.iter();
    let functions = contract.functions.iter();
    let tapscripts = contract.tapscripts.iter();
    let constants = contract.constants.iter();
    parameters
        .map(|p| (DefKind::Parameter, &p.name, p.span))
        .chain(functions.map(|f| (DefKind::Function, &f.name, f.span)))
        .chain(tapscripts.map(|t| (DefKind::Tapscript, &t.name, t.span)))
        .chain(constants.map(|c| (DefKind::Constant, &c.name, c.span)))
}
