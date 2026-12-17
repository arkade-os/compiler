//! Definitions and references with their source positions, for editors, read from the HIR. Each
//! analyzed file's definitions are recorded in turn, so an import lists its dependency's exports.

use std::collections::{HashMap, HashSet};

use crate::diagnostics::Span;
use crate::front::program;
use crate::front::program::body::{Body, BodySourceMap, ExprId, Local, LocalId, Stmt, StmtId};
use crate::front::syntax::parser;
use crate::front::types::typeck::Types;
use crate::language::types::ArkType;
use crate::language::types::TypeName;
use crate::support::arena::Arena;

/// What a [`Definition`] declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SymbolKind {
    Contract,
    Library,
    Struct,
    Constant,
    Function,
    Tapscript,
    Parameter,
    Variable,
    /// A struct field, whose `owner` is the struct.
    Field,
}

impl SymbolKind {
    /// The kind as editors receive it, such as `function`.
    pub fn name(self) -> &'static str {
        match self {
            SymbolKind::Contract => "contract",
            SymbolKind::Library => "library",
            SymbolKind::Struct => "struct",
            SymbolKind::Constant => "constant",
            SymbolKind::Function => "function",
            SymbolKind::Tapscript => "tapscript",
            SymbolKind::Parameter => "parameter",
            SymbolKind::Variable => "variable",
            SymbolKind::Field => "field",
        }
    }
}

/// A declared name and where it is declared.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Definition {
    pub name: String,
    pub kind: SymbolKind,
    /// The declared type, or the inferred one of a `let`; `None` when there is neither.
    pub ty: Option<TypeName>,
    pub file: String,
    /// Byte range of the name.
    pub span: Span,
    /// Where a function parameter or local can be used; `None` for file-level names.
    pub visible: Option<Span>,
    /// The struct a field belongs to.
    pub owner: Option<String>,
}

/// A use of a name, which `definition` indexes in [`Symbols::definitions`].
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Reference {
    pub file: String,
    pub span: Span,
    pub definition: usize,
}

/// The definitions of every analyzed file and the references to them.
// LIMITATION: references cover bindings, calls, `new`, constants and `is` clauses; struct
// fields, type names and tapscript operands have no spans in the AST, so they are skipped until
// they get them.
#[derive(Debug, Clone, Default)]
pub struct Symbols {
    definitions: Vec<Definition>,
    references: Vec<Reference>,
    /// Each file's names visible to a file importing it, such as `Fees` and `Fees.DELAY`.
    exports: HashMap<String, HashMap<String, usize>>,
    /// Each file's file-level names, its own and those it imports.
    globals: HashMap<String, HashMap<String, usize>>,
}

impl Symbols {
    pub fn definitions(&self) -> &[Definition] {
        &self.definitions
    }

    pub fn references(&self) -> &[Reference] {
        &self.references
    }

    /// The definition of the name at `offset` in `file`, from a reference or the name itself.
    /// A name's end counts, so a cursor just after it finds it.
    pub fn definition_at(&self, file: &str, offset: usize) -> Option<&Definition> {
        let at = |span: Span| span.start <= offset && offset <= span.end;
        self.references
            .iter()
            .find(|reference| reference.file == file && at(reference.span))
            .map(|reference| &self.definitions[reference.definition])
            .or_else(|| {
                self.definitions
                    .iter()
                    .find(|definition| definition.file == file && at(definition.span))
            })
    }

    /// Every name usable at `offset` in `file`, as it is written there (such as `Fees.DELAY`),
    /// with its definition: the file-level names, then the parameters and locals in scope.
    pub fn visible_at(&self, file: &str, offset: usize) -> Vec<(&str, &Definition)> {
        let mut visible: Vec<_> = self
            .globals
            .get(file)
            .into_iter()
            .flatten()
            .map(|(name, &id)| (name.as_str(), &self.definitions[id]))
            .collect();
        visible
            .sort_by(|(a, x), (b, y)| (&x.file, x.span.start, a).cmp(&(&y.file, y.span.start, b)));
        visible.extend(
            self.definitions
                .iter()
                .filter(|d| d.file == file)
                .filter(|d| {
                    d.visible
                        .is_some_and(|v| v.start <= offset && offset < v.end)
                })
                .map(|d| (d.name.as_str(), d)),
        );
        // Broken source can repeat a name; the latest definition, the innermost, shadows.
        let mut seen = HashSet::new();
        visible.reverse();
        visible.retain(|(name, _)| seen.insert(*name));
        visible.reverse();
        visible
    }

    /// Record the definitions of `file`, which imports the names each of `imports` selects from
    /// its dependency, under their aliases.
    pub(crate) fn record_file(
        &mut self,
        program: &program::Program,
        file: program::FileId,
        imports: &[(String, Span, parser::Selection)],
    ) {
        let path = program.files[file].path.as_str();
        let mut names = Names::default();
        // A dependency that failed before its names were recorded has none.
        for (dependency, _, selection) in imports {
            let Some(exports) = self.exports.get(dependency) else {
                continue;
            };
            for (name, &id) in exports {
                // A member such as `Fees.DELAY` comes with its owner.
                let (declaration, member) = name.split_once('.').unwrap_or((name, ""));
                let local = match selection {
                    None => declaration,
                    Some(listed) => match listed.iter().find(|n| n.name == declaration) {
                        Some(listed) => listed.local().0,
                        None => continue,
                    },
                };
                let name = match member {
                    "" => local.to_string(),
                    member => format!("{local}.{member}"),
                };
                names.globals.insert(name, id);
            }
        }
        let contract = program.files[file].contract;
        // A test contract also calls its bases' helpers and its libraries' functions, `private`
        // ones included, qualified by the name this file gives their owner.
        let tested = contract.filter(|own| program.test_contracts.contains(own));
        for (local, &owner) in tested
            .map(|_| &program.files[file].scope)
            .into_iter()
            .flatten()
        {
            let callable = (program.children(owner, program::DefKind::Function))
                .filter(|&function| tested.is_some_and(|own| program.test_reaches(own, function)));
            for function in callable {
                let def = &program.defs[function];
                let path = program.files[def.file].path.as_str();
                let recorded = (self.definitions.iter())
                    .position(|definition| definition.file == path && definition.span == def.span);
                if let Some(id) = recorded {
                    names.globals.insert(format!("{local}.{}", def.name), id);
                }
            }
        }
        let mut collector = Collector {
            symbols: self,
            program,
            file,
        };
        let owner = contract.map(|def| program.defs[def].name.as_str());
        let children = |kind| {
            contract
                .into_iter()
                .flat_map(move |c| program.children(c, kind))
        };
        if let (Some(def), Some(owner)) = (contract, owner) {
            let kind = match program.defs[def].kind {
                program::DefKind::Library => SymbolKind::Library,
                _ => SymbolKind::Contract,
            };
            let id = collector.def(def, kind);
            names.export(owner.to_string(), id);
        }
        for &definition in &program.files[file].structs {
            let id = collector.def(definition, SymbolKind::Struct);
            let name = &program.defs[definition].name;
            names.export(name.clone(), id);
            for field in program.children(definition, program::DefKind::Field) {
                let id = collector.def(field, SymbolKind::Field);
                collector.symbols.definitions[id].owner = Some(name.clone());
            }
        }
        for constant in children(program::DefKind::Constant) {
            let id = collector.def(constant, SymbolKind::Constant);
            names.member(owner, &program.defs[constant].name, id, true);
        }
        let mut seen = HashSet::new();
        for function in children(program::DefKind::Function) {
            let id = collector.def(function, SymbolKind::Function);
            // An entrypoint cannot be called, so only a helper is a name in scope: the first
            // declaration of its name, which is the one a call resolves to.
            let first = seen.insert(program.defs[function].name.as_str());
            if program.private.contains(&function) && first {
                let exported = program.exported.contains(&function);
                names.member(owner, &program.defs[function].name, id, exported);
            }
        }
        for tapscript in children(program::DefKind::Tapscript) {
            let id = collector.def(tapscript, SymbolKind::Tapscript);
            // A helper with the same name is what a call means.
            let name = program.defs[tapscript].name.clone();
            names.globals.entry(name).or_insert(id);
            if let Some((body, map)) = program.tapscripts.get(&tapscript) {
                collector.inputs(&body.locals, &body.inputs, map);
            }
        }
        for parameter in children(program::DefKind::Parameter) {
            let id = collector.def(parameter, SymbolKind::Parameter);
            names
                .globals
                .insert(program.defs[parameter].name.clone(), id);
        }
        collector
            .symbols
            .globals
            .insert(path.to_string(), names.globals);
        // A listed name and its alias each refer to the declaration.
        for (dependency, _, selection) in imports {
            let exports = collector.symbols.exports.get(dependency);
            for listed in selection.iter().flatten() {
                let Some(&definition) = exports.and_then(|exports| exports.get(&listed.name))
                else {
                    continue;
                };
                for span in [
                    Some(listed.span),
                    listed.alias.as_ref().map(|(_, span)| *span),
                ] {
                    collector
                        .symbols
                        .references
                        .extend(span.map(|span| Reference {
                            file: path.to_string(),
                            span,
                            definition,
                        }));
                }
            }
        }
        for function in children(program::DefKind::Function) {
            let Some((body, map, statements)) = program.function_body(function) else {
                continue;
            };
            collector.inputs(&body.locals, &body.params, map);
            let types = program.body_types.get(&function);
            collector.statements((body, map, types), statements, map.declaration.end);
        }
        self.exports.insert(path.to_string(), names.exports);
    }

    /// Add a reference for each name `program` resolves to a recorded definition, then order
    /// every reference by its position.
    pub(crate) fn add_references(&mut self, program: &program::Program) {
        let definitions: HashMap<_, _> = (self.definitions.iter().enumerate())
            .map(|(id, definition)| ((definition.file.as_str(), definition.span), id))
            .collect();
        let names = program.source_maps().flat_map(|(def, map)| {
            let file = program.defs[def].file;
            let names = map.names.iter();
            names.map(move |&(span, res)| (file, span, program.definition_site(file, res, map)))
        });
        // Each base an `is` clause or an `override` list names.
        let lists = program.bases.iter().chain(&program.override_lists);
        let bases = lists.flat_map(|(&owner, bases)| {
            let file = program.defs[owner].file;
            bases.iter().filter_map(move |base| {
                let def = &program.defs[base.def?];
                let target = (program.files[def.file].path.as_str(), def.span);
                Some((file, base.span, Some(target)))
            })
        });
        for (file, span, target) in names.chain(bases) {
            if let Some(&definition) = target.and_then(|target| definitions.get(&target)) {
                let file = program.files[file].path.clone();
                let reference = Reference {
                    file,
                    span,
                    definition,
                };
                self.references.push(reference);
            }
        }
        (self.references).sort_by(|a, b| (&a.file, a.span.start).cmp(&(&b.file, b.span.start)));
    }
}

/// The file-level names of one file, and those an importing file sees.
#[derive(Default)]
struct Names {
    globals: HashMap<String, usize>,
    exports: HashMap<String, usize>,
}

impl Names {
    fn export(&mut self, name: String, id: usize) {
        self.globals.insert(name.clone(), id);
        self.exports.insert(name, id);
    }

    /// A member resolves bare and as `Owner.name`; an exported one also in importing files.
    fn member(&mut self, owner: Option<&str>, name: &str, id: usize, exported: bool) {
        self.globals.insert(name.to_string(), id);
        if let Some(owner) = owner {
            let qualified = format!("{owner}.{name}");
            if exported {
                self.export(qualified, id);
            } else {
                self.globals.insert(qualified, id);
            }
        }
    }
}

/// Records one file's definitions.
struct Collector<'a> {
    symbols: &'a mut Symbols,
    program: &'a program::Program,
    file: program::FileId,
}

/// A function body, with its spans and types.
type At<'a> = (&'a Body, &'a BodySourceMap, Option<&'a Types>);

impl Collector<'_> {
    fn define(
        &mut self,
        name: &str,
        kind: SymbolKind,
        ty: Option<TypeName>,
        span: Span,
        visible: Option<Span>,
    ) -> usize {
        self.symbols.definitions.push(Definition {
            name: name.to_string(),
            kind,
            ty,
            file: self.program.files[self.file].path.clone(),
            span,
            visible,
            owner: None,
        });
        self.symbols.definitions.len() - 1
    }

    /// Define a file-level declaration, with its type as written and its array sizes folded.
    fn def(&mut self, def: program::DefId, kind: SymbolKind) -> usize {
        let written = self.program.written_types.get(&def);
        let ty = written.map(|ty| {
            self.program
                .spelled(self.file, ty, &self.program.def_ty(def))
        });
        let def = &self.program.defs[def];
        self.define(&def.name, kind, ty, def.span, None)
    }

    /// Define the parameters or inputs `locals` declares, visible across their declaration.
    fn inputs(&mut self, locals: &Arena<Local>, inputs: &[LocalId], map: &BodySourceMap) {
        for &input in inputs {
            let ty = self.declared(locals, map, input);
            let visible = Some(map.declaration);
            let name = &locals[input].name;
            self.define(name, SymbolKind::Parameter, ty, map.locals[&input], visible);
        }
    }

    /// The type `local` declares, as written with its array sizes folded.
    fn declared(
        &self,
        locals: &Arena<Local>,
        map: &BodySourceMap,
        local: LocalId,
    ) -> Option<TypeName> {
        let written = map.types.get(&local)?;
        Some(match &locals[local].ty {
            Some(ty) => (self.program).spelled(self.file, written, &self.program.ty(ty)),
            None => written.clone(),
        })
    }

    fn local(&mut self, at: At, local: LocalId, ty: Option<TypeName>, start: usize, end: usize) {
        let visible = Some(Span { start, end });
        let (body, map, _) = at;
        let span = map.locals[&local];
        self.define(
            &body.locals[local].name,
            SymbolKind::Variable,
            ty,
            span,
            visible,
        );
    }

    /// The type `at` gives `expr`, if it has one.
    fn type_of(&self, at: At, expr: ExprId) -> Option<ArkType> {
        let ty = at.2?.exprs.get(&expr)?;
        Some(self.program.ark_type(self.file, ty))
    }

    /// Define the locals `statements` bind, each visible from its binding to `end`, the end of
    /// its block.
    fn statements(&mut self, at: At, statements: &[StmtId], end: usize) {
        let int = || Some(TypeName::Named("int".to_string()));
        let (body, map, _) = at;
        for &statement in statements {
            let after = map.stmts[&statement].end;
            match &body.stmts[statement] {
                Stmt::Declare { local, .. } => {
                    let ty = self.declared(&body.locals, map, *local);
                    self.local(at, *local, ty, after, end)
                }
                Stmt::Let { local, value, .. } => {
                    let inferred = || known(&self.type_of(at, *value)?);
                    let declared = self.declared(&body.locals, map, *local);
                    let ty = declared.or_else(inferred);
                    self.local(at, *local, ty, after, end);
                }
                Stmt::If {
                    then, otherwise, ..
                } => {
                    let branches = &map.branches[&statement];
                    self.statements(at, then, branches[0].end);
                    if let Some(otherwise) = otherwise {
                        self.statements(at, otherwise, branches[1].end);
                    }
                }
                Stmt::ForIn {
                    index,
                    value,
                    iterable,
                    body: block,
                } => {
                    let element = match self.type_of(at, *iterable) {
                        Some(ArkType::Array(element, _)) => known(&element),
                        _ => None,
                    };
                    let start = map.exprs[iterable].end;
                    self.local(at, *index, int(), start, after);
                    self.local(at, *value, element, start, after);
                    self.statements(at, block, after);
                }
                Stmt::ForCount { body: block, .. } => self.statements(at, block, after),
                Stmt::ForRange {
                    index,
                    end: last,
                    body: block,
                    ..
                } => {
                    self.local(at, *index, int(), map.exprs[last].end, after);
                    self.statements(at, block, after);
                }
                Stmt::Assign { .. } | Stmt::Call(_) | Stmt::Return(_) | Stmt::Require { .. } => {}
            }
        }
    }
}

fn known(ty: &ArkType) -> Option<TypeName> {
    (*ty != ArkType::Unknown).then(|| TypeName::from(ty))
}
