//! Definitions and references with their source positions, for editors. Each analyzed file's
//! typed `Contract` gives its definitions, in turn, so an import lists its dependency's exports;
//! the HIR gives the references.

use std::collections::{HashMap, HashSet};

use crate::diagnostics::Span;
use crate::models::{Contract, LocatedStatement, Statement, TypeName};
use crate::types::ArkType;
use crate::{hir, parser};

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
// LIMITATION: references cover bindings, calls, `new` and constants; struct fields, type names
// and tapscript operands have no spans in the AST, so they are skipped until they get them.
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

    /// Record the definitions of `contract`, typed, as `file`, which imports the names each of
    /// `imports` selects from its dependency, under their aliases.
    pub(crate) fn collect(
        &mut self,
        file: &str,
        contract: &Contract,
        own_structs: &HashSet<String>,
        imports: &[(String, Span, parser::Selection)],
    ) {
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
        let mut collector = Collector {
            symbols: self,
            file,
        };
        let owner = (!contract.name.is_empty()).then_some(contract.name.as_str());
        if let Some(owner) = owner {
            let kind = match contract.is_library {
                true => SymbolKind::Library,
                false => SymbolKind::Contract,
            };
            let id = collector.define(owner, kind, None, contract.span, None);
            names.export(owner.to_string(), id);
        }
        for definition in contract
            .structs
            .iter()
            .filter(|s| own_structs.contains(&s.name))
        {
            let span = definition.span;
            let id = collector.define(&definition.name, SymbolKind::Struct, None, span, None);
            names.export(definition.name.clone(), id);
            for field in &definition.fields {
                let ty = Some(field.param_type.clone());
                let id = collector.define(&field.name, SymbolKind::Field, ty, field.span, None);
                collector.symbols.definitions[id].owner = Some(definition.name.clone());
            }
        }
        for constant in contract.constants.iter().filter(|c| !c.name.contains('.')) {
            let ty = Some(constant.const_type.clone());
            let id = collector.define(
                &constant.name,
                SymbolKind::Constant,
                ty,
                constant.span,
                None,
            );
            names.member(owner, &constant.name, id, true);
        }
        let functions: Vec<_> = contract
            .functions
            .iter()
            .filter(|f| !f.is_imported())
            .collect();
        for function in &functions {
            let ty = function.return_type.clone();
            let id = collector.define(
                &function.name,
                SymbolKind::Function,
                ty,
                function.span,
                None,
            );
            // An entrypoint cannot be called, so only a helper is a name in scope.
            if function.is_private {
                names.member(owner, &function.name, id, function.is_exported);
            }
        }
        for tapscript in &contract.tapscripts {
            let span = tapscript.span;
            let id = collector.define(&tapscript.name, SymbolKind::Tapscript, None, span, None);
            names.globals.insert(tapscript.name.clone(), id);
            for input in &tapscript.inputs {
                let ty = Some(input.param_type.clone());
                let visible = Some(tapscript.declaration);
                collector.define(&input.name, SymbolKind::Parameter, ty, input.span, visible);
            }
        }
        for parameter in &contract.parameters {
            let ty = Some(parameter.param_type.clone());
            let span = parameter.span;
            let id = collector.define(&parameter.name, SymbolKind::Parameter, ty, span, None);
            names.globals.insert(parameter.name.clone(), id);
        }
        collector
            .symbols
            .globals
            .insert(file.to_string(), names.globals);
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
                            file: file.to_string(),
                            span,
                            definition,
                        }));
                }
            }
        }
        for function in functions {
            for parameter in &function.parameters {
                let ty = Some(parameter.param_type.clone());
                let visible = Some(function.declaration);
                let (name, span) = (&parameter.name, parameter.span);
                collector.define(name, SymbolKind::Parameter, ty, span, visible);
            }
            collector.statements(&function.statements, function.declaration.end);
        }
        self.exports.insert(file.to_string(), names.exports);
    }

    /// Add a reference for each name `program` resolves to a recorded definition, then order
    /// every reference by its position.
    pub(crate) fn resolve(&mut self, program: &hir::Program) {
        let definitions: HashMap<_, _> = (self.definitions.iter().enumerate())
            .map(|(id, definition)| ((definition.file.as_str(), definition.span), id))
            .collect();
        for (def, map) in program.source_maps() {
            let file = program.defs[def].file;
            for &(span, res) in &map.names {
                let target = program.target(file, res, map);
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
    file: &'a str,
}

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
            file: self.file.to_string(),
            span,
            visible,
            owner: None,
        });
        self.symbols.definitions.len() - 1
    }

    fn local(&mut self, name: &str, ty: Option<TypeName>, span: Span, start: usize, end: usize) {
        let visible = Some(Span { start, end });
        self.define(name, SymbolKind::Variable, ty, span, visible);
    }

    /// Define the locals `statements` bind, each visible from its binding to `end`, the end of
    /// its block.
    fn statements(&mut self, statements: &[LocatedStatement], end: usize) {
        let int = || Some(TypeName::Named("int".to_string()));
        for located in statements {
            let after = located.span.end;
            match &located.statement {
                Statement::Declaration {
                    name,
                    declared_type,
                } => {
                    let ty = Some(declared_type.clone());
                    self.local(name, ty, located.names[0], after, end)
                }
                Statement::LetBinding {
                    name,
                    declared_type,
                    value,
                } => {
                    let ty = declared_type.clone().or_else(|| known(value.ty()));
                    self.local(name, ty, located.names[0], after, end);
                }
                Statement::IfElse {
                    then_body,
                    else_body,
                    ..
                } => {
                    self.statements(then_body, located.branches[0].end);
                    if let Some(else_body) = else_body {
                        self.statements(else_body, located.branches[1].end);
                    }
                }
                Statement::ForIn {
                    index_var,
                    value_var,
                    iterable,
                    body,
                } => {
                    let element = match iterable.ty() {
                        ArkType::Array(element, _) => known(element),
                        _ => None,
                    };
                    let start = iterable.span.end;
                    self.local(index_var, int(), located.names[0], start, after);
                    self.local(value_var, element, located.names[1], start, after);
                    self.statements(body, after);
                }
                Statement::ForCount { body, .. } => self.statements(body, after),
                Statement::ForRange {
                    index_var,
                    end: last,
                    body,
                    ..
                } => {
                    self.local(index_var, int(), located.names[0], last.span.end, after);
                    self.statements(body, after);
                }
                Statement::VarAssign { .. }
                | Statement::Call(_)
                | Statement::Return(_)
                | Statement::Require(_) => {}
            }
        }
    }
}

fn known(ty: &ArkType) -> Option<TypeName> {
    (*ty != ArkType::Unknown).then(|| TypeName::from(ty))
}
