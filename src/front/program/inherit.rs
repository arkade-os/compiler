//! Abstract contracts, and the contracts a test contract extends: what each contract extends,
//! the members it inherits, and what it binds each inherited parameter to. A contract refers to
//! an inherited member by its definition, in the file that wrote it.

use std::collections::HashMap;

use super::body::{Body, BodySourceMap, Expr, ExprId, Place, Res, Root};
use super::{lower, DefId, DefKind, FileId, Program, SourceFile};
use crate::diagnostics::Span;
use crate::front::constants;
use crate::front::syntax::ast;
use crate::front::syntax::ast::{Expression, Segment, TapCheck, TapKey};

/// An entry of a contract's `is` clause.
pub(crate) struct Base {
    pub(crate) name: String,
    /// Byte range of the name.
    pub(crate) span: Span,
    /// What the name resolves to in the file's scope.
    pub(crate) def: Option<DefId>,
    /// The arguments binding the base's parameters, each a value read in the extending contract.
    pub(crate) args: Option<Vec<(Body, BodySourceMap)>>,
}

/// A test's `@case`: a value for each of its parameters, read in the test's contract or library.
pub(crate) struct Case {
    pub(crate) span: Span,
    pub(crate) values: Vec<(Body, BodySourceMap)>,
}

/// What a contract binds an inherited parameter to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Binding {
    /// One of its own constructor parameters.
    Parameter(DefId),
    /// A literal.
    Value(Literal),
}

/// A value known when compiling: a scalar as the constant evaluator prints it, or an array or
/// struct literal of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Literal {
    Scalar(String),
    Elements(Vec<Literal>),
    /// A struct literal's fields, as written.
    Fields(Vec<(String, Literal)>),
}

impl Literal {
    pub(crate) fn scalar(&self) -> Option<&str> {
        match self {
            Literal::Scalar(value) => Some(value),
            _ => None,
        }
    }

    /// The element at `index` or the field `field`, as `segment` names it.
    pub(crate) fn part(&self, segment: &Segment) -> Option<&Literal> {
        match (self, segment) {
            (Literal::Elements(elements), Segment::Index(index)) => elements.get(*index),
            (Literal::Fields(fields), Segment::Field(name)) => fields
                .iter()
                .find(|(field, _)| field == name)
                .map(|(_, f)| f),
            _ => None,
        }
    }

    /// The part `segments` read, as far as they reach into it, and how many they followed.
    pub(crate) fn follow(&self, segments: &[Segment]) -> (&Literal, usize) {
        let mut part = self;
        for (followed, segment) in segments.iter().enumerate() {
            match part.part(segment) {
                Some(next) => part = next,
                None => return (part, followed),
            }
        }
        (part, segments.len())
    }
}

/// A deployable contract that extends abstract contracts, which checks the bodies it inherits as
/// its own: a call in them runs the member the contract resolves its name to, and a parameter of
/// theirs is what the contract binds it to.
pub(crate) struct Derived {
    pub(crate) contract: DefId,
    pub(crate) bindings: HashMap<DefId, Binding>,
}

/// What `super.<member>(...)` inside an enclosing function resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SuperTarget {
    /// The unique parent function body overridden by the caller.
    Resolved(DefId),
    /// The enclosing function is not marked `override`.
    NotOverride,
    /// `member` does not name the enclosing function.
    WrongMember { expected: String },
    /// None of the overridden bases provides a function body.
    NoBody { bases: Vec<DefId> },
    /// More than one overridden base provides a function body.
    Ambiguous { bases: Vec<DefId> },
}

impl Program {
    /// Resolve the `is` clause of `source`'s contract in `file` and the names of its `override`
    /// lists, the members it inherits, which its bodies name unqualified after its own, and its
    /// helpers that stay in its file.
    pub(super) fn extend(&mut self, file: FileId, source: &SourceFile) {
        let Some(owner) = self.files[file].contract else {
            return;
        };
        let scope = &self.files[file].scope;
        let resolve = |bases: &[ast::Base]| -> Vec<Base> {
            let bases = bases.iter().map(|base| Base {
                name: base.name.clone(),
                span: base.span,
                def: scope.get(&base.name).copied(),
                args: None,
            });
            bases.collect()
        };
        let functions = source.ast.functions.iter();
        let lists = (functions.map(|f| &f.override_list))
            .chain(source.ast.tapscripts.iter().map(|t| &t.override_list));
        let members = self.children(owner, DefKind::Function);
        let members = members.chain(self.children(owner, DefKind::Tapscript));
        let lists: Vec<_> = (members.zip(lists))
            .filter(|(_, list)| !list.is_empty())
            .map(|(member, list)| (member, resolve(list)))
            .collect();
        self.override_lists.extend(lists);
        self.bases.insert(owner, resolve(&source.ast.bases));
        let ancestry = self.ancestry(owner);
        self.ancestries.insert(owner, ancestry.clone());
        let mut inherited: HashMap<(DefKind, String), DefId> = HashMap::new();
        // A test contract inherits its bases' helpers and constants, and no spend path.
        let test = self.test_contracts.contains(&owner);
        for &ancestor in &ancestry[..ancestry.len() - 1] {
            for &member in self.children.get(&ancestor).into_iter().flatten() {
                let def = &self.defs[member];
                let spend_path = def.kind == DefKind::Tapscript
                    || def.kind == DefKind::Function && !self.private.contains(&member);
                if !matches!(
                    def.kind,
                    DefKind::Function | DefKind::Tapscript | DefKind::Constant
                ) || self.stays_in_file(owner, member)
                    || test && spend_path
                {
                    continue;
                }
                let key = (def.kind, def.name.clone());
                // A body replaces a declaration, and the body of a contract its contract extends.
                let replaces = inherited.get(&key).is_none_or(|&current| {
                    def.kind != DefKind::Constant
                        && !self.bodiless.contains(&member)
                        && (self.bodiless.contains(&current)
                            || self.extends(ancestor, self.owner(current)))
                });
                if replaces {
                    inherited.insert(key, member);
                }
            }
        }
        // A helper of an abstract contract stays in its file when it has a body that is not
        // virtual, implements or overrides no function its contract inherits, and is no key a
        // tapscript of its contract tweaks, which would make it a spend group: only that file's
        // bodies call it, a call always runs it, and no contract extending this one inherits it.
        let tweaked: Vec<&String> = (source.ast.tapscripts.iter())
            .flat_map(|tapscript| &tapscript.requires)
            .flat_map(|require| match &require.check {
                TapCheck::Sig { keys, .. } => keys.as_slice(),
                _ => &[],
            })
            .filter_map(|key| match key {
                TapKey::Tweak { func, .. } => Some(func),
                TapKey::Binding(_) => None,
            })
            .collect();
        let file_scoped: Vec<_> = (self.children(owner, DefKind::Function))
            .filter(|function| {
                let name = &self.defs[*function].name;
                self.abstracts.contains(&owner)
                    && self.private.contains(function)
                    && !self.bodiless.contains(function)
                    && !self.virtuals.contains(function)
                    && !self.overrides.contains(function)
                    && !inherited.contains_key(&(DefKind::Function, name.clone()))
                    && !tweaked.contains(&name)
            })
            .collect();
        self.file_scoped.extend(file_scoped);
        let inherited = (inherited.into_iter())
            .filter(|((kind, name), _)| self.member(owner, *kind, name).is_none())
            .map(|((kind, name), member)| ((owner, kind, name), member));
        let inherited: Vec<_> = inherited.collect();
        self.inherited_members.extend(inherited);
        // The arguments are lowered once the members are inherited, since one may read an
        // inherited constant.
        let lower = |args: &Vec<Expression>| {
            let args = args.iter();
            args.map(|arg| lower::value(self, file, owner, arg, true))
                .collect()
        };
        let args: Vec<_> = (source.ast.bases.iter())
            .map(|base| base.args.as_ref().map(lower))
            .collect();
        let tests = self.children(owner, DefKind::Function);
        let cases: Vec<_> = (tests.zip(&source.ast.functions))
            .map(|(test, function)| {
                let cases = function.attributes.iter().filter(|a| a.name == "case");
                let cases = cases.map(|attribute| Case {
                    span: attribute.span,
                    values: (attribute.args.iter())
                        .filter_map(|arg| match arg {
                            ast::AttributeArg::Value(value) => Some(value),
                            _ => None,
                        })
                        .map(|value| lower::value(self, file, owner, value, false))
                        .collect(),
                });
                (test, cases.collect::<Vec<_>>())
            })
            .filter(|(_, cases)| !cases.is_empty())
            .collect();
        self.cases.extend(cases);
        let bases = self.bases.get_mut(&owner).expect("bases were resolved");
        for (base, args) in bases.iter_mut().zip(args) {
            base.args = args;
        }
    }

    /// Record `file`'s contract as a [`Derived`] when it is deployable and extends abstract
    /// contracts.
    pub(super) fn record_derived(&mut self, file: FileId) {
        let Some(contract) = self.files[file].contract else {
            return;
        };
        if self.abstracts.contains(&contract) || self.ancestry(contract).len() < 2 {
            return;
        }
        let bindings = self.bindings(contract);
        self.derived
            .insert(contract, Derived { contract, bindings });
    }

    /// `contract` as a [`Derived`], when it is one.
    pub(crate) fn derived(&self, contract: DefId) -> Option<&Derived> {
        self.derived.get(&contract)
    }

    /// Whether `contract` can extend `base`: an abstract contract, or for a test contract any
    /// contract but a test contract.
    pub(crate) fn extendable(&self, contract: DefId, base: DefId) -> bool {
        self.abstracts.contains(&base)
            || self.test_contracts.contains(&contract)
                && self.defs[base].kind == DefKind::Contract
                && !self.test_contracts.contains(&base)
    }

    /// Whether `member`, a function of a contract `contract` extends, stays in its file, so that
    /// `contract` does not inherit it: a helper [`Program::file_scoped`] holds, or for a test
    /// contract a private body of a contract that is not abstract and overrides nothing, which a
    /// test calls bare or qualified by its contract.
    pub(crate) fn stays_in_file(&self, contract: DefId, member: DefId) -> bool {
        if self.file_scoped.contains(&member) {
            return true;
        }
        let owner = self.owner(member);
        self.test_contracts.contains(&contract)
            && self.defs[member].kind == DefKind::Function
            && !self.abstracts.contains(&owner)
            && self.private.contains(&member)
            && !self.overrides.contains(&member)
            && self.extends(contract, owner)
    }

    /// Whether a test contract `contract` may call `function` though it is not an exported static
    /// helper: a helper with a body of a contract it extends, bare or qualified by its owner, or a
    /// function of a library, qualified.
    pub(crate) fn test_reaches(&self, contract: DefId, function: DefId) -> bool {
        let owner = self.owner(function);
        self.test_contracts.contains(&contract)
            && self.private.contains(&function)
            && !self.bodiless.contains(&function)
            && (self.defs[owner].kind == DefKind::Library || self.extends(contract, owner))
    }

    /// The contract or library that declares `member`.
    pub(crate) fn owner(&self, member: DefId) -> DefId {
        let file = &self.files[self.defs[member].file];
        file.contract.expect("a member's file declares its owner")
    }

    /// `contract` after each abstract contract its `is` clauses reach, each once: a depth-first
    /// walk, left to right, that puts every contract after the contracts it extends, kept once
    /// `extend` has resolved the contract's `is` clause.
    pub(crate) fn ancestry(&self, contract: DefId) -> Vec<DefId> {
        if let Some(ancestry) = self.ancestries.get(&contract) {
            return ancestry.clone();
        }
        // ponytail: `extends` scans the copy, linear in a hierarchy's size, which is a handful
        // of contracts; index each ancestry in a set if hierarchies grow to hundreds.
        fn walk(program: &Program, contract: DefId, order: &mut Vec<DefId>) {
            if order.contains(&contract) {
                return;
            }
            for base in program.bases.get(&contract).into_iter().flatten() {
                let base = base
                    .def
                    .filter(|def| *def != contract && program.extendable(contract, *def));
                if let Some(base) = base {
                    walk(program, base, order);
                }
            }
            order.push(contract);
        }
        let mut order = Vec::new();
        walk(self, contract, &mut order);
        order
    }

    /// Whether `contract` extends `ancestor`, directly or through others.
    pub(crate) fn extends(&self, contract: DefId, ancestor: DefId) -> bool {
        contract != ancestor && self.ancestry(contract).contains(&ancestor)
    }

    /// The `kind` named `name` that `contract` inherits: going through its ancestry, a body
    /// replaces a declaration and the body of a contract its own contract extends, which ends at
    /// the body whose contract extends every other's, when one does. Its own members come first,
    /// and neither a base's parameters nor a helper that stays in its file is inherited, so none
    /// of them is here.
    pub(crate) fn inherited_member(
        &self,
        contract: DefId,
        kind: DefKind,
        name: &str,
    ) -> Option<DefId> {
        let key = (contract, kind, name.to_string());
        self.inherited_members.get(&key).copied()
    }

    /// The `kind` members that `contract` inherits, in the order of their contracts in its
    /// ancestry and then of their declarations.
    pub(crate) fn inherited(&self, contract: DefId, kind: DefKind) -> Vec<DefId> {
        let ancestry = self.ancestry(contract);
        let members = ancestry.iter().flat_map(|&a| self.children(a, kind));
        members
            .filter(|&member| self.inherits(contract, member))
            .collect()
    }

    /// The functions of other files that `contract` compiles: those it inherits, then the helpers
    /// that stay in their files and overridden parent bodies called via `super.` which its
    /// functions call, directly or through one another.
    pub(crate) fn inherited_functions(&self, contract: DefId) -> Vec<DefId> {
        let mut functions = self.inherited(contract, DefKind::Function);
        let derived = self.derived(contract);
        let test = self.test_contracts.contains(&contract);
        let own: Vec<_> = (self.children(contract, DefKind::Function))
            .filter(|f| test || !self.tests.contains(f))
            .collect();
        let mut next = 0;
        while let Some(&function) = own.iter().chain(&functions).nth(next) {
            next += 1;
            let Some((body, _)) = self.bodies.get(&function) else {
                continue;
            };
            for (_, expr) in body.exprs.iter() {
                if let Expr::Call {
                    function: Res::Def(callee),
                    name,
                    ..
                } = expr
                {
                    if self.defs[*callee].kind != DefKind::Function {
                        continue;
                    }
                    let callee = self.dispatch(derived, *callee, name);
                    // Own-to-own calls fail `extends`, and file-scoped ancestor helpers are
                    // unreachable from own bodies in valid programs, so walking `own` only adds
                    // ancestors reached via `super.` (or via test contracts).
                    if self.extends(contract, self.owner(callee))
                        && (self.stays_in_file(contract, callee) || Self::is_super_call(name))
                        && !functions.contains(&callee)
                    {
                        functions.push(callee);
                    }
                }
            }
        }
        functions
    }

    /// Whether a call spelling is a `super.<member>` call; `super` is reserved as a contract name.
    pub(crate) fn is_super_call(name: &str) -> bool {
        name.starts_with("super.")
    }

    /// Resolve `super.<member>(...)` written inside `caller`: only valid inside an `override`
    /// function calling its own name, targeting the unique parent body along `is` paths.
    pub(crate) fn resolve_super(&self, caller: DefId, member: &str) -> SuperTarget {
        if !self.overrides.contains(&caller) {
            return SuperTarget::NotOverride;
        }
        let expected = &self.defs[caller].name;
        if member != expected {
            return SuperTarget::WrongMember {
                expected: expected.clone(),
            };
        }
        let owner = self.owner(caller);
        let is_private = self.private.contains(&caller);
        let test = self.test_contracts.contains(&owner);
        let defining = |ancestor: DefId| {
            let def = self.member(ancestor, DefKind::Function, expected)?;
            let inheritable = !self.tests.contains(&def)
                && !self.stays_in_file(owner, def)
                && (!test || self.private.contains(&def))
                && self.private.contains(&def) == is_private;
            inheritable.then_some(def)
        };
        // Stop at each ancestor that defines this member so an intermediate override hides the
        // definitions it itself overrides, matching `inheritance::members`.
        let (mut reached, mut walk) = (Vec::new(), vec![owner]);
        while let Some(contract) = walk.pop() {
            let bases = self.bases.get(&contract).into_iter().flatten();
            for base in bases.filter_map(|base| base.def) {
                if base == owner || reached.contains(&base) || !self.extendable(contract, base) {
                    continue;
                }
                reached.push(base);
                if defining(base).is_none() {
                    walk.push(base);
                }
            }
        }
        let mut bases = Vec::new();
        let mut bodies = Vec::new();
        for ancestor in self.ancestry(owner) {
            if ancestor != owner && reached.contains(&ancestor) {
                if let Some(def) = defining(ancestor) {
                    bases.push(ancestor);
                    if !self.bodiless.contains(&def) {
                        bodies.push((ancestor, def));
                    }
                }
            }
        }
        match bodies.as_slice() {
            [(_, def)] => SuperTarget::Resolved(*def),
            [] => SuperTarget::NoBody { bases },
            _ => SuperTarget::Ambiguous {
                bases: bodies.into_iter().map(|(base, _)| base).collect(),
            },
        }
    }

    /// `bases` as `file` names them, falling back to their declared names.
    pub(crate) fn base_names(&self, file: FileId, bases: &[DefId]) -> Vec<String> {
        let scope = &self.files[file].scope;
        bases
            .iter()
            .map(|&base| {
                let local = scope.iter().find(|&(_, &def)| def == base);
                local
                    .map_or(&self.defs[base].name, |(name, _)| name)
                    .clone()
            })
            .collect()
    }

    /// The functions that `contract` compiles to an Arkade Script each: those it inherits, then
    /// its own.
    pub(crate) fn script_functions(&self, contract: DefId) -> Vec<DefId> {
        let derived = self.derived(contract);
        let inherited = self.inherited_functions(contract).into_iter();
        let functions = inherited.chain(self.children(contract, DefKind::Function));
        functions
            .filter(|&function| self.has_own_script(derived, function))
            .collect()
    }

    /// The function a call to `function`, written `name`, runs in `derived`: the member the
    /// instance resolves its name to, when `function` is a declaration or a virtual body of an
    /// abstract contract it extends; otherwise `function`, which a qualified call such as
    /// `A.s(x)` always runs.
    pub(crate) fn dispatch(&self, derived: Option<&Derived>, function: DefId, name: &str) -> DefId {
        let Some(contract) = derived.map(|derived| derived.contract) else {
            return function;
        };
        let replaceable = self.bodiless.contains(&function) || self.virtuals.contains(&function);
        if !replaceable || name.contains('.') || !self.extends(contract, self.owner(function)) {
            return function;
        }
        let def = &self.defs[function];
        let own = self.member(contract, def.kind, &def.name);
        let resolved = own.or_else(|| self.inherited_member(contract, def.kind, &def.name));
        resolved.unwrap_or(function)
    }

    /// Whether `contract` inherits `member`, which its own bodies then name unqualified; never
    /// when it declares the name itself.
    pub(crate) fn inherits(&self, contract: DefId, member: DefId) -> bool {
        let def = &self.defs[member];
        self.inherited_member(contract, def.kind, &def.name) == Some(member)
    }

    /// Whether a body of `contract` that calls `function`, written `name`, sees only its
    /// declaration: it has no body, or `contract` is abstract and inherits it as a virtual body
    /// and the call is unqualified, so a contract extending it may replace the body.
    pub(crate) fn declared_only(&self, contract: DefId, function: DefId, name: &str) -> bool {
        self.bodiless.contains(&function)
            || !name.contains('.')
                && self.abstracts.contains(&contract)
                && self.virtuals.contains(&function)
                && self.inherits(contract, function)
    }

    /// What `contract` binds each parameter of the abstract contracts it extends to, following
    /// an argument that is a parameter of an abstract contract between them to what binds that.
    /// A parameter no `is` clause binds, or binds to something else, is left out; the first
    /// binder from `contract` back wins.
    fn bindings(&self, contract: DefId) -> HashMap<DefId, Binding> {
        let mut bindings = HashMap::new();
        // A binder extends what it binds, so it comes later in the ancestry and binds first.
        for &binder in self.ancestry(contract).iter().rev() {
            for base in self.bases.get(&binder).into_iter().flatten() {
                let (Some(target), Some(args)) = (base.def, &base.args) else {
                    continue;
                };
                for (parameter, (body, _)) in self.children(target, DefKind::Parameter).zip(args) {
                    let binding = match self.argument(body) {
                        Some(Binding::Parameter(own)) if binder != contract => {
                            bindings.get(&own).cloned()
                        }
                        binding => binding,
                    };
                    if let Some(binding) = binding {
                        bindings.entry(parameter).or_insert(binding);
                    }
                }
            }
        }
        bindings
    }

    /// What `body`, an argument of a contract's `is` clause, binds a parameter to: a literal, or
    /// one of that contract's constructor parameters; `None` when it is neither.
    pub(crate) fn argument(&self, body: &Body) -> Option<Binding> {
        let Root::Value(value) = body.root else {
            return None;
        };
        if let Ok(literal) = self.literal(body, value) {
            return Some(Binding::Value(literal));
        }
        match &body.exprs[value] {
            Expr::Path(Place {
                res: Res::Def(parameter),
                segments,
                ..
            }) if segments.is_empty() && self.defs[*parameter].kind == DefKind::Parameter => {
                Some(Binding::Parameter(*parameter))
            }
            _ => None,
        }
    }

    /// The literal `expr` of `body` is, each scalar in it built from literals, constants and
    /// operators; else the first part that is not, which may be `expr` itself.
    pub(crate) fn literal(&self, body: &Body, expr: ExprId) -> Result<Literal, ExprId> {
        Ok(match &body.exprs[expr] {
            Expr::ArrayLiteral(elements) => Literal::Elements(
                (elements.iter())
                    .map(|&element| self.literal(body, element))
                    .collect::<Result<_, _>>()?,
            ),
            Expr::StructLiteral { fields, .. } => Literal::Fields(
                (fields.iter())
                    .map(|(name, field)| Ok((name.clone(), self.literal(body, *field)?)))
                    .collect::<Result<_, _>>()?,
            ),
            _ => match constants::evaluate_expr(self, &body.exprs, expr) {
                Ok(value) => Literal::Scalar(value),
                Err(_) => return Err(expr),
            },
        })
    }
}
