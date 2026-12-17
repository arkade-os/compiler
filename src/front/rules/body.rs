//! The checks of function bodies on the HIR: names resolve, locals are initialized on every path
//! before use, values have the types their positions need, and constant indexes stay in bounds.
//! An expression over an invalid operand reports only the operand's fault.
//!
//! Types read as the AST's typing writes them (`pubkey` as `bytes`), so the messages are the
//! ones the checks gave on the AST. Typing there rewrote some accesses, such as `g.delta` into a
//! group property; the HIR keeps them as written, and [`Access`] names what each one is.

use std::collections::{HashMap, HashSet};
use std::mem;

use super::error::ValueContext;
use super::{default_span, operands, ValidationError, ValidationIssue};
use crate::diagnostics::{self, Span};
use crate::front::constants;
use crate::front::program::body::{
    access_root, Body, BodySourceMap, Expr, ExprId, LocalId, Place, Res, Stmt, StmtId, Target,
};
use crate::front::program::ty::Ty;
use crate::front::program::{self, DefId, DefKind, Derived, FileId, Program};
use crate::front::syntax::ast;
use crate::front::syntax::ast::{group_io_source, GroupIOSource, Path, Segment};
use crate::front::types::typeck::{self, Types};
use crate::language::builtins;
use crate::language::constants::ConstantError;
use crate::language::operators::{BinaryOperator, OperatorClass, UnaryOperator};
use crate::language::properties::{GroupIoProperty, GroupProperty};
use crate::language::types::TypeName;
use crate::language::types::{is_resolved, ArkType};
use crate::vm::assembly::Op;

/// Where a binding comes from, which decides whether an assignment may change it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Constructor,
    FunctionInput,
    Local,
    Loop,
}

#[derive(Clone, Debug)]
struct Binding {
    ty: ArkType,
    source: Source,
    initialized: bool,
}

/// What an access the AST's typing rewrote reads.
enum Access {
    /// `g.delta`, `gs[i].delta`: a property of the asset group `group`.
    Group { group: Group },
    /// `g.inputs.length`.
    GroupCount { group: Group },
    /// `g.inputs[j]` and `g.inputs[j].amount`.
    GroupIo {
        group: Group,
        index: ExprId,
        source: GroupIOSource,
        property: Option<GroupIoProperty>,
    },
    /// `b.length` of bytes: `size(b)`.
    Size { value: Group },
}

/// The asset group or bytes an [`Access`] reads: a binding, or a computed value.
#[derive(Clone)]
enum Group {
    Place(Place),
    Expr(ExprId),
}

pub(crate) fn check(program: &Program, file: FileId, issues: &mut Vec<ValidationIssue>) {
    for (mut checker, statements) in checkers(program, file) {
        let first = issues.len();
        checker.statements(statements, issues);
        checker.assign_file(&mut issues[first..]);
    }
}

/// A checker for each function `file` declares, then, when its contract is a [`Derived`], for
/// each function of another file it compiles, with its statements.
pub(crate) fn checkers(program: &Program, file: FileId) -> Vec<(Checker<'_>, &[StmtId])> {
    let Some(owner) = program.files[file].contract else {
        return Vec::new();
    };
    let derived = program.derived(owner);
    let inherited = derived.map(|_| program.inherited_functions(owner));
    let functions = program.children(owner, DefKind::Function);
    (functions.chain(inherited.into_iter().flatten()))
        .filter_map(|function| Checker::of(program, derived, function))
        .collect()
}

pub(crate) struct Checker<'a> {
    pub(crate) program: &'a Program,
    pub(crate) file: FileId,
    owner: DefId,
    pub(crate) function: DefId,
    pub(crate) body: &'a Body,
    pub(crate) map: &'a BodySourceMap,
    /// The instance whose body this is, its own or inherited.
    pub(crate) derived: Option<&'a Derived>,
    types: &'a Types,
    /// Whether each local is initialized on every path to the statement being checked.
    initialized: HashMap<LocalId, bool>,
    /// The locals a loop binds, which no assignment may change.
    loops: HashSet<LocalId>,
    /// The locals in scope, one frame per enclosing block, for suggestions.
    frames: Vec<Vec<LocalId>>,
}

impl<'a> Checker<'a> {
    /// A checker for `function`, wherever it is declared, in `derived`, with its statements.
    pub(crate) fn of(
        program: &'a Program,
        derived: Option<&'a Derived>,
        function: DefId,
    ) -> Option<(Self, &'a [StmtId])> {
        let file = program.defs[function].file;
        let owner = program.files[file].contract?;
        let (body, map, statements) = program.function_body(function)?;
        let types = program.body_types.get(&function)?;
        let checker = Checker::new(program, file, owner, function, (body, map), types, derived);
        Some((checker, statements))
    }

    fn new(
        program: &'a Program,
        file: FileId,
        owner: DefId,
        function: DefId,
        (body, map): (&'a Body, &'a BodySourceMap),
        types: &'a Types,
        derived: Option<&'a Derived>,
    ) -> Self {
        Checker {
            program,
            file,
            owner,
            function,
            body,
            map,
            derived,
            types,
            initialized: HashMap::new(),
            loops: HashSet::new(),
            frames: vec![body.params.clone()],
        }
    }

    pub(crate) fn ark(&self, ty: &Ty) -> ArkType {
        self.program.ark_type(self.file, ty)
    }

    pub(crate) fn ty(&self, expr: ExprId) -> ArkType {
        let ty = self.types.exprs.get(&expr);
        ty.map_or(ArkType::Unknown, |ty| self.ark(ty))
    }

    pub(crate) fn node(&self, expr: ExprId) -> &'a Expr {
        &self.body.exprs[expr]
    }

    pub(crate) fn span(&self, expr: ExprId) -> Span {
        self.map.exprs[&expr]
    }

    pub(crate) fn function_name(&self) -> String {
        self.program.defs[self.function].name.clone()
    }

    /// The value of `expr`, built from literals, constants, operators and the parameters the
    /// instance binds to values.
    pub(crate) fn constant(&self, expr: ExprId) -> Result<String, ConstantError> {
        constants::evaluate_in(self.program, self.derived, self.body, expr)
    }

    /// The contract whose members this body's calls reach: the instance, else its own.
    pub(crate) fn contract(&self) -> DefId {
        self.derived.map_or(self.owner, |derived| derived.contract)
    }

    /// The file this body is in, when it is not the instance's.
    pub(crate) fn origin(&self) -> Option<String> {
        let checked = self.program.defs[self.contract()].file;
        (checked != self.file).then(|| self.program.files[self.file].path.clone())
    }

    /// `error` at `span` in this body's file.
    pub(crate) fn issue(&self, error: ValidationError, span: Span) -> ValidationIssue {
        ValidationIssue {
            file: self.origin(),
            ..error.at(span)
        }
    }

    /// Puts `issues`, found in this body, in its file.
    pub(crate) fn assign_file(&self, issues: &mut [ValidationIssue]) {
        let file = self.origin();
        for issue in issues {
            issue.file.clone_from(&file);
        }
    }

    /// Whether `expr` is a literal, a negated one, or reads a whole constant or scalar the
    /// instance binds, which the AST folds to one.
    pub(crate) fn folds_to_literal(&self, expr: ExprId) -> bool {
        match self.node(expr) {
            Expr::Literal(_) => true,
            Expr::Unary {
                op: UnaryOperator::Neg,
                value,
            } => self.folds_to_literal(*value),
            Expr::Path(place) => self.past_constant(place).is_some_and(<[_]>::is_empty),
            // Only a literal the instance binds a parameter to has elements known when compiling.
            Expr::ArrayIndex { .. } | Expr::IndexAccess { .. } | Expr::FieldAccess { .. } => {
                self.constant(expr).is_ok()
            }
            _ => false,
        }
    }

    /// Whether `a` and `b` are the same expression, a constant being the same as its value and a
    /// parameter the instance binds to one of its own being that one.
    pub(crate) fn same(&self, a: ExprId, b: ExprId) -> bool {
        let value = |expr| {
            self.folds_to_literal(expr)
                .then(|| self.evaluate(expr))
                .flatten()
        };
        let bound = |res| match res {
            Res::Def(def) => Res::Def(self.bound_def(def)),
            _ => res,
        };
        self.body.same(a, b, &value, &bound)
    }

    /// The instance's own constructor parameter it binds `def` to, else `def`.
    pub(crate) fn bound_def(&self, def: DefId) -> DefId {
        match self.derived.and_then(|i| i.bindings.get(&def)) {
            Some(&program::Binding::Parameter(own)) => own,
            _ => def,
        }
    }

    /// Whether `place` reads a constant, or a scalar the instance binds a parameter to, alone or
    /// in an array or struct literal: what the AST folds to a value.
    fn is_constant(&self, place: &Place) -> bool {
        self.past_constant(place).is_some()
    }

    /// The segments `place` reads past the constant, or the scalar the instance binds, it reads;
    /// `None` when it reads neither.
    fn past_constant<'p>(&self, place: &'p Place) -> Option<&'p [Segment]> {
        let Res::Def(def) = place.res else {
            return None;
        };
        if self.program.defs[def].kind == DefKind::Constant {
            return Some(&place.segments);
        }
        let bound = self.derived?.bindings.get(&def)?;
        let program::Binding::Value(literal) = bound else {
            return None;
        };
        match literal.follow(&place.segments) {
            (program::Literal::Scalar(_), followed) => Some(&place.segments[followed..]),
            _ => None,
        }
    }

    /// The binding `place`'s root names.
    fn root(&self, place: &Place) -> Option<Binding> {
        match place.res {
            Res::Local(local) => {
                let ty = self
                    .types
                    .locals
                    .get(&local)
                    .map_or(ArkType::Unknown, |ty| self.ark(ty));
                let source = if self.loops.contains(&local) {
                    Source::Loop
                } else if self.body.params.contains(&local) {
                    Source::FunctionInput
                } else {
                    Source::Local
                };
                let initialized = self.initialized.get(&local).copied().unwrap_or(true);
                Some(Binding {
                    ty,
                    source,
                    initialized,
                })
            }
            Res::Def(def) if self.program.defs[def].kind == DefKind::Parameter => {
                Some(self.constructor(def))
            }
            // A static helper cannot read the constructor, but the name is still bound; the
            // function checks report the read.
            Res::Err => {
                let mut parameters = self.program.children(self.owner, DefKind::Parameter);
                let parameter = parameters
                    .find(|&parameter| self.program.defs[parameter].name == place.written.root)?;
                Some(self.constructor(parameter))
            }
            _ => None,
        }
    }

    fn constructor(&self, parameter: DefId) -> Binding {
        Binding {
            ty: self.ark(&self.program.def_ty(parameter)),
            source: Source::Constructor,
            initialized: true,
        }
    }

    /// The binding `place` names through struct fields and array elements, as the AST's scopes
    /// key them: not through `.length` or an asset group's properties.
    fn binding(&self, place: &Place) -> Option<Binding> {
        let root = self.root(place)?;
        let mut ty = match place.res {
            Res::Local(local) => self.types.locals.get(&local).cloned()?,
            Res::Def(def) => self.program.def_ty(def),
            Res::Err => self.program.def_ty(self.parameter(&place.written.root)?),
            Res::Operator(_) => return None,
        };
        for segment in &place.segments {
            ty = match (segment, &ty) {
                (Segment::Index(index), Ty::Array(element, len)) if index < len => {
                    (**element).clone()
                }
                (Segment::Field(field), Ty::Struct(_) | Ty::Builtin(_)) => {
                    match self.program.field_ty(&ty, field) {
                        Ty::Unknown => return None,
                        field => field,
                    }
                }
                _ => return None,
            };
        }
        Some(Binding {
            ty: self.ark(&ty),
            ..root
        })
    }

    fn parameter(&self, name: &str) -> Option<DefId> {
        let mut parameters = self.program.children(self.owner, DefKind::Parameter);
        parameters.find(|&parameter| self.program.defs[parameter].name == name)
    }

    /// The names the AST's scopes would offer as suggestions here.
    fn visible(&self) -> Vec<String> {
        let parameters = self.program.children(self.owner, DefKind::Parameter);
        let parameters = parameters.map(|def| self.program.defs[def].name.clone());
        let locals = self.frames.iter().flatten();
        let locals = locals.map(|&local| self.body.locals[local].name.clone());
        parameters.chain(locals).collect()
    }

    // --- Statements -------------------------------------------------------------------------

    fn statements(&mut self, statements: &[StmtId], issues: &mut Vec<ValidationIssue>) {
        for &statement in statements {
            let first = issues.len();
            self.statement(statement, issues);
            default_span(&mut issues[first..], self.map.stmts[&statement]);
        }
    }

    fn block(&mut self, statements: &[StmtId], issues: &mut Vec<ValidationIssue>) {
        self.frames.push(Vec::new());
        self.statements(statements, issues);
        self.frames.pop();
    }

    fn bind(&mut self, local: LocalId, initialized: bool) {
        self.initialized.insert(local, initialized);
        self.frames.last_mut().expect("a block frame").push(local);
    }

    fn statement(&mut self, statement: StmtId, issues: &mut Vec<ValidationIssue>) {
        let first = issues.len();
        match &self.body.stmts[statement] {
            Stmt::Call(call) => self.expr(*call, false, issues),
            Stmt::Return(Some(value)) => self.value(*value, issues),
            Stmt::Return(None) => {}
            Stmt::Require { condition, .. } => self.requirement(*condition, issues),
            Stmt::Declare { local, .. } => self.bind(*local, false),
            Stmt::Let { local, value, .. } => self.let_binding(*local, *value, first, issues),
            Stmt::Assign { target, value } => self.assign(target, *value, first, issues),
            Stmt::If {
                condition,
                then,
                otherwise,
            } => {
                self.expr(*condition, true, issues);
                let condition = self.ty(*condition);
                if issues.len() == first && condition != ArkType::Bool {
                    let actual = (&condition).into();
                    issues.push(ValidationError::IfConditionNotBool { actual }.into());
                }
                let incoming = self.initialized.clone();
                self.block(then, issues);
                let left = mem::replace(&mut self.initialized, incoming);
                let otherwise = otherwise.as_deref().unwrap_or_default();
                self.block(otherwise, issues);
                let left_continues = self.falls_through(then);
                let right_continues = self.falls_through(otherwise);
                for (local, initialized) in &mut self.initialized {
                    let left = left.get(local).copied().unwrap_or(true);
                    *initialized = (!left_continues || left) && (!right_continues || *initialized);
                }
            }
            Stmt::ForIn {
                index,
                value,
                iterable,
                body,
            } => {
                self.iterable(*iterable, issues);
                self.frames.push(Vec::new());
                for local in [*index, *value] {
                    self.loops.insert(local);
                    self.bind(local, true);
                }
                self.statements(body, issues);
                self.frames.pop();
            }
            Stmt::ForCount { count, body } => {
                let count = self.constant(*count);
                if count
                    .ok()
                    .and_then(|count| count.parse::<usize>().ok())
                    .is_none()
                {
                    issues.push(ValidationError::LoopCountNotConstant.into());
                }
                self.block(body, issues);
            }
            Stmt::ForRange {
                index,
                start,
                end,
                body,
            } => {
                let bound = |bound| self.constant(bound).ok();
                let range = match (bound(*start), bound(*end)) {
                    (Some(start), Some(end)) => (start.parse().ok()).zip(end.parse().ok()),
                    _ => None,
                };
                let error = match range {
                    None => Some(ast::LoopRangeError::NotConstant),
                    Some((start, end)) if start > end => {
                        Some(ast::LoopRangeError::Reversed { start, end })
                    }
                    Some(_) => None,
                };
                if let Some(error) = error {
                    issues.push(ValidationError::from(error).into());
                }
                self.frames.push(Vec::new());
                self.loops.insert(*index);
                self.bind(*index, true);
                self.statements(body, issues);
                self.frames.pop();
            }
        }
    }

    fn let_binding(
        &mut self,
        local: LocalId,
        value: ExprId,
        first: usize,
        issues: &mut Vec<ValidationIssue>,
    ) {
        let name = self.body.locals[local].name.clone();
        let declared = self.map.types.get(&local);
        let declared_type = self.body.locals[local]
            .ty
            .as_ref()
            .map(|ty| self.ark(&self.program.ty(ty)));
        if let Expr::StructLiteral { ty: None, .. } = self.node(value) {
            if !matches!(declared_type, Some(ArkType::Struct(_))) {
                let name = name.clone();
                issues.push(ValidationError::UnnamedStructLiteral { name }.into());
            }
        }
        self.value(value, issues);
        let inferred = self.ty(value);
        let binding_type = declared_type.clone().unwrap_or_else(|| inferred.clone());
        if issues.len() == first && declared.is_some() && !binding_type.accepts(&inferred) {
            let error = ValidationError::InitializerType {
                name: name.clone(),
                declared: (&binding_type).into(),
                actual: (&inferred).into(),
            };
            issues.push(error.into());
        }
        let array = matches!(declared_type, Some(ArkType::Array(..)));
        if matches!(self.node(value), Expr::ArrayLiteral(_)) && !array {
            let name = name.clone();
            issues.push(ValidationError::UntypedArrayLiteral { name }.into());
        }
        if let ArkType::Struct(struct_type) = &binding_type {
            let direct = matches!(
                self.node(value),
                Expr::StructLiteral { .. }
                    | Expr::Call { .. }
                    | Expr::ArrayIndex { .. }
                    | Expr::FieldAccess { .. }
                    | Expr::IndexAccess { .. }
                    | Expr::Path(_)
            );
            if !direct && self.result_struct(value) != Some(struct_type.as_str()) {
                issues.push(ValidationError::StructInitializer { name }.into());
            }
        }
        self.bind(local, true);
    }

    /// The native struct a fixed-width multi-item expression returns.
    fn result_struct(&self, expr: ExprId) -> Option<&'static str> {
        let result = match self.node(expr) {
            Expr::Builtin { builtin, .. } => Some(builtin.result),
            Expr::AssetAt { property, .. } => {
                Some(property.map_or("AssetEntry", |p| p.value_type()))
            }
            Expr::AssetTryLookup { .. } => Some("AssetLookup"),
            Expr::ContractInstance { .. } => Some("ScriptPubKey"),
            Expr::GroupProperty { property, .. } => Some(property.value_type()),
            Expr::GroupIoAccess {
                source,
                property: None,
                ..
            } => Some(source.record_type()),
            Expr::InputIntrospection { property, .. } => Some(property.value_type()),
            Expr::OutputIntrospection { property, .. } => Some(property.value_type()),
            _ => None,
        };
        result.filter(|result| ast::builtin_struct_fields(result).is_some())
    }

    fn assign(
        &mut self,
        target: &Target,
        value: ExprId,
        first: usize,
        issues: &mut Vec<ValidationIssue>,
    ) {
        if let Target::Place(place) = target {
            let root = self.root(place);
            if !place.segments.is_empty() && root.is_some_and(|root| !root.initialized) {
                self.named(place, &place.written.root, "binding", issues);
            }
        }
        let target_type = match target {
            Target::Place(place) => self.binding(place).map(|binding| binding.ty),
            Target::ArrayIndex { array, .. } => match self.binding(array).map(|b| b.ty) {
                Some(ArkType::Array(element, _)) => Some(*element),
                _ => None,
            },
            Target::Access(access) => Some(self.ty(*access)),
        };
        let composite = matches!(target_type, Some(ArkType::Struct(_) | ArkType::Array(..)));
        let before = issues.len();
        let value_position = !composite || self.ty(value) == ArkType::Void;
        self.expr(value, value_position, issues);
        let valid = issues.len() == before;
        let literal = matches!(
            self.node(value),
            Expr::StructLiteral { ty: None, .. } | Expr::ArrayLiteral(_)
        );
        if let (Some(expected), true) = (&target_type, literal) {
            let function = self.function_name();
            let context = ValueContext::Assignment { function };
            self.check_literal(&TypeName::from(expected), value, context, issues);
        }
        // Array literal elements are checked against the target's complete shape. A target
        // left untyped by its failed initializer was reported there.
        let value_type = self.ty(value);
        let array_literal = matches!(self.node(value), Expr::ArrayLiteral(_));
        let changes = |target: &ArkType| {
            valid && *target != ArkType::Unknown && !array_literal && !target.accepts(&value_type)
        };
        match target {
            Target::Access(access) => {
                let before = issues.len();
                self.expr(*access, !composite, issues);
                // An invalid access already explains the target.
                if issues.len() == before {
                    let access_type = self.ty(*access);
                    if changes(&access_type) {
                        let (from, to) = ((&access_type).into(), (&value_type).into());
                        issues.push(ValidationError::FieldAssignmentType { from, to }.into());
                    }
                    let path = self.access_path(*access);
                    match path.and_then(|place| self.binding(&place)) {
                        None => issues.push(ValidationError::AssignmentTargetNotBinding.into()),
                        Some(binding) if binding.source == Source::Loop => {
                            issues.push(ValidationError::LoopVariableAssigned.into())
                        }
                        Some(_) => {}
                    }
                }
            }
            Target::Place(place) => match self.binding(place) {
                None => {
                    let name = place.written.clone();
                    issues.push(ValidationError::UndeclaredAssignment { name }.into())
                }
                // The shadowing walk owns the constructor-mutation diagnostic.
                Some(binding) if binding.source == Source::Constructor => {}
                Some(binding) if binding.source == Source::Loop => {
                    let name = place.written.clone();
                    issues.push(ValidationError::NamedLoopVariableAssigned { name }.into());
                }
                Some(binding) if changes(&binding.ty) => {
                    let error = ValidationError::AssignmentType {
                        name: place.written.clone(),
                        from: (&binding.ty).into(),
                        to: (&value_type).into(),
                    };
                    issues.push(error.into());
                }
                Some(_) => {}
            },
            Target::ArrayIndex { array, index } => {
                let before = issues.len();
                self.expr(*index, true, issues);
                let indexed = (issues.len() == before).then(|| {
                    let key = array.written.key();
                    self.array_index(array, &key, *index, issues)
                });
                if let Some((element, source)) = indexed.flatten() {
                    if source == Source::Loop {
                        let name = array.written.clone();
                        issues.push(ValidationError::NamedLoopVariableAssigned { name }.into());
                    } else if changes(&element) {
                        let error = ValidationError::ElementAssignmentType {
                            array: array.written.clone(),
                            from: (&element).into(),
                            to: (&value_type).into(),
                        };
                        issues.push(error.into());
                    }
                }
            }
        }
        // A value whose error is reported elsewhere still initializes the target.
        let reported = issues[first..]
            .iter()
            .all(|i| i.kind == ValidationError::AlreadyReported);
        if let (true, Target::Place(place)) = (reported, target) {
            if let (Res::Local(local), true) = (place.res, place.segments.is_empty()) {
                self.initialized.insert(local, true);
            }
        }
    }

    fn iterable(&mut self, iterable: ExprId, issues: &mut Vec<ValidationIssue>) {
        if let Expr::Path(place) = self.node(iterable) {
            if place.written.key() == "tx.assetGroups" {
                issues.push(ValidationError::AssetGroupsIteration.into());
                return;
            }
            if !self.is_constant(place) {
                let name = place.written.key();
                if self.binding(place).is_some_and(|b| !b.initialized) {
                    self.named(place, &name, "array", issues);
                }
                match self.binding(place) {
                    Some(Binding {
                        ty: ArkType::Array(..),
                        ..
                    }) => {}
                    Some(binding) => {
                        let actual = (&binding.ty).into();
                        issues.push(ValidationError::IterableType { name, actual }.into());
                    }
                    None => issues.push(ValidationError::UndefinedIterable { name }.into()),
                }
                return;
            }
        }
        let before = issues.len();
        self.value(iterable, issues);
        match self.ty(iterable) {
            // LIMITATION: a literal takes its first element's type, which the rest must match,
            // so `[{ x: 1 }, p]` is rejected; join all element types if such literals need to
            // iterate.
            ArkType::Array(element, _) if matches!(self.node(iterable), Expr::ArrayLiteral(_)) => {
                if is_resolved(&element) {
                    let function = self.function_name();
                    let context = ValueContext::LoopIterable { function };
                    let ty = TypeName::from(&self.ty(iterable));
                    self.check_literal(&ty, iterable, context, issues);
                } else if issues.len() == before {
                    issues.push(ValidationError::UntypedIterableLiteral.into());
                }
            }
            ArkType::Array(..) => {}
            actual => {
                // A computed iterable has no name to print, so the issue points at it.
                if issues.len() == before {
                    let actual = (&actual).into();
                    let error = ValidationError::ComputedIterableType { actual };
                    issues.push(error.at(self.span(iterable)));
                }
            }
        }
    }

    /// Whether any path through `statements` reaches the next statement. A loop runs at least
    /// once, since a loop that runs zero times is an error.
    fn falls_through(&self, statements: &[StmtId]) -> bool {
        statements
            .iter()
            .all(|&statement| match &self.body.stmts[statement] {
                Stmt::Return(_) => false,
                Stmt::If {
                    then, otherwise, ..
                } => {
                    let otherwise = otherwise.as_deref().unwrap_or_default();
                    self.falls_through(then) || self.falls_through(otherwise)
                }
                Stmt::ForIn { body, .. }
                | Stmt::ForCount { body, .. }
                | Stmt::ForRange { body, .. } => self.falls_through(body),
                _ => true,
            })
    }

    fn named(
        &self,
        place: &Place,
        name: &str,
        label: &'static str,
        issues: &mut Vec<ValidationIssue>,
    ) {
        // Folding put a constant's value in its place.
        if !self.is_constant(place) {
            self.bound(place, name, label, issues);
        }
    }

    /// Reports `name` when `place` reads no binding, or one not yet initialized.
    fn bound(
        &self,
        place: &Place,
        name: &str,
        label: &'static str,
        issues: &mut Vec<ValidationIssue>,
    ) {
        let binding = if name == place.written.root {
            self.root(place)
        } else {
            self.binding(place)
        };
        match binding {
            None => {
                let issue = ValidationIssue::from(ValidationError::UndefinedName {
                    label,
                    name: name.to_string(),
                });
                let visible = self.visible();
                let suggestion =
                    diagnostics::closest_name(name, visible.iter().map(String::as_str));
                issues.push(match suggestion.filter(|_| label == "binding") {
                    Some(candidate) => issue.suggest(candidate, None),
                    None => issue,
                });
            }
            Some(binding) if !binding.initialized => {
                let name = name.to_string();
                issues.push(ValidationError::Uninitialized { label, name }.into())
            }
            Some(_) => {}
        }
    }

    // --- Expressions ------------------------------------------------------------------------

    fn requirement(&mut self, condition: ExprId, issues: &mut Vec<ValidationIssue>) {
        let before = issues.len();
        self.expr(condition, true, issues);
        let ty = self.ty(condition);
        // A bare group lookup verifies the asset group exists; its index is dropped.
        let lookup = matches!(self.node(condition), Expr::GroupLookup { .. });
        if issues.len() == before && !lookup && ty != ArkType::Bool {
            let actual = (&ty).into();
            let span = self.span(condition);
            issues.push(ValidationError::RequireConditionNotBool { actual }.at(span));
        }
    }

    fn value(&mut self, expr: ExprId, issues: &mut Vec<ValidationIssue>) {
        let composite = matches!(self.ty(expr), ArkType::Array(..) | ArkType::Struct(..));
        let literal = matches!(
            self.node(expr),
            Expr::StructLiteral { .. } | Expr::ArrayLiteral(_)
        );
        self.expr(expr, !composite && !literal, issues);
    }

    /// The asset group access, or `.length` of bytes, `expr` is, as typing on the AST rewrote it.
    /// Whether the AST rewrote `expr` into a node of its own, such as `size(b)` for `b.length`.
    pub(crate) fn is_rewritten(&self, expr: ExprId) -> bool {
        self.access(expr).is_some()
    }

    fn access(&self, expr: ExprId) -> Option<Access> {
        let is_group = |group: &Group| match group {
            Group::Place(place) => self.binding(place).map(|b| b.ty) == Some(ArkType::AssetGroup),
            Group::Expr(expr) => self.ty(*expr) == ArkType::AssetGroup,
        };
        let prefix = |place: &Place, len: usize| {
            Group::Place(Place {
                segments: place.segments[..len].to_vec(),
                ..place.clone()
            })
        };
        match self.node(expr) {
            Expr::Path(place) => {
                let (Segment::Field(last), base) = place.segments.split_last()? else {
                    return None;
                };
                let group = prefix(place, base.len());
                if is_group(&group) && GroupProperty::from_name(last).is_some() {
                    return Some(Access::Group { group });
                }
                if last != "length" {
                    return None;
                }
                if let Some((Segment::Field(io), outer)) = base.split_last() {
                    let outer = prefix(place, outer.len());
                    if is_group(&outer) && group_io_source(io).is_some() {
                        return Some(Access::GroupCount { group: outer });
                    }
                }
                let Group::Place(base_place) = &group else {
                    return None;
                };
                self.place_ty(base_place)
                    .is_bytes_like()
                    .then_some(Access::Size { value: group })
            }
            Expr::ArrayIndex { array, index } => {
                let (Segment::Field(io), base) = array.segments.split_last()? else {
                    return None;
                };
                let source = group_io_source(io)?;
                let group = prefix(array, base.len());
                let index = *index;
                is_group(&group).then_some(Access::GroupIo {
                    group,
                    index,
                    source,
                    property: None,
                })
            }
            Expr::IndexAccess { value, index } => match self.node(*value) {
                Expr::FieldAccess {
                    value: group,
                    field,
                } => {
                    let source = group_io_source(field)?;
                    let group = Group::Expr(*group);
                    let index = *index;
                    is_group(&group).then_some(Access::GroupIo {
                        group,
                        index,
                        source,
                        property: None,
                    })
                }
                _ => None,
            },
            Expr::FieldAccess { value, field } => {
                if let Some(Access::GroupIo {
                    group,
                    index,
                    source,
                    property: None,
                }) = self.access(*value)
                {
                    let property = GroupIoProperty::from_name(field)?;
                    return Some(Access::GroupIo {
                        group,
                        index,
                        source,
                        property: Some(property),
                    });
                }
                let group = Group::Expr(*value);
                if is_group(&group) && GroupProperty::from_name(field).is_some() {
                    return Some(Access::Group { group });
                }
                if let Expr::FieldAccess {
                    value: group,
                    field: io,
                } = self.node(*value)
                {
                    let group = Group::Expr(*group);
                    let count = field == "length" && group_io_source(io).is_some();
                    if count && is_group(&group) {
                        return Some(Access::GroupCount { group });
                    }
                }
                (field == "length" && self.ty(*value).is_bytes_like())
                    .then_some(Access::Size { value: group })
            }
            _ => None,
        }
    }

    /// `place` as the AST's scopes key it, such as `s.group`.
    fn key(&self, place: &Place) -> String {
        let mut path = Path::new(place.written.root.clone());
        for segment in &place.segments {
            path = match segment {
                Segment::Field(field) => path.field(field.clone()),
                Segment::Index(index) => path.index(*index),
            };
        }
        path.key()
    }

    fn place_ty(&self, place: &Place) -> ArkType {
        self.ark(&self.program.place_ty(&self.types.locals, place))
    }

    /// Check the operand an [`Access`] reads, as the AST checked its rewritten node.
    fn group(&mut self, group: &Group, issues: &mut Vec<ValidationIssue>) {
        match group {
            Group::Place(place) if place.segments.is_empty() => {
                self.named(place, &place.written.root, "binding", issues)
            }
            Group::Place(place) => self.named(place, &self.key(place), "field", issues),
            Group::Expr(expr) => self.expr(*expr, true, issues),
        }
    }

    fn rewritten(&mut self, access: Access, issues: &mut Vec<ValidationIssue>) {
        match access {
            Access::Group { group } | Access::GroupCount { group } => self.group(&group, issues),
            Access::Size { value } => match value {
                Group::Place(place) => self.group(&Group::Place(place), issues),
                Group::Expr(value) => self.value(value, issues),
            },
            Access::GroupIo {
                group,
                index,
                source,
                property,
            } => {
                if source == GroupIOSource::Outputs && property == Some(GroupIoProperty::Txid) {
                    issues.push(ValidationError::OutputRecordTxid.into());
                }
                let before = issues.len();
                self.group(&group, issues);
                self.expr(index, true, issues);
                if issues.len() == before && self.ty(index) != ArkType::Int {
                    let error = ValidationError::BuiltinOperandType {
                        builtin: "asset group inputs/outputs",
                        actual: (&self.ty(index)).into(),
                        expected: TypeName::Named("int".to_string()),
                    };
                    issues.push(error.at(self.span(index)));
                }
            }
        }
    }

    fn expr(&mut self, expr: ExprId, value_position: bool, issues: &mut Vec<ValidationIssue>) {
        let first = issues.len();
        let span = self.span(expr);
        let ty = self.ty(expr);
        if value_position && matches!(ty, ArkType::Array(..) | ArkType::Struct(..)) {
            let what = if matches!(ty, ArkType::Struct(..)) {
                "struct"
            } else {
                "array"
            };
            issues.push(ValidationError::CompositeValue { what }.into());
        }
        if let (true, ArkType::Void, Expr::Call { .. }) = (value_position, &ty, self.node(expr)) {
            let name = self.callee(expr);
            issues.push(ValidationError::NoReturnValue { name }.into());
        }
        // Only outputs are rejected: an input's kind is known only at runtime, so `txid` on a
        // local input fails the spend, like `controlAssetId` without control.
        if let Expr::GroupIoAccess {
            source: GroupIOSource::Outputs,
            property: Some(GroupIoProperty::Txid),
            ..
        } = self.node(expr)
        {
            issues.push(ValidationError::OutputRecordTxid.into());
        }
        if let Some(access) = self.access(expr) {
            self.rewritten(access, issues);
            default_span(&mut issues[first..], span);
            return;
        }
        // A record value leaves out the txid, which only a proof input has.
        let record = match self.node(expr) {
            Expr::FieldAccess { value, field } if field == "txid" => Some(self.ty(*value)),
            Expr::Path(place) => match place.segments.split_last() {
                Some((Segment::Field(field), base)) if field == "txid" => {
                    let base = Place {
                        segments: base.to_vec(),
                        ..place.clone()
                    };
                    self.binding(&base).map(|binding| binding.ty)
                }
                _ => None,
            },
            _ => None,
        };
        match record.as_ref().map(ArkType::as_str).as_deref() {
            Some("AssetGroupInput") => issues.push(ValidationError::InputRecordTxid.into()),
            Some("AssetGroupOutput") => issues.push(ValidationError::OutputRecordTxid.into()),
            _ => {}
        }
        if let Expr::FieldAccess { value, .. } | Expr::IndexAccess { value, .. } = self.node(expr) {
            if matches!(
                self.node(*value),
                Expr::StructLiteral { .. } | Expr::ArrayLiteral(_)
            ) {
                issues.push(ValidationError::LiteralAccess.into());
            }
        }
        // Operands are checked first, and an expression over an invalid one reports nothing
        // more; comparisons and accesses check their own operands.
        let node = self.node(expr);
        let compares = matches!(node, Expr::BinaryOp { op, .. } if op.is_comparison());
        if !compares && !matches!(node, Expr::FieldAccess { .. } | Expr::IndexAccess { .. }) {
            self.operands(expr, issues);
        }
        if issues.len() != first {
            default_span(&mut issues[first..], span);
            return;
        }
        self.kind(expr, value_position, issues);
        // An untyped expression's error is reported where it arises; the marker keeps enclosing
        // checks from reporting it again.
        let untyped = self.ty(expr) == ArkType::Unknown;
        if issues.len() == first
            && untyped
            && !matches!(self.node(expr), Expr::StructLiteral { .. })
        {
            issues.push(ValidationError::AlreadyReported.into());
        }
        default_span(&mut issues[first..], span);
    }

    fn kind(&mut self, expr: ExprId, value_position: bool, issues: &mut Vec<ValidationIssue>) {
        let span = self.span(expr);
        if let Some((name, operands)) = self.builtin_operands(expr) {
            self.builtin(expr, name, &operands, issues);
            return;
        }
        match self.node(expr) {
            Expr::BinaryOp { left, op, right } if op.class() == OperatorClass::Bytewise => {
                for operand in [*left, *right] {
                    let actual = self.ty(operand);
                    if !ArkType::Bytes.accepts(&actual) {
                        let (op, actual) = (*op, (&actual).into());
                        let error = ValidationError::BytewiseOperandType { op, actual };
                        issues.push(error.at(self.span(operand)));
                    }
                }
                // The VM aborts on operands of different lengths.
                if let (Some(left), Some(right)) = (self.width(*left), self.width(*right)) {
                    if left != right {
                        let op = *op;
                        issues.push(ValidationError::BytewiseLengths { op, left, right }.into());
                    }
                }
            }
            Expr::BinaryOp { left, op, right }
                if matches!(
                    op.class(),
                    OperatorClass::Logical | OperatorClass::Arithmetic | OperatorClass::Shift
                ) =>
            {
                let expected = match op.class() {
                    OperatorClass::Logical => ArkType::Bool,
                    _ => ArkType::Int,
                };
                let types = [*left, *right].map(|operand| self.ty(operand));
                let concat = *op == BinaryOperator::Add && types.iter().any(ArkType::is_bytes_like);
                if concat {
                    for ((side, operand), actual) in
                        [("left", *left), ("right", *right)].iter().zip(&types)
                    {
                        if !actual.is_bytes_like() {
                            let (side, actual) = (*side, actual.into());
                            let error = ValidationError::ConcatenateNonBytes { side, actual };
                            issues.push(error.at(self.span(*operand)));
                        }
                    }
                }
                for (operand, actual) in [*left, *right].iter().zip(&types).filter(|_| !concat) {
                    if *actual != expected {
                        let error = ValidationError::OperandType {
                            op: *op,
                            actual: actual.into(),
                            expected: (&expected).into(),
                        };
                        issues.push(error.at(self.span(*operand)));
                    }
                }
                let right_literal = self.literal_value(*right);
                if matches!(op, BinaryOperator::Div | BinaryOperator::Rem)
                    && right_literal
                        .as_ref()
                        .is_some_and(|(_, value)| value == "0")
                {
                    issues.push(ValidationError::DivisionByZero { op: *op }.at(self.span(*right)));
                }
                if op.class() == OperatorClass::Shift
                    && right_literal.is_some_and(|(negative, value)| negative && value != "0")
                {
                    issues.push(ValidationError::NegativeShift.at(self.span(*right)));
                }
            }
            Expr::BinaryOp { left, op, right } if op.is_comparison() => {
                self.comparison(*left, *op, *right, span, issues);
            }
            Expr::Unary { op, value } => {
                let expected = ArkType::parse(op.operand_type());
                let actual = self.ty(*value);
                if !expected.accepts(&actual) {
                    let error = ValidationError::UnaryOperandType {
                        op: *op,
                        actual: (&actual).into(),
                        expected: (&expected).into(),
                    };
                    issues.push(error.at(self.span(*value)));
                }
            }
            Expr::Cast { target, data } => {
                let actual = self.ty(*data);
                let source = match target.as_str() {
                    "int" => ArkType::Bool,
                    "bool" | "bytes" => ArkType::Int,
                    _ => ArkType::Bytes,
                };
                // Same-type casts are no-ops; emission drops them.
                if actual != source
                    && !ArkType::parse(target).accepts(&actual)
                    && !(target == "bytes" && actual == ArkType::Bool)
                {
                    let error = ValidationError::InvalidCast {
                        actual: (&actual).into(),
                        target: target.clone(),
                    };
                    issues.push(error.into());
                }
            }
            Expr::Tunnel {
                output_index,
                policy,
                exceptions,
            } => {
                let actual = self.ty(*output_index);
                if actual != ArkType::Int {
                    let actual = (&actual).into();
                    issues.push(ValidationError::TunnelIndexType { actual }.into());
                }
                // Folding made each constant policy field a literal.
                let bool_literal =
                    |value: ExprId, wanted: Option<&str>| match constants::evaluate_expr(
                        self.program,
                        self.body,
                        value,
                    ) {
                        Ok(literal) => match wanted {
                            Some(wanted) => literal == wanted,
                            None => literal == "true" || literal == "false",
                        },
                        Err(_) => false,
                    };
                if policy.iter().any(|&value| !bool_literal(value, None)) {
                    issues.push(ValidationError::TunnelPolicyNotConstant.into());
                }
                if !policy
                    .iter()
                    .any(|&value| bool_literal(value, Some("true")))
                {
                    issues.push(ValidationError::TunnelPolicyEmpty.into());
                }
                if !exceptions.is_empty() && !bool_literal(policy[2], Some("true")) {
                    issues.push(ValidationError::TunnelExceptionsWithoutAssets.into());
                }
                for &exception in exceptions {
                    if self.ty(exception) != ArkType::Struct("AssetId".to_string()) {
                        issues.push(ValidationError::TunnelExceptionType.into());
                    }
                }
            }
            Expr::StructLiteral { ty: None, .. } if value_position => {
                issues.push(ValidationError::UntypedStructLiteral.into());
            }
            // A constant is its value, and so is its `.length`; any other access finds no binding.
            Expr::Path(place)
                if self.is_constant(place)
                    && match &place.segments[..] {
                        [] => true,
                        [Segment::Field(field)] => field == "length",
                        _ => false,
                    } => {}
            // `tx` and `this` are reserved, so no binding resolves a path under them.
            Expr::Path(place) | Expr::ArrayIndex { array: place, .. }
                if matches!(place.written.root.as_str(), "tx" | "this") =>
            {
                issues.push(unknown_member(&place.written).into());
            }
            Expr::Path(place) if place.segments.is_empty() => {
                self.named(place, &place.written.root, "binding", issues);
            }
            Expr::Path(place) | Expr::ArrayIndex { array: place, .. }
                if self.root(place).is_none() =>
            {
                self.bound(place, &place.written.root, "binding", issues);
            }
            // A root of unknown type was reported where its type was lost.
            _ if self
                .access_root(expr)
                .and_then(|place| self.root(&place))
                .is_some_and(|root| root.ty == ArkType::Unknown) => {}
            Expr::FieldAccess { value, field } => self.field_access(expr, *value, field, issues),
            Expr::IndexAccess { value, index } => {
                let before = issues.len();
                self.value(*value, issues);
                self.expr(*index, true, issues);
                if issues.len() == before {
                    match (self.access_path(*value), self.ty(*value)) {
                        (Some(place), _) => {
                            let written = self.text(*value);
                            self.array_index(&place, &written, *index, issues);
                        }
                        (None, ArkType::Array(_, length)) => {
                            let array = Some((self.ty(*value).as_str(), length));
                            self.index(*index, array, issues);
                        }
                        (None, actual) => {
                            let ty = (&actual).into();
                            issues.push(ValidationError::NotAnArrayValue { ty }.into())
                        }
                    }
                }
            }
            Expr::ArrayIndex { array, index } => {
                let key = array.written.key();
                self.array_index(array, &key, *index, issues);
            }
            Expr::Path(place) => match place.segments.split_last() {
                Some((Segment::Field(length), base))
                    if length == "length" && self.binding(place).is_none() =>
                {
                    let array = Place {
                        segments: base.to_vec(),
                        ..place.clone()
                    };
                    self.array_length(&array, issues);
                }
                _ => {
                    let key = place.written.key();
                    self.named(place, &key, "field", issues);
                }
            },
            Expr::ContractInstance { args, .. } => {
                for &argument in args {
                    match self.node(argument) {
                        // A constant is its value, and so is its `.length`; any other access finds no binding.
                        Expr::Path(place)
                            if self.is_constant(place)
                                && match &place.segments[..] {
                                    [] => true,
                                    [Segment::Field(field)] => field == "length",
                                    _ => false,
                                } => {}
                        Expr::Path(place) if place.segments.is_empty() => {
                            if let Some(binding) = self.root(place) {
                                if binding.source != Source::Constructor {
                                    let name = place.written.root.clone();
                                    let error = ValidationError::RuntimeContractArgument { name };
                                    issues.push(error.into());
                                }
                            }
                        }
                        Expr::Literal(_) => {}
                        _ => issues.push(ValidationError::ComputedContractArgument.into()),
                    }
                }
            }
            _ => {}
        }
    }

    fn field_access(
        &mut self,
        expr: ExprId,
        value: ExprId,
        field: &str,
        issues: &mut Vec<ValidationIssue>,
    ) {
        let path = self.access_path(expr);
        if let Some(place) = &path {
            if field == "length" && self.binding(place).is_none() {
                let array = Place {
                    segments: place.segments[..place.segments.len() - 1].to_vec(),
                    ..place.clone()
                };
                let indexed = array
                    .segments
                    .iter()
                    .any(|s| matches!(s, Segment::Index(_)));
                if !indexed && self.binding(&array).is_some() {
                    self.array_length(&array, issues);
                    return;
                }
            }
        }
        let before = issues.len();
        self.value(value, issues);
        if issues.len() != before {
            return;
        }
        match path {
            Some(place) => {
                if field == "length" && self.binding(&place).is_none() {
                    let array = Place {
                        segments: place.segments[..place.segments.len() - 1].to_vec(),
                        ..place.clone()
                    };
                    self.array_length(&array, issues);
                } else if self.binding(&place).is_none() {
                    let text = self.text(expr);
                    issues.push(ValidationError::UndefinedField { text }.into());
                }
            }
            None if self.ty(expr) == ArkType::Unknown => {
                let (ty, field) = ((&self.ty(value)).into(), field.to_string());
                issues.push(ValidationError::NoSuchField { ty, field }.into());
            }
            None => {}
        }
    }

    /// The binding path `expr` reads, with a runtime index read as element 0, as the AST's
    /// `binding_path` gives it.
    pub(crate) fn access_path(&self, expr: ExprId) -> Option<Place> {
        let index = |index: ExprId| {
            let literal = matches!(self.node(index), Expr::Literal(_));
            let value = self.constant(index).ok();
            literal.then(|| value?.parse().ok()).flatten().unwrap_or(0)
        };
        let (mut place, segment) = match self.node(expr) {
            Expr::Path(place) => return Some(place.clone()),
            Expr::ArrayIndex { array, index: at } => (array.clone(), Segment::Index(index(*at))),
            Expr::IndexAccess { value, index: at } => {
                (self.access_path(*value)?, Segment::Index(index(*at)))
            }
            Expr::FieldAccess { value, field } => {
                (self.access_path(*value)?, Segment::Field(field.clone()))
            }
            _ => return None,
        };
        place.segments.push(segment);
        Some(place)
    }

    /// The place at the root of an access, such as `ps` in `ps[0].x`.
    fn access_root(&self, expr: ExprId) -> Option<Place> {
        let place = access_root(&self.body.exprs, expr)?;
        Some(Place {
            segments: Vec::new(),
            ..place.clone()
        })
    }

    fn operands(&mut self, expr: ExprId, issues: &mut Vec<ValidationIssue>) {
        let node = self.node(expr);
        let whole = matches!(
            node,
            Expr::Call { .. }
                | Expr::Builtin { .. }
                | Expr::StructLiteral { .. }
                | Expr::ArrayLiteral(_)
                | Expr::Tunnel { .. }
                // Their AssetId operand is a whole struct.
                | Expr::AssetLookup { .. }
                | Expr::AssetHas { .. }
                | Expr::AssetTryLookup { .. }
                | Expr::GroupLookup { .. }
                | Expr::GroupHas { .. }
                | Expr::GroupControlIs { .. }
        );
        let value_position = !matches!(node, Expr::ContractInstance { .. });
        for child in constants::evaluated_operands(self.program, self.body, expr) {
            if whole {
                self.value(child, issues);
            } else {
                self.expr(child, value_position, issues);
            }
        }
    }

    fn array_length(&self, array: &Place, issues: &mut Vec<ValidationIssue>) {
        let is_array = matches!(self.binding(array).map(|b| b.ty), Some(ArkType::Array(..)));
        if !is_array {
            let array = self.key(array);
            issues.push(ValidationError::LengthOfNonArray { array }.into());
        }
    }

    /// Check `array[index]`, `written` the array as source spells it; the element type and where
    /// the array comes from, when it is one.
    fn array_index(
        &mut self,
        array: &Place,
        written: &str,
        index: ExprId,
        issues: &mut Vec<ValidationIssue>,
    ) -> Option<(ArkType, Source)> {
        if self.binding(array).is_some_and(|b| !b.initialized) {
            self.named(array, &self.key(array), "array", issues);
        }
        let info = match self.binding(array) {
            None => {
                let array = written.to_string();
                issues.push(ValidationError::UndefinedArray { array }.into());
                None
            }
            Some(Binding {
                ty: ArkType::Array(element, length),
                source,
                ..
            }) => Some((*element, length, source)),
            Some(_) => {
                let binding = written.to_string();
                issues.push(ValidationError::NotAnArray { binding }.into());
                None
            }
        };
        let bounds = info
            .as_ref()
            .map(|(_, length, _)| (format!("{written}[{length}]"), *length));
        self.index(index, bounds, issues);
        info.map(|(element, _, source)| (element, source))
    }

    /// `array` is the indexed array as diagnostics spell it, with its length; without it the
    /// index is not range-checked.
    fn index(
        &self,
        index: ExprId,
        array: Option<(String, usize)>,
        issues: &mut Vec<ValidationIssue>,
    ) {
        let index_type = self.ty(index);
        if index_type != ArkType::Int {
            let actual = (&index_type).into();
            issues.push(ValidationError::IndexType { actual }.at(self.span(index)));
        }
        let evaluated = self.evaluate(index).filter(|_| index_type == ArkType::Int);
        if let (Some(value), Some((array, length))) = (evaluated, array) {
            let (negative, literal) = match value.strip_prefix('-') {
                Some(magnitude) => (true, magnitude),
                None => (false, value.as_str()),
            };
            let in_bounds = if negative {
                literal == "0"
            } else {
                literal.parse::<usize>().is_ok_and(|index| index < length)
            };
            if !in_bounds {
                let error = ValidationError::IndexOutOfRange { value, array };
                issues.push(error.at(self.span(index)));
            }
        }
    }

    /// The constant value of `expr`, reading `xs.length` of an array as its length.
    fn evaluate(&self, expr: ExprId) -> Option<String> {
        if let Expr::Path(place) = self.node(expr) {
            if let Some((Segment::Field(length), base)) = place.segments.split_last() {
                let array = Place {
                    segments: base.to_vec(),
                    ..place.clone()
                };
                if length == "length" && self.binding(place).is_none() {
                    if let Some(ArkType::Array(_, length)) = self.binding(&array).map(|b| b.ty) {
                        return Some(length.to_string());
                    }
                }
            }
        }
        self.constant(expr).ok()
    }

    /// `-…-literal`'s sign and digits.
    fn literal_value(&self, mut expr: ExprId) -> Option<(bool, String)> {
        let mut negative = false;
        while let Expr::Unary {
            op: UnaryOperator::Neg,
            value,
        } = self.node(expr)
        {
            negative = !negative;
            expr = *value;
        }
        let value = match self.node(expr) {
            Expr::Literal(value) => value.clone(),
            _ if self.folds_to_literal(expr) => self.evaluate(expr)?,
            _ => return None,
        };
        Some(match value.strip_prefix('-') {
            Some(magnitude) => (!negative, magnitude.to_string()),
            None => (negative, value),
        })
    }

    fn width(&self, expr: ExprId) -> Option<usize> {
        let typed = |expr| {
            // A parameter the instance binds to a value is as wide as that value.
            let bound = self
                .folds_to_literal(expr)
                .then(|| self.constant(expr).ok());
            if let Some(hex) = bound
                .flatten()
                .as_deref()
                .and_then(|v| v.strip_prefix("0x"))
            {
                return Some(hex.len() / 2);
            }
            // A parameter the instance binds to one of its own is as wide as that one.
            let ty = match self.node(expr) {
                Expr::Path(Place {
                    res: Res::Def(def),
                    segments,
                    ..
                }) if segments.is_empty() => self.ark(&self.program.def_ty(self.bound_def(*def))),
                _ => self.ty(expr),
            };
            match ty {
                ArkType::Bytes20 => Some(20),
                ArkType::Bytes32 => Some(32),
                _ => None,
            }
        };
        typeck::width(self.program, self.body, expr, &typed)
    }

    /// Arrays and structs compare only with `==` and `!=`, against the same type.
    fn comparison(
        &mut self,
        left: ExprId,
        op: BinaryOperator,
        right: ExprId,
        span: Span,
        issues: &mut Vec<ValidationIssue>,
    ) {
        let before = issues.len();
        let mut composite = false;
        for operand in [left, right] {
            let whole = matches!(self.ty(operand), ArkType::Array(..) | ArkType::Struct(..));
            self.expr(operand, !whole, issues);
            composite |= whole;
        }
        let (left, right) = (&self.ty(left), &self.ty(right));
        let bytes_like = ArkType::is_bytes_like;
        let compatible = match op.class() {
            class if composite && class != OperatorClass::Equality => false,
            _ if issues.len() != before => return,
            _ if matches!((left, right), (ArkType::Array(..), ArkType::Array(..)))
                && !(is_resolved(left) && is_resolved(right)) =>
            {
                issues.push(ValidationError::UntypedComparedLiterals.at(span));
                return;
            }
            OperatorClass::Equality if composite => left == right,
            OperatorClass::Equality => {
                left == right
                    || (bytes_like(left) && *right == ArkType::Bytes)
                    || (bytes_like(right) && *left == ArkType::Bytes)
            }
            // A bool is a script number on the stack, but ordering booleans is meaningless.
            OperatorClass::Ordering => *left == ArkType::Int && *right == ArkType::Int,
            _ => true,
        };
        if !compatible {
            let (left, right) = (left.into(), right.into());
            issues.push(ValidationError::UndefinedComparison { op, left, right }.at(span));
        }
    }

    /// The builtin `expr` calls, by its name in the operand registry, and its operands.
    fn builtin_operands(&self, expr: ExprId) -> Option<(&'static str, Vec<ExprId>)> {
        Some(match self.node(expr) {
            Expr::Builtin { builtin, args } => (builtin.name, args.clone()),
            Expr::PacketInspect { packet_type, .. } => ("tx.packet", vec![*packet_type]),
            Expr::IntentInspect { path, .. } => ("tx.proof", vec![*path]),
            Expr::InputPacketInspect {
                index, packet_type, ..
            } => ("tx.inputs[].packet", vec![*index, *packet_type]),
            Expr::InputIntrospection { index, .. } => ("tx.inputs[]", vec![*index]),
            Expr::OutputIntrospection { index, .. } => ("tx.outputs[]", vec![*index]),
            Expr::AssetGroupAt { index } => ("tx.assetGroups[]", vec![*index]),
            Expr::GroupProperty { group, .. } => ("asset group property", vec![*group]),
            Expr::GroupControlIs { group, .. } => ("controlIs", vec![*group]),
            Expr::GroupIoAccess {
                group, io_index, ..
            } => ("asset group inputs/outputs", vec![*group, *io_index]),
            Expr::AssetCount { index, .. } => ("tx.inputs[].assets", vec![*index]),
            Expr::AssetAt {
                io_index,
                asset_index,
                ..
            } => ("tx.inputs[].assets[]", vec![*io_index, *asset_index]),
            Expr::AssetLookup { index, .. } => ("tx.inputs[].assets.lookup", vec![*index]),
            Expr::AssetHas { index, .. } => ("tx.inputs[].assets.has", vec![*index]),
            Expr::AssetTryLookup { index, .. } => ("tx.inputs[].assets.tryLookup", vec![*index]),
            _ => return None,
        })
    }

    fn builtin(
        &mut self,
        expr: ExprId,
        name: &'static str,
        operands: &[ExprId],
        issues: &mut Vec<ValidationIssue>,
    ) {
        let untyped = |&operand: &ExprId| match self.node(operand) {
            Expr::ArrayLiteral(elements) => elements
                .iter()
                .any(|&element| matches!(self.node(element), Expr::StructLiteral { ty: None, .. })),
            _ => false,
        };
        if operands.iter().any(untyped) {
            issues.push(ValidationError::UntypedStructLiteral.into());
        }
        let params = operands::param_types(name).expect("every registered builtin has a signature");
        let mut length = None;
        for (&operand, declared) in operands.iter().zip(params) {
            let actual = self.ty(operand);
            let expected = match declared.strip_suffix("[]") {
                Some(element) => {
                    let length = *length.get_or_insert(match actual {
                        ArkType::Array(_, length) => length,
                        _ => 1,
                    });
                    ArkType::Array(Box::new(ArkType::parse(element)), length)
                }
                None => ArkType::parse(declared),
            };
            // A struct literal is checked against the parameter type; signatures name only
            // native structs.
            if matches!(self.node(operand), Expr::StructLiteral { .. }) {
                let context = ValueContext::Operand { builtin: name };
                self.check_literal(&(&expected).into(), operand, context, issues);
                continue;
            }
            if let (Expr::ArrayLiteral(elements), ArkType::Array(element, length)) =
                (self.node(operand), &expected)
            {
                for (index, &value) in elements.iter().enumerate() {
                    let actual = self.ty(value);
                    if matches!(self.node(value), Expr::StructLiteral { .. }) {
                        let of = Box::new(ValueContext::Operand { builtin: name });
                        let context = ValueContext::Element { of, index };
                        self.check_literal(&(&**element).into(), value, context, issues);
                    } else if !element.accepts(&actual) {
                        let error = ValidationError::BuiltinElementType {
                            builtin: name,
                            value: self.text(value),
                            actual: (&actual).into(),
                            expected: (&**element).into(),
                        };
                        issues.push(error.at(self.span(value)));
                    }
                }
                if elements.len() != *length {
                    let error = ValidationError::BuiltinElementCount {
                        builtin: name,
                        got: elements.len(),
                        expected: *length,
                    };
                    issues.push(error.at(self.span(operand)));
                }
                continue;
            }
            if !expected.accepts(&actual) {
                let error = ValidationError::BuiltinOperandType {
                    builtin: name,
                    actual: (&actual).into(),
                    expected: (&expected).into(),
                };
                issues.push(error.at(self.span(operand)));
            }
        }
        for (index, &operand) in operands.iter().enumerate() {
            let value = self.constant(operand).ok();
            if let Some(error) = value.and_then(|value| operands::domain_error(name, index, value))
            {
                issues.push(ValidationError::OperandDomain(error).at(self.span(operand)));
            }
        }
        if name == "modExp" {
            for (&operand, label) in operands.iter().zip(["base", "exponent", "modulus"]) {
                if self.ty(operand) != ArkType::Int {
                    continue;
                }
                if let Ok(value) = self.constant(operand) {
                    if Op::Push(value).pushes_more_than(64) {
                        let error = ValidationError::ModExpOperandSize { operand: label };
                        issues.push(error.at(self.span(operand)));
                    }
                }
            }
        }
        // Checked here rather than in emission, which folding can skip.
        let keys = operands.first().map(|&keys| self.ty(keys));
        if let ("checkMultisig", Some(ArkType::Array(_, count)), Some(&threshold)) =
            (name, keys, operands.get(2))
        {
            if let Ok(value) = self.constant(threshold) {
                if value.parse::<usize>().map_or(true, |t| t == 0 || t > count) {
                    let error = ValidationError::MultisigThreshold { value };
                    issues.push(error.at(self.span(threshold)));
                }
            }
        }
        let width = |index: usize| operands.get(index).and_then(|&o| self.width(o));
        let byte_rule =
            match name {
                "checkSigFromStack" | "checkSigFromStackVerify" => width(2)
                    .filter(|&width| width != 32)
                    .map(|width| ValidationError::MessageWidth {
                        builtin: name,
                        width,
                    }),
                "merkleRoot" => width(2).filter(|width| width % 32 != 0).map(|width| {
                    ValidationError::ProofWidth {
                        builtin: name,
                        width,
                    }
                }),
                _ => None,
            };
        if let Some(error) = byte_rule {
            issues.push(error.at(self.span(expr)));
        }
        // OP_ECPAIRING bounds its work at 16 pairs.
        if let Some(pairs) = length.filter(|&pairs| name == "ecPairing" && pairs > 16) {
            issues.push(ValidationError::TooManyPairs { pairs }.into());
        }
    }

    /// Check a struct or array literal against `expected`, the type its position needs.
    pub(crate) fn check_literal(
        &self,
        expected: &TypeName,
        value: ExprId,
        context: ValueContext,
        issues: &mut Vec<ValidationIssue>,
    ) {
        let first = issues.len();
        let expected_type = expected.ark_type();
        match (self.node(value), expected.array_parts(), &expected_type) {
            (Expr::ArrayLiteral(elements), Some((element, length)), _) => {
                if elements.len() != length {
                    let error = ValidationError::ArrayLiteralLength {
                        context: context.clone(),
                        expected: length,
                        got: elements.len(),
                    };
                    issues.push(error.into());
                }
                for (index, &value) in elements.iter().enumerate() {
                    let of = Box::new(context.clone());
                    let context = ValueContext::Element { of, index };
                    self.check_literal(element, value, context, issues);
                }
            }
            (
                Expr::StructLiteral {
                    ty: None, fields, ..
                },
                _,
                ArkType::Struct(name),
            ) => self.check_fields(name, fields, context, issues),
            _ => {
                let actual = self.ty(value);
                if !expected_type.accepts(&actual) {
                    let error = ValidationError::ValueType {
                        context,
                        expected: expected.clone(),
                        actual: (&actual).into(),
                    };
                    issues.push(error.into());
                }
            }
        }
        default_span(&mut issues[first..], self.span(value));
    }

    pub(crate) fn check_fields(
        &self,
        name: &str,
        fields: &[(String, ExprId)],
        context: ValueContext,
        issues: &mut Vec<ValidationIssue>,
    ) {
        let declared: Option<Vec<(String, TypeName)>> = match ast::builtin_struct_fields(name) {
            Some(native) => Some(
                (native.iter())
                    .map(|(name, ty)| (name.to_string(), TypeName::parse(ty)))
                    .collect(),
            ),
            None => self.program.files[self.file]
                .names
                .get(name)
                .map(|&definition| {
                    let fields = self.program.children(definition, DefKind::Field);
                    let written = |field: DefId| self.program.written_types.get(&field).cloned();
                    fields
                        .filter_map(|field| {
                            let ty = self.program.def_ty(field);
                            let spelled = self.program.spelled(self.file, &written(field)?, &ty);
                            Some((self.program.defs[field].name.clone(), spelled))
                        })
                        .collect()
                }),
        };
        let Some(declared) = declared else {
            return;
        };
        let mut seen = HashSet::new();
        for (field, value) in fields {
            if !seen.insert(field) {
                let (context, field) = (context.clone(), field.clone());
                issues.push(ValidationError::DuplicateLiteralField { context, field }.into());
            }
            match declared.iter().find(|(name, _)| name == field) {
                Some((_, ty)) => {
                    let of = Box::new(context.clone());
                    let context = ValueContext::Field {
                        of,
                        name: field.clone(),
                    };
                    self.check_literal(ty, *value, context, issues);
                }
                None => {
                    let (context, field) = (context.clone(), field.clone());
                    issues.push(ValidationError::UnknownLiteralField { context, field }.into());
                }
            }
        }
        for (field, _) in &declared {
            if !seen.contains(field) {
                let (context, field) = (context.clone(), field.clone());
                issues.push(ValidationError::MissingLiteralField { context, field }.into());
            }
        }
        if name == "AssetId" {
            self.gidx(fields, issues);
        }
    }

    /// A constant gidx field of an `AssetId` literal must be in range.
    fn gidx(&self, fields: &[(String, ExprId)], issues: &mut Vec<ValidationIssue>) {
        let Some(&(_, gidx)) = fields.iter().find(|(name, _)| name == "gidx") else {
            return;
        };
        if self.ty(gidx) != ArkType::Int || !self.is_literal_expression(gidx) {
            return;
        }
        match self.constant(gidx) {
            Ok(v) if v.parse::<u16>().is_ok() => {}
            Ok(value) => issues.push(ValidationError::GidxOutOfRange { value }.at(self.span(gidx))),
            Err(error) => {
                let text = self.text(gidx);
                issues.push(ValidationError::GidxNotConstant { text, error }.at(self.span(gidx)))
            }
        }
    }

    /// Built only from literals, constants and operators.
    fn is_literal_expression(&self, expr: ExprId) -> bool {
        match self.node(expr) {
            Expr::Literal(_) => true,
            Expr::Path(place) => self.is_constant(place),
            Expr::ArrayIndex { .. } | Expr::IndexAccess { .. } | Expr::FieldAccess { .. } => {
                self.folds_to_literal(expr)
            }
            Expr::Unary { .. } | Expr::BinaryOp { .. } => self
                .node(expr)
                .children()
                .into_iter()
                .all(|e| self.is_literal_expression(e)),
            _ => false,
        }
    }

    /// The function a call names, as written.
    pub(crate) fn callee(&self, expr: ExprId) -> String {
        match self.node(expr) {
            Expr::Call { name, .. } => name.clone(),
            _ => String::new(),
        }
    }

    /// `expr` as diagnostics spell it, with a constant as its value, as `source_text` does.
    pub(crate) fn text(&self, expr: ExprId) -> String {
        match self.node(expr) {
            Expr::Literal(value) => value.clone(),
            Expr::Path(place) if self.is_constant(place) => {
                self.evaluate(expr).unwrap_or_else(|| place.written.key())
            }
            Expr::This(property) => format!("this.{}", property.name()),
            Expr::TxIntrospection(property) => format!("tx.{}", property.name()),
            Expr::InputIntrospection { index, property } => {
                format!("tx.inputs[{}].{}", self.text(*index), property.name())
            }
            Expr::BinaryOp { left, op, right } => {
                let operand = |e: ExprId| match self.node(e) {
                    Expr::BinaryOp { .. } => format!("({})", self.text(e)),
                    _ => self.text(e),
                };
                format!("{} {op} {}", operand(*left), operand(*right))
            }
            Expr::StructLiteral { ty, fields, .. } => {
                let fields: Vec<String> = (fields.iter())
                    .map(|(field, value)| format!("{field}: {}", self.text(*value)))
                    .collect();
                let name = match ty {
                    Some(_) => self
                        .struct_name(expr)
                        .map(|n| format!("{n} "))
                        .unwrap_or_default(),
                    None => String::new(),
                };
                format!("{name}{{ {} }}", fields.join(", "))
            }
            Expr::Path(place) => place.written.key(),
            Expr::ArrayIndex { array, index } => {
                format!("{}[{}]", array.written.key(), self.text(*index))
            }
            Expr::IndexAccess { value, index } => match self.access_text(*value) {
                Some(value) => format!("{value}[{}]", self.text(*index)),
                None => "<expr>".to_string(),
            },
            Expr::FieldAccess { value, field } => match self.access_text(*value) {
                Some(value) => format!("{value}.{field}"),
                None => "<expr>".to_string(),
            },
            _ => "<expr>".to_string(),
        }
    }

    fn access_text(&self, expr: ExprId) -> Option<String> {
        match self.node(expr) {
            Expr::Path(_)
            | Expr::ArrayIndex { .. }
            | Expr::IndexAccess { .. }
            | Expr::FieldAccess { .. } => {
                let text = self.text(expr);
                (text != "<expr>").then_some(text)
            }
            _ => None,
        }
    }

    fn struct_name(&self, expr: ExprId) -> Option<String> {
        match self.ty(expr) {
            ArkType::Struct(name) => Some(name),
            _ => None,
        }
    }
}

/// Why `path`, under `tx` or `this`, names no value: its first member the builtin docs lack,
/// with those they list at that level, or else that it needs an access or a call.
fn unknown_member(path: &Path) -> ValidationError {
    // A `tx` or `this` chain the parser resolves to no member keeps its indexes and calls, as
    // in `outputs[0]`.
    let text = path.key();
    // `text` without index and argument contents, and where each of its dots is in `text`.
    let (mut flat, mut dots, mut depth) = (String::new(), Vec::new(), 0);
    for (at, c) in text.char_indices() {
        if matches!(c, ']' | ')') {
            depth -= 1;
        }
        if depth == 0 {
            flat.push(c);
            if c == '.' {
                dots.push(at);
            }
        }
        if matches!(c, '[' | '(') {
            depth += 1;
        }
    }
    let mut owner = path.root.clone();
    for (segment, dot) in flat.split('.').skip(1).zip(dots) {
        let name = segment.split(['[', '(']).next().unwrap_or_default();
        let members = builtins::members_of(&owner);
        if !members.iter().any(|member| member == name) {
            return ValidationError::UnknownMember {
                name: name.to_string(),
                owner: text[..dot].to_string(),
                members,
            };
        }
        owner = format!("{owner}.{}", segment.replace("()", ""));
    }
    ValidationError::NotAValue { text }
}
