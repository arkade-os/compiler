//! Function-level checks: returns, calls (arity, argument types, entrypoint and static rules),
//! literal shapes against their expected types, recursion, loop unrolling limits, and that every
//! entrypoint path enforces a requirement.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::mem;

use super::body::{self, Checker};
use super::declarations::Declarations;
use super::error::{Declared, ValueContext};
use super::{default_span, ValidationError, ValidationIssue};
use crate::diagnostics::{self, Span};
use crate::front::program::body::{
    access_root, Body, Expr, ExprId, LocalId, Res, Stmt, StmtId, Target,
};
use crate::front::program::ty::Ty;
use crate::front::program::{DefId, DefKind, Derived, FileId, Program};
use crate::language::builtins::BUILTINS;
use crate::language::limits::{
    BRACKET_COST, MAX_CALL_DEPTH, MAX_EXPANDED_EXPRESSIONS, MAX_LOOP_ITERATIONS, MAX_NESTING_COST,
};
use crate::language::operators::{BinaryOperator, OperatorClass};
use crate::language::types::{builtin_struct_fields, TypeName};
use crate::language::types::{is_resolved, ArkType};
use crate::vm::limits::MAX_STACK_ITEMS;

pub(super) fn check(program: &Program, file: FileId, issues: &mut Vec<ValidationIssue>) {
    let Some(owner) = program.files[file].contract else {
        return;
    };
    let functions: Vec<_> = program.children(owner, DefKind::Function).collect();
    let declarations = Declarations::new(program, file);
    let mut sizes = HashMap::new();
    for parameter in program.children(owner, DefKind::Parameter) {
        let items = witness_items(program, &program.def_ty(parameter), &mut sizes);
        if items > MAX_STACK_ITEMS {
            let name = program.defs[parameter].name.clone();
            let error = ValidationError::ParameterLimit { name, items };
            issues.push(error.at(program.defs[parameter].span));
        }
    }
    let derived = program.derived(owner);
    for &function in &functions {
        let first = issues.len();
        let name = &program.defs[function].name;
        if let Some(result) = program.written_types.get(&function) {
            if !program.private.contains(&function) {
                let function = name.clone();
                issues.push(ValidationError::EntrypointReturnType { function }.into());
            }
            let ty = program.declared_types.get(&function);
            declarations.declared_type(Some(result), ty, Declared::ReturnType, issues);
        }
        // A contract extending this one, or one it extends, may tweak a key to a virtual function
        // or an override, but none to a static function or one that returns a value.
        let shared = (program.virtuals.contains(&function)
            || program.overrides.contains(&function))
            && !program.statics.contains(&function)
            && !program.declared_types.contains_key(&function);
        if program.batchable.contains(&function)
            && !shared
            && !program.has_own_script(derived, function)
        {
            let function = name.clone();
            issues.push(ValidationError::BatchableWithoutScript { function }.into());
        }
        if let Some((checker, statements)) = Checker::of(program, derived, function) {
            if program.statics.contains(&function) {
                let read = checker.read_names();
                for parameter in program.children(owner, DefKind::Parameter) {
                    let parameter = &program.defs[parameter].name;
                    if read.contains(parameter.as_str()) {
                        let error = ValidationError::StaticReadsConstructorParameter {
                            function: name.clone(),
                            parameter: parameter.clone(),
                        };
                        issues.push(error.into());
                    }
                }
            }
            checker.calls_in(statements, issues);
        }
        default_span(&mut issues[first..], program.defs[function].span);
    }
    // An instance's tapscripts may give a helper it inherits a spend group of its own.
    let checkers = body::checkers(program, file);
    for (checker, statements) in checkers
        .iter()
        .filter(|(c, _)| !functions.contains(&c.function))
    {
        let first = issues.len();
        checker.calls_in(statements, issues);
        default_span(&mut issues[first..], program.defs[checker.function].span);
        checker.assign_file(&mut issues[first..]);
    }

    let mut flows = Flows {
        program,
        file,
        derived,
        guarantees: HashMap::new(),
        proofs: HashMap::new(),
        depths: HashMap::new(),
        nesting: HashMap::new(),
        unrolled: HashMap::new(),
        expanded: HashMap::new(),
        counters: HashSet::new(),
        sizes: HashMap::new(),
    };
    // An instance checks the bodies it inherits along its own: their calls may reach its members.
    for (checker, _) in &checkers {
        if let Err(error) = flows.analyze(checker.function, &mut Vec::new()) {
            let span = program.defs[checker.function].span;
            issues.push(checker.issue(error, span));
            return;
        }
    }
    for (checker, _) in &checkers {
        let function = checker.function;
        flows.unrolled_function(function, issues);
        let total = flows.expanded_function(function);
        let span = program.defs[function].span;
        if total > MAX_EXPANDED_EXPRESSIONS {
            issues.push(checker.issue(ValidationError::ExpansionLimit { total }, span));
        }
        let Some((body, _)) = program.bodies.get(&function) else {
            continue;
        };
        let params = body
            .params
            .iter()
            .filter_map(|&p| body.locals[p].ty.as_ref());
        let items = params.fold(0, |all: usize, ty| {
            all.saturating_add(witness_items(program, &program.ty(ty), &mut sizes))
        });
        if program.is_entry(derived, function) && items > MAX_STACK_ITEMS {
            issues.push(checker.issue(ValidationError::WitnessLimit { items }, span));
        }
    }
    // A declaration's body is checked in each contract that implements it.
    for (checker, statements) in &checkers {
        let function = checker.function;
        if program.bodiless.contains(&function) {
            continue;
        }
        let flow = flows.block(checker.body, statements, Paths::UNENFORCED);
        let name = program.defs[function].name.clone();
        let at = |error| checker.issue(error, program.defs[function].span);
        let private = program.private.contains(&function);
        if private && program.declared_types.contains_key(&function) && flow.fallthrough.any() {
            issues.push(at(ValidationError::MissingReturnPath {
                function: name.clone(),
            }));
        }
        if program.is_entry(derived, function) && flow.has_unenforced() {
            issues.push(at(ValidationError::UnenforcedPath {
                function: name.clone(),
            }));
        }
        if let Some(&read) = flows.proofs.get(&function) {
            if program.has_own_script(derived, function) && !program.batchable.contains(&function) {
                let error = ValidationError::ProofReadNotBatchable { function: name };
                issues.push(checker.issue(error, checker.span(read)));
            }
        }
    }
}

/// The stack items a witness value of type `ty` takes, counted without listing them so that
/// a type no witness could hold is still measured at once.
fn locals<'a>(at: &'a Checker) -> &'a HashMap<LocalId, Ty> {
    &at.program.body_types[&at.function].locals
}

fn witness_items(program: &Program, ty: &Ty, structs: &mut HashMap<DefId, usize>) -> usize {
    match ty {
        Ty::Array(element, len) => len.saturating_mul(witness_items(program, element, structs)),
        Ty::Struct(def) => {
            if let Some(&items) = structs.get(def) {
                return items;
            }
            // A struct that contains itself is reported elsewhere and counts once inside itself.
            structs.insert(*def, 1);
            let items = program
                .children(*def, DefKind::Field)
                .fold(0, |all: usize, field| {
                    let field = witness_items(program, &program.def_ty(field), structs);
                    all.saturating_add(field)
                });
            structs.insert(*def, items);
            items
        }
        Ty::Builtin(name) => match builtin_struct_fields(name) {
            Some(fields) => fields.iter().fold(0, |all: usize, (_, field)| {
                all.saturating_add(witness_items(program, &Ty::parse(field), structs))
            }),
            None => 1,
        },
        _ => 1,
    }
}

impl Checker<'_> {
    /// The roots of the names the body reads, outside assignment targets.
    fn read_names(&self) -> HashSet<&str> {
        let mut names = HashSet::new();
        for (_, expr) in self.body.exprs.iter() {
            if let Expr::Path(place) | Expr::ArrayIndex { array: place, .. } = expr {
                names.insert(place.written.root.as_str());
            }
        }
        names
    }

    fn calls_in(&self, statements: &[StmtId], issues: &mut Vec<ValidationIssue>) {
        for &statement in statements {
            let first = issues.len();
            let call = matches!(self.body.stmts[statement], Stmt::Call(_));
            for expr in self.body.statement_exprs(statement) {
                self.calls(expr, !call, issues);
            }
            let function = self.function_name();
            match &self.body.stmts[statement] {
                Stmt::Return(value) => {
                    if self.program.is_entry(self.derived, self.function) {
                        let function = function.clone();
                        issues.push(ValidationError::ReturnInEntrypoint { function }.into());
                    }
                    let result = self.result_type();
                    match (result, value) {
                        (Some(expected), Some(value)) => {
                            let context = ValueContext::Return { function };
                            self.check_literal(&expected, *value, context, issues)
                        }
                        (Some(_), None) => {
                            let error = ValidationError::MissingReturnValue { function };
                            issues.push(error.into());
                        }
                        (None, Some(_)) => {
                            let error = ValidationError::VoidReturnsValue { function };
                            issues.push(error.into());
                        }
                        (None, None) => {}
                    }
                }
                // Other initializers, named literals included, are type-checked with the
                // declaration.
                Stmt::Let { local, value, .. } => {
                    let literal = matches!(
                        self.node(*value),
                        Expr::ArrayLiteral(_) | Expr::StructLiteral { ty: None, .. }
                    );
                    if let (Some(expected), true) = (self.local_type(*local), literal) {
                        let name = self.body.locals[*local].name.clone();
                        let context = ValueContext::Binding { name, function };
                        self.check_literal(&expected, *value, context, issues);
                    }
                }
                _ => {}
            }
            for block in self.body.blocks(statement) {
                self.calls_in(block, issues);
            }
            default_span(&mut issues[first..], self.map.stmts[&statement]);
        }
    }

    /// The type this function returns, as its declaration spells it with sizes folded.
    fn result_type(&self) -> Option<TypeName> {
        let written = self.program.written_types.get(&self.function)?;
        let ty = self.program.def_ty(self.function);
        Some(self.spelled(written, &ty))
    }

    fn local_type(&self, local: LocalId) -> Option<TypeName> {
        let written = self.map.types.get(&local)?;
        let ty = self.body.locals[local].ty.as_ref()?;
        Some(self.spelled(written, &self.program.ty(ty)))
    }

    fn spelled(&self, written: &TypeName, ty: &Ty) -> TypeName {
        self.program.spelled(self.file, written, ty)
    }

    fn calls(&self, expr: ExprId, value_position: bool, issues: &mut Vec<ValidationIssue>) {
        let first = issues.len();
        if let Expr::BinaryOp { left, op, right } = self.node(expr) {
            if op.is_comparison() {
                self.comparison_literals(*left, *right, issues);
            }
        }
        if let Expr::Call {
            function,
            name,
            args,
        } = self.node(expr)
        {
            // Another file lends only its static helpers, the members its contract inherits, and
            // the parent body an `override` calls via `super.`; a test contract also reaches its
            // bases' helpers and its libraries' functions.
            let program = self.program;
            let contract = program.files[self.file].contract;
            let inherited = |def: &DefId| contract.is_some_and(|c| program.inherits(c, *def));
            let tested = |def: &DefId| contract.is_some_and(|c| program.test_reaches(c, *def));
            let super_call = |def: &DefId| {
                Program::is_super_call(name)
                    && contract.is_some_and(|c| program.extends(c, program.owner(*def)))
            };
            let callee = match function {
                Res::Def(def)
                    if program.defs[*def].kind == DefKind::Function
                        && (program.defs[*def].file == self.file
                            || program.statics.contains(def)
                            || inherited(def)
                            || tested(def)
                            || super_call(def)) =>
                {
                    Some(*def)
                }
                _ => None,
            };
            // A helper that stays in the file of a contract this one extends is that file's.
            let ancestry = match (callee, contract) {
                (None, Some(contract)) => program.ancestry(contract),
                _ => Vec::new(),
            };
            let hidden = (ancestry.iter())
                .filter_map(|&base| program.member(base, DefKind::Function, name))
                .find(|&helper| contract.is_some_and(|c| program.stays_in_file(c, helper)));
            match (callee, hidden) {
                // `require(ok, 5);` parses as a call only because its message is not a string.
                (None, _) if name == "require" && !value_position && args.len() == 2 => {
                    issues.push(ValidationError::RequireMessageNotString.into())
                }
                (None, Some(helper)) => {
                    let owner = program.defs[program.owner(helper)].name.clone();
                    let name = name.clone();
                    issues.push(ValidationError::FileScopedHelper { name, owner }.into());
                }
                (None, None) => {
                    let issue = ValidationIssue::from(ValidationError::UnknownFunction {
                        name: name.clone(),
                    });
                    let own = self.callable_names();
                    let builtins = BUILTINS.iter().map(|b| b.name.to_string());
                    let start = self.span(expr).start;
                    let span = Span {
                        start,
                        end: start + name.len(),
                    };
                    let candidates: Vec<_> = own.into_iter().chain(builtins).collect();
                    let suggestion =
                        diagnostics::closest_name(name, candidates.iter().map(String::as_str));
                    issues.push(match suggestion {
                        Some(candidate) => issue.suggest(candidate, Some(span)),
                        None => issue,
                    });
                }
                (Some(callee), _) => self.call(callee, name, args, value_position, issues),
            }
        }
        // A named literal is checked against its own type; its position checks only the name.
        if let Expr::StructLiteral {
            ty: Some(_),
            fields,
            ..
        } = self.node(expr)
        {
            if let ArkType::Struct(name) = self.ty(expr) {
                let context = ValueContext::Literal { name: name.clone() };
                self.check_fields(&name, fields, context, issues);
            }
        }
        default_span(&mut issues[first..], self.span(expr));
        for child in self.node(expr).children() {
            self.calls(child, true, issues);
        }
    }

    fn call(
        &self,
        callee: DefId,
        name: &str,
        args: &[ExprId],
        value_position: bool,
        issues: &mut Vec<ValidationIssue>,
    ) {
        let program = self.program;
        if program.tests.contains(&callee) {
            let name = name.to_string();
            issues.push(ValidationError::TestCalled { name }.into());
        } else if !program.private.contains(&callee) && !Program::is_super_call(name) {
            let name = name.to_string();
            issues.push(ValidationError::EntrypointCalled { name }.into());
        }
        if program.statics.contains(&self.function) && !program.statics.contains(&callee) {
            let error = ValidationError::StaticCallsNonStatic {
                caller: self.function_name(),
                callee: name.to_string(),
            };
            issues.push(error.into());
        }
        if !value_position && program.declared_types.contains_key(&callee) {
            let name = name.to_string();
            issues.push(ValidationError::UnusedReturnValue { name }.into());
        }
        let Some((body, map)) = program.bodies.get(&callee) else {
            return;
        };
        if body.params.len() != args.len() {
            let error = ValidationError::ArgumentCount {
                name: name.to_string(),
                expected: body.params.len(),
                got: args.len(),
            };
            issues.push(error.into());
        }
        for (&parameter, &argument) in body.params.iter().zip(args) {
            let local = &body.locals[parameter];
            let (Some(written), Some(ty)) = (map.types.get(&parameter), local.ty.as_ref()) else {
                continue;
            };
            let expected = self.spelled(written, &program.ty(ty));
            let context = ValueContext::Argument {
                parameter: local.name.clone(),
                function: name.to_string(),
            };
            self.check_literal(&expected, argument, context, issues);
        }
    }

    /// The functions a call in this file can name, as the AST lists them: its own, then the
    /// static helpers of every contract it reaches, by the loader's names, sorted.
    fn callable_names(&self) -> Vec<String> {
        let program = self.program;
        let file = &program.files[self.file];
        let functions = |owner| program.children(owner, DefKind::Function);
        let own = file.contract.into_iter().flat_map(functions);
        let own = own.map(|f| program.defs[f].name.clone());
        let mut helpers = BTreeSet::new();
        for (local, &def) in &file.names {
            let kind = program.defs[def].kind;
            if matches!(kind, DefKind::Contract | DefKind::Library) && Some(def) != file.contract {
                let statics = functions(def).filter(|f| program.statics.contains(f));
                helpers.extend(statics.map(|f| format!("{local}.{}", program.defs[f].name)));
            }
        }
        own.chain(helpers).collect()
    }

    fn comparison_literals(&self, left: ExprId, right: ExprId, issues: &mut Vec<ValidationIssue>) {
        for (value, other) in [(left, right), (right, left)] {
            let literal = matches!(
                self.node(value),
                Expr::ArrayLiteral(_) | Expr::StructLiteral { .. }
            );
            let other = self.ty(other);
            let composite = matches!(other, ArkType::Array(..) | ArkType::Struct(_));
            if literal && composite && is_resolved(&other) {
                let function = self.function_name();
                let context = ValueContext::Comparison { function };
                self.check_literal(&TypeName::from(&other), value, context, issues);
            }
        }
    }
}

/// The functions of a file and what their bodies guarantee and unroll.
struct Flows<'a> {
    program: &'a Program,
    file: FileId,
    /// The file's contract when it is an instance, whose members the calls of the bodies it
    /// inherits reach.
    derived: Option<&'a Derived>,
    /// Whether each function enforces a requirement on every path.
    guarantees: HashMap<DefId, bool>,
    /// The first expression of each function that reads `tx.proof`, itself or in what it calls.
    proofs: HashMap<DefId, ExprId>,
    /// The longest chain of nested calls from each function, itself counted.
    depths: HashMap<DefId, usize>,
    /// How deep each function nests once its helpers are inlined, in `MAX_NESTING_COST`'s units.
    nesting: HashMap<DefId, usize>,
    /// The iterations each function unrolls along its deepest nest of loops.
    unrolled: HashMap<DefId, usize>,
    /// The expressions each function has once its loops unroll and its helpers inline.
    expanded: HashMap<DefId, usize>,
    /// The counters of the loops around the statement being expanded, constant once unrolled.
    counters: HashSet<LocalId>,
    /// The stack items each struct holds.
    sizes: HashMap<DefId, usize>,
}

impl<'a> Flows<'a> {
    /// The name the file calls `function` by, as the recursion cycle prints it; a helper that
    /// stays in its file by the name its file calls it.
    fn name(&self, function: DefId) -> String {
        let def = &self.program.defs[function];
        let inherited = self
            .derived
            .is_some_and(|i| self.program.inherits(i.contract, function));
        if def.file == self.file || inherited || self.program.file_scoped.contains(&function) {
            return def.name.clone();
        }
        let owner = self.program.files[def.file].contract;
        let names = &self.program.files[self.file].names;
        let owner = owner.and_then(|owner| names.iter().find(|(_, &d)| d == owner));
        let owner = owner.map(|(name, _)| name.as_str()).unwrap_or_default();
        format!("{owner}.{}", def.name)
    }

    fn body(&self, function: DefId) -> Option<(&'a Body, &'a [StmtId])> {
        let (body, _, statements) = self.program.function_body(function)?;
        Some((body, statements))
    }

    fn analyze(
        &mut self,
        function: DefId,
        visiting: &mut Vec<DefId>,
    ) -> Result<(), ValidationError> {
        if self.guarantees.contains_key(&function) {
            return Ok(());
        }
        if visiting.contains(&function) {
            visiting.push(function);
            let cycle = visiting.iter().map(|&f| self.name(f)).collect();
            return Err(ValidationError::RecursiveCall { cycle });
        }
        // Inlining and lowering recurse once per nested call.
        let too_deep = |depth: usize| depth > MAX_CALL_DEPTH;
        if too_deep(visiting.len()) {
            let function = self.name(visiting[0]);
            return Err(ValidationError::CallDepthLimit { function });
        }
        let Some((body, statements)) = self.body(function) else {
            return Ok(());
        };
        visiting.push(function);
        let mut depth = 1;
        for (id, expr) in body.exprs.iter() {
            let reads_proof = match expr {
                Expr::Call {
                    function: Res::Def(callee),
                    name,
                    ..
                } if self.program.defs[*callee].kind == DefKind::Function => {
                    let callee = self.program.dispatch(self.derived, *callee, name);
                    self.analyze(callee, visiting)?;
                    depth = depth.max(1 + self.depths.get(&callee).copied().unwrap_or(1));
                    // A body this file sees only declared is checked in each contract that keeps
                    // or replaces it.
                    let contract = self.program.files[self.file].contract;
                    self.proofs.contains_key(&callee)
                        && !contract.is_some_and(|c| self.program.declared_only(c, callee, name))
                }
                Expr::IntentInspect { .. } => true,
                _ => false,
            };
            if reads_proof {
                self.proofs.entry(function).or_insert(id);
            }
        }
        if too_deep(depth - 1) {
            let function = self.name(function);
            return Err(ValidationError::CallDepthLimit { function });
        }
        self.depths.insert(function, depth);
        let nesting = self.nesting(body, statements);
        if nesting > MAX_NESTING_COST {
            let function = self.name(visiting[0]);
            return Err(ValidationError::NestingLimit { function });
        }
        self.nesting.insert(function, nesting);
        let flow = self.block(body, statements, Paths::UNENFORCED);
        self.guarantees.insert(function, !flow.has_unenforced());
        visiting.pop();
        Ok(())
    }

    /// The deepest level of `statements`, each call as deep as its callee's body below it.
    fn nesting(&self, body: &Body, statements: &[StmtId]) -> usize {
        enum Node {
            Stmt(StmtId),
            Expr(ExprId),
        }
        let mut most = 0;
        let mut pending: Vec<(Node, usize)> =
            statements.iter().map(|&s| (Node::Stmt(s), 0)).collect();
        while let Some((node, depth)) = pending.pop() {
            most = most.max(depth);
            let (exprs, blocks): (Vec<ExprId>, Vec<&Vec<StmtId>>) = match node {
                Node::Expr(id) => {
                    let expr = &body.exprs[id];
                    let step = match expr {
                        Expr::Call { .. }
                        | Expr::Builtin { .. }
                        | Expr::ContractInstance { .. }
                        | Expr::ArrayLiteral(_)
                        | Expr::StructLiteral { .. }
                        | Expr::Tunnel { .. } => BRACKET_COST,
                        _ => 1,
                    };
                    if let Expr::Call {
                        function: Res::Def(callee),
                        name,
                        ..
                    } = expr
                    {
                        let callee = self.program.dispatch(self.derived, *callee, name);
                        // Lowering an inlined call takes about two levels' stack (2 MiB over
                        // ~1000 calls against 1.5 MiB over `MAX_NESTING_COST`), not a bracket's.
                        let inlined = self.nesting.get(&callee).copied().unwrap_or(0);
                        most = most.max(depth + 2 + inlined);
                    }
                    let children = expr.children().into_iter();
                    pending.extend(children.map(|child| (Node::Expr(child), depth + step)));
                    continue;
                }
                Node::Stmt(id) => match &body.stmts[id] {
                    Stmt::Call(e) | Stmt::Return(Some(e)) => (vec![*e], vec![]),
                    Stmt::Require { condition, .. } => (vec![*condition], vec![]),
                    Stmt::Let { value, .. } => (vec![*value], vec![]),
                    Stmt::Assign { target, value } => match target {
                        Target::ArrayIndex { index, .. } => (vec![*index, *value], vec![]),
                        Target::Access(access) => (vec![*access, *value], vec![]),
                        Target::Place(_) => (vec![*value], vec![]),
                    },
                    Stmt::If {
                        condition,
                        then,
                        otherwise,
                    } => (
                        vec![*condition],
                        [Some(then), otherwise.as_ref()]
                            .into_iter()
                            .flatten()
                            .collect(),
                    ),
                    Stmt::ForIn { iterable, body, .. } => (vec![*iterable], vec![body]),
                    Stmt::ForCount { count, body } => (vec![*count], vec![body]),
                    Stmt::ForRange {
                        start, end, body, ..
                    } => (vec![*start, *end], vec![body]),
                    Stmt::Declare { .. } | Stmt::Return(None) => (vec![], vec![]),
                },
            };
            pending.extend(exprs.into_iter().map(|e| (Node::Expr(e), depth)));
            for block in blocks {
                pending.extend(block.iter().map(|&s| (Node::Stmt(s), depth + BRACKET_COST)));
            }
        }
        most
    }

    fn enforces(&self, body: &Body, expr: ExprId) -> bool {
        // Conservatively count only the always-evaluated left operand, even for literal conditions.
        if let Expr::BinaryOp { left, op, .. } = &body.exprs[expr] {
            if op.class() == OperatorClass::Logical {
                return self.enforces(body, *left);
            }
        }
        // A body this file sees only declared may require anything, so it counts as one that
        // does; each contract implementing it is checked on the body.
        let call = match &body.exprs[expr] {
            Expr::Call {
                function: Res::Def(f),
                name,
                ..
            } => {
                let f = self.program.dispatch(self.derived, *f, name);
                let contract = self.program.files[self.file].contract;
                self.guarantees.get(&f) == Some(&true)
                    || contract.is_some_and(|c| self.program.declared_only(c, f, name))
            }
            _ => false,
        };
        call || body.exprs[expr]
            .children()
            .into_iter()
            .any(|child| self.enforces(body, child))
    }

    fn block(&self, body: &Body, statements: &[StmtId], incoming: Paths) -> Flow {
        let mut flow = Flow {
            fallthrough: incoming,
            returned: Paths::NONE,
        };
        for &statement in statements {
            if !flow.fallthrough.any() {
                break;
            }
            let exprs = body.statement_exprs(statement);
            if exprs.into_iter().any(|expr| self.enforces(body, expr)) {
                flow.fallthrough = Paths::ENFORCED;
            }
            match &body.stmts[statement] {
                Stmt::Require { .. } => flow.fallthrough = Paths::ENFORCED,
                Stmt::Return(_) => {
                    flow.returned = flow.returned.or(flow.fallthrough);
                    flow.fallthrough = Paths::NONE;
                }
                Stmt::If {
                    then, otherwise, ..
                } => {
                    let left = self.block(body, then, flow.fallthrough);
                    let otherwise = otherwise.as_deref().unwrap_or_default();
                    let right = self.block(body, otherwise, flow.fallthrough);
                    flow.fallthrough = left.fallthrough.or(right.fallthrough);
                    flow.returned = flow.returned.or(left.returned).or(right.returned);
                }
                // A loop that runs zero times is an error, so every loop executes at least once.
                Stmt::ForIn { body: inner, .. }
                | Stmt::ForCount { body: inner, .. }
                | Stmt::ForRange { body: inner, .. } => {
                    let inner = self.block(body, inner, flow.fallthrough);
                    flow.fallthrough = inner.fallthrough;
                    flow.returned = flow.returned.or(inner.returned);
                }
                Stmt::Declare { .. } | Stmt::Call(_) | Stmt::Let { .. } | Stmt::Assign { .. } => {}
            }
        }
        flow
    }

    /// The iterations `function` unrolls along its deepest nest of loops, counting the loops of
    /// the helpers it inlines. Recursion is rejected first, so the walk ends.
    fn unrolled_function(&mut self, function: DefId, issues: &mut Vec<ValidationIssue>) -> usize {
        if let Some(&iterations) = self.unrolled.get(&function) {
            return iterations;
        }
        let iterations = match Checker::of(self.program, self.derived, function) {
            Some((at, statements)) => self.unrolled_body(&at, statements, &HashMap::new(), issues),
            None => 1,
        };
        self.unrolled.insert(function, iterations);
        iterations
    }

    /// The iterations `statements` unroll along their deepest nest of loops, after reporting each
    /// loop that runs zero times or unrolls above the limit. `rereads` holds the iterations each
    /// use of a loop item unrolls when its iterable is read again at every use.
    fn unrolled_body(
        &mut self,
        at: &Checker,
        statements: &[StmtId],
        rereads: &HashMap<LocalId, usize>,
        issues: &mut Vec<ValidationIssue>,
    ) -> usize {
        let mut most = 1;
        for &statement in statements {
            for expr in at.body.statement_exprs(statement) {
                most = most.max(self.unrolled_calls(at, expr, rereads, issues));
            }
            most = most.max(match &at.body.stmts[statement] {
                Stmt::If {
                    then, otherwise, ..
                } => {
                    let then = self.unrolled_body(at, then, rereads, issues);
                    let otherwise = otherwise.as_deref().unwrap_or_default();
                    then.max(self.unrolled_body(at, otherwise, rereads, issues))
                }
                Stmt::ForIn { body, .. }
                | Stmt::ForCount { body, .. }
                | Stmt::ForRange { body, .. } => {
                    let mut rereads = rereads.clone();
                    // Lowering may read a path iterable, calls in its indexes included, at each
                    // use of the item instead of binding it once.
                    // LIMITATION: counted also where lowering binds it, because the body writes
                    // nothing the iterable reads; share lowering's choice if that rejects a real
                    // contract.
                    if let Stmt::ForIn {
                        value, iterable, ..
                    } = &at.body.stmts[statement]
                    {
                        if access_root(&at.body.exprs, *iterable).is_some() {
                            let calls = self.unrolled_calls(at, *iterable, &rereads, issues);
                            rereads.insert(*value, calls);
                        }
                    }
                    let inner = self.unrolled_body(at, body, &rereads, issues);
                    // An invalid count or range is reported with the loop's bindings.
                    let count = self.loop_count(at, statement).unwrap_or(1);
                    let total = count.saturating_mul(inner);
                    let span = at.map.stmts[&statement];
                    let at = |error| at.issue(error, span);
                    if count == 0 {
                        issues.push(at(ValidationError::LoopRunsZeroTimes));
                    } else if total > MAX_LOOP_ITERATIONS && inner <= MAX_LOOP_ITERATIONS {
                        // A nest already above the limit is reported at its own loop.
                        issues.push(at(ValidationError::LoopUnrollLimit { total }));
                    }
                    total
                }
                _ => 1,
            });
        }
        most
    }

    /// The iterations loop `statement` runs, when its count, range or iterable length is known.
    fn loop_count(&self, at: &Checker, statement: StmtId) -> Option<usize> {
        let value = |expr| at.constant(expr).ok()?.parse::<usize>().ok();
        match &at.body.stmts[statement] {
            Stmt::ForIn { iterable, .. } => match at.ty(*iterable) {
                ArkType::Array(_, len) => Some(len),
                _ => None,
            },
            Stmt::ForCount { count, .. } => value(*count),
            Stmt::ForRange { start, end, .. } => {
                let (start, end) = (value(*start)?, value(*end)?);
                (start <= end).then(|| end - start)
            }
            _ => None,
        }
    }

    /// The expressions `function` has once its loops unroll and its helpers inline. Recursion
    /// is rejected first, so the walk ends.
    fn expanded_function(&mut self, function: DefId) -> usize {
        if let Some(&total) = self.expanded.get(&function) {
            return total;
        }
        let counters = mem::take(&mut self.counters);
        let total = match Checker::of(self.program, self.derived, function) {
            Some((at, statements)) => self.expanded_body(&at, statements),
            None => 1,
        };
        self.counters = counters;
        self.expanded.insert(function, total);
        total
    }

    fn expanded_body(&mut self, at: &Checker, statements: &[StmtId]) -> usize {
        let mut total: usize = 0;
        for &statement in statements {
            let mut size: usize = 1;
            for expr in at.body.statement_exprs(statement) {
                size = size.saturating_add(self.expanded_expr(at, expr));
            }
            size = size.saturating_add(match &at.body.stmts[statement] {
                Stmt::Assign {
                    target: Target::ArrayIndex { array, index },
                    ..
                } => self.by_value(at, *index, || at.program.place_ty(locals(at), array)),
                Stmt::If {
                    then, otherwise, ..
                } => {
                    let otherwise = otherwise.as_deref().unwrap_or_default();
                    let then = self.expanded_body(at, then);
                    then.saturating_add(self.expanded_body(at, otherwise))
                }
                Stmt::ForIn { body, index, .. } | Stmt::ForRange { body, index, .. } => {
                    let count = self.loop_count(at, statement).unwrap_or(1);
                    let fresh = self.counters.insert(*index);
                    let size = count.saturating_mul(self.expanded_body(at, body));
                    if fresh {
                        self.counters.remove(index);
                    }
                    size
                }
                Stmt::ForCount { body, .. } => {
                    let count = self.loop_count(at, statement).unwrap_or(1);
                    count.saturating_mul(self.expanded_body(at, body))
                }
                _ => 0,
            });
            total = total.saturating_add(size);
        }
        total
    }

    fn expanded_expr(&mut self, at: &Checker, expr: ExprId) -> usize {
        let mut total: usize = match &at.body.exprs[expr] {
            Expr::Call {
                function: Res::Def(function),
                ..
            } if self.program.defs[*function].kind == DefKind::Function => {
                1 + self.expanded_function(*function)
            }
            Expr::ArrayIndex { array, index } => {
                1 + self.by_value(at, *index, || at.program.place_ty(locals(at), array))
            }
            Expr::IndexAccess { value, index } => {
                let types = &at.program.body_types[&at.function];
                let ty = || types.exprs.get(value).cloned().unwrap_or(Ty::Unknown);
                1 + self.by_value(at, *index, ty)
            }
            _ => 1,
        };
        for child in at.body.exprs[expr].children() {
            total = total.saturating_add(self.expanded_expr(at, child));
        }
        total
    }

    /// The stack items of the array `index` selects from or writes into, which lowering takes
    /// in full unless it knows the index.
    fn by_value(&mut self, at: &Checker, index: ExprId, array: impl FnOnce() -> Ty) -> usize {
        match self.known_index(at, index) {
            true => 0,
            false => witness_items(self.program, &array(), &mut self.sizes),
        }
    }

    /// Whether lowering knows `index`: a literal, a named constant, an unrolled loop's counter, or
    /// a sum, difference or product of them. It may still not when the arithmetic overflows.
    fn known_index(&self, at: &Checker, index: ExprId) -> bool {
        match &at.body.exprs[index] {
            Expr::Literal(_) => true,
            Expr::Path(place) if place.segments.is_empty() => match place.res {
                Res::Local(local) => self.counters.contains(&local),
                Res::Def(def) => self.program.defs[def].kind == DefKind::Constant,
                _ => false,
            },
            Expr::BinaryOp { left, op, right } => {
                matches!(
                    op,
                    BinaryOperator::Add | BinaryOperator::Sub | BinaryOperator::Mul
                ) && self.known_index(at, *left)
                    && self.known_index(at, *right)
            }
            _ => false,
        }
    }

    fn unrolled_calls(
        &mut self,
        at: &Checker,
        expr: ExprId,
        rereads: &HashMap<LocalId, usize>,
        issues: &mut Vec<ValidationIssue>,
    ) -> usize {
        let mut most = 1;
        match &at.body.exprs[expr] {
            Expr::Call {
                function: Res::Def(function),
                name,
                ..
            } if self.program.defs[*function].kind == DefKind::Function => {
                let function = self.program.dispatch(self.derived, *function, name);
                most = self.unrolled_function(function, issues);
            }
            Expr::Path(place) | Expr::ArrayIndex { array: place, .. } => {
                if let Res::Local(local) = place.res {
                    most = rereads.get(&local).copied().unwrap_or(1);
                }
            }
            _ => {}
        }
        for child in at.body.exprs[expr].children() {
            most = most.max(self.unrolled_calls(at, child, rereads, issues));
        }
        most
    }
}

/// Which paths reach a point: some without an enforced requirement, some with one.
#[derive(Clone, Copy)]
struct Paths {
    unenforced: bool,
    enforced: bool,
}

impl Paths {
    const NONE: Paths = Paths {
        unenforced: false,
        enforced: false,
    };
    const UNENFORCED: Paths = Paths {
        unenforced: true,
        enforced: false,
    };
    const ENFORCED: Paths = Paths {
        unenforced: false,
        enforced: true,
    };

    fn any(self) -> bool {
        self.unenforced || self.enforced
    }

    fn or(self, other: Paths) -> Paths {
        Paths {
            unenforced: self.unenforced || other.unenforced,
            enforced: self.enforced || other.enforced,
        }
    }
}

struct Flow {
    fallthrough: Paths,
    returned: Paths,
}

impl Flow {
    fn has_unenforced(&self) -> bool {
        self.fallthrough.unenforced || self.returned.unenforced
    }
}
