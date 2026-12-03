//! Rejects bindings that shadow a constructor parameter, a constant, or a binding live in an
//! enclosing scope, and assignments to constructor parameters or constants.

use std::collections::HashSet;

use super::error::Declared;
use super::{locate, validate_source_identifier, ValidationError, ValidationIssue};
use crate::hir::body::{Body, BodySourceMap, Expr, ExprId, LocalId, Root, Stmt, StmtId, Target};
use crate::hir::{consts, DefKind, FileId, Program};
use crate::models::Path;

pub(super) fn check(program: &Program, file: FileId, issues: &mut Vec<ValidationIssue>) {
    let Some(owner) = program.files[file].contract else {
        return;
    };
    let names = |kind| {
        program
            .children(owner, kind)
            .map(|def| program.defs[def].name.as_str())
    };
    let parameters: HashSet<&str> = names(DefKind::Parameter).collect();
    let constants: HashSet<&str> = names(DefKind::Constant).collect();

    for tapscript in program.children(owner, DefKind::Tapscript) {
        let Some((body, map)) = program.tapscripts.get(&tapscript) else {
            continue;
        };
        for &local in &body.inputs {
            let input = body.locals[local].name.clone();
            let tapscript = program.defs[tapscript].name.clone();
            let span = map.locals[&local];
            if parameters.contains(input.as_str()) {
                let (input, tapscript) = (input.clone(), tapscript.clone());
                issues.push(ValidationError::InputShadowsParameter { input, tapscript }.at(span));
            }
            if constants.contains(input.as_str()) {
                issues.push(ValidationError::InputShadowsConstant { input, tapscript }.at(span));
            }
        }
    }

    for function in program.children(owner, DefKind::Function) {
        let Some((body, map)) = program.bodies.get(&function) else {
            continue;
        };
        let first = issues.len();
        let walk = Walk {
            program,
            body,
            map,
            function: &program.defs[function].name,
            parameters: &parameters,
            constants: &constants,
        };
        let mut seed: HashSet<String> = parameters
            .iter()
            .chain(&constants)
            .map(|s| s.to_string())
            .collect();
        for &parameter in &body.params {
            let name = &body.locals[parameter].name;
            let (parameter, function) = (name.clone(), walk.function.clone());
            if parameters.contains(name.as_str()) {
                let (parameter, function) = (parameter.clone(), function.clone());
                issues.push(
                    ValidationError::ParameterShadowsParameter {
                        parameter,
                        function,
                    }
                    .into(),
                );
            }
            if constants.contains(name.as_str()) {
                issues.push(
                    ValidationError::ParameterShadowsConstant {
                        parameter,
                        function,
                    }
                    .into(),
                );
            }
            seed.insert(name.clone());
        }
        if let Root::Statements(statements) = &body.root {
            walk.scope(statements, &mut vec![seed], issues);
            walk.assignments(statements, issues);
        }
        locate(&mut issues[first..], program.defs[function].span);
    }
}

struct Walk<'a> {
    program: &'a Program,
    body: &'a Body,
    map: &'a BodySourceMap,
    function: &'a String,
    parameters: &'a HashSet<&'a str>,
    constants: &'a HashSet<&'a str>,
}

impl Walk<'_> {
    fn name(&self, local: LocalId) -> &String {
        &self.body.locals[local].name
    }

    fn assignments(&self, statements: &[StmtId], issues: &mut Vec<ValidationIssue>) {
        for &statement in statements {
            let first = issues.len();
            match &self.body.stmts[statement] {
                Stmt::Assign { target, .. } => {
                    let name = match target {
                        Target::Access(value) => self.access(*value).unwrap_or(Path::new("")),
                        Target::Place(place) => place.written.clone(),
                        Target::ArrayIndex { array, .. } => array.written.clone(),
                    };
                    let root = name.root.as_str();
                    let function = self.function.clone();
                    if self.parameters.contains(root) {
                        let (name, function) = (name.clone(), function.clone());
                        issues.push(
                            ValidationError::ConstructorParameterAssigned { name, function }.into(),
                        );
                    }
                    if self.constants.contains(root) {
                        issues.push(ValidationError::ConstantAssigned { name, function }.into());
                    }
                }
                Stmt::If {
                    then, otherwise, ..
                } => {
                    self.assignments(then, issues);
                    self.assignments(otherwise.as_deref().unwrap_or_default(), issues);
                }
                Stmt::ForIn { body, .. }
                | Stmt::ForCount { body, .. }
                | Stmt::ForRange { body, .. } => self.assignments(body, issues),
                Stmt::Declare { .. }
                | Stmt::Let { .. }
                | Stmt::Require { .. }
                | Stmt::Call(_)
                | Stmt::Return(_) => {}
            }
            locate(&mut issues[first..], self.map.stmts[&statement]);
        }
    }

    /// The path an assignment through `expr` writes, element zero standing for a runtime index.
    fn access(&self, expr: ExprId) -> Option<Path> {
        let index = |index: ExprId| {
            let value = consts::evaluate_expr(self.program, self.body, index).ok();
            value.and_then(|value| value.parse().ok()).unwrap_or(0)
        };
        match &self.body.exprs[expr] {
            Expr::Path(place) => Some(place.written.clone()),
            Expr::ArrayIndex { array, index: at } => Some(array.written.clone().index(index(*at))),
            Expr::IndexAccess { value, index: at } => Some(self.access(*value)?.index(index(*at))),
            Expr::FieldAccess { value, field } => Some(self.access(*value)?.field(field)),
            _ => None,
        }
    }

    /// Each block is its own frame, so bindings in sibling blocks do not conflict.
    fn scope(
        &self,
        statements: &[StmtId],
        stack: &mut Vec<HashSet<String>>,
        issues: &mut Vec<ValidationIssue>,
    ) {
        let in_scope =
            |stack: &[HashSet<String>], name: &str| stack.iter().any(|frame| frame.contains(name));
        let function = || self.function.clone();
        for &statement in statements {
            let first = issues.len();
            match &self.body.stmts[statement] {
                Stmt::Declare { local, .. } | Stmt::Let { local, .. } => {
                    let name = self.name(*local);
                    let context = Declared::FunctionBinding {
                        function: function(),
                    };
                    validate_source_identifier(name, context, issues);
                    if in_scope(stack, name) {
                        let name = name.clone();
                        issues.push(
                            ValidationError::ShadowsBinding {
                                name,
                                function: function(),
                            }
                            .into(),
                        );
                    } else {
                        stack
                            .last_mut()
                            .expect("non-empty scope stack")
                            .insert(name.clone());
                    }
                }
                Stmt::ForIn {
                    index, value, body, ..
                } => {
                    let (index, value) = (self.name(*index), self.name(*value));
                    for name in [index, value] {
                        let context = Declared::LoopVariable {
                            function: function(),
                        };
                        validate_source_identifier(name, context, issues);
                    }
                    if index == value {
                        let name = index.clone();
                        issues.push(
                            ValidationError::SameLoopVariables {
                                function: function(),
                                name,
                            }
                            .into(),
                        );
                    }
                    for name in [index, value] {
                        if in_scope(stack, name) {
                            let name = name.clone();
                            issues.push(
                                ValidationError::LoopVariableShadows {
                                    name,
                                    function: function(),
                                }
                                .into(),
                            );
                        }
                    }
                    stack.push(HashSet::from([index.clone(), value.clone()]));
                    self.scope(body, stack, issues);
                    stack.pop();
                }
                Stmt::ForRange { index, body, .. } => {
                    let name = self.name(*index);
                    let context = Declared::LoopVariable {
                        function: function(),
                    };
                    validate_source_identifier(name, context, issues);
                    if in_scope(stack, name) {
                        let name = name.clone();
                        issues.push(
                            ValidationError::LoopVariableShadows {
                                name,
                                function: function(),
                            }
                            .into(),
                        );
                    }
                    stack.push(HashSet::from([name.clone()]));
                    self.scope(body, stack, issues);
                    stack.pop();
                }
                Stmt::ForCount { body, .. } => {
                    stack.push(HashSet::new());
                    self.scope(body, stack, issues);
                    stack.pop();
                }
                Stmt::If {
                    then, otherwise, ..
                } => {
                    stack.push(HashSet::new());
                    self.scope(then, stack, issues);
                    stack.pop();
                    if let Some(otherwise) = otherwise {
                        stack.push(HashSet::new());
                        self.scope(otherwise, stack, issues);
                        stack.pop();
                    }
                }
                Stmt::Assign { .. } | Stmt::Require { .. } | Stmt::Call(_) | Stmt::Return(_) => {}
            }
            locate(&mut issues[first..], self.map.stmts[&statement]);
        }
    }
}
