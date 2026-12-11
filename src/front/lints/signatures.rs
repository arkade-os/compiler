//! Warns where a signature check's result is used as a value that can be false: the VM fails
//! the spend on a non-empty invalid signature, so such a check is false only for an empty one.

use std::collections::HashMap;

use super::walk::{Visitor, Walk};
use super::{Finding, FindingKind};
use crate::diagnostics::Span;
use crate::front::program::body::{Expr, ExprId, LocalId, Res, Stmt, StmtId, Target};
use crate::front::program::{FileId, Program};
use crate::front::rules::body::{checkers, Checker};
use crate::language::builtins::BuiltinId;
use crate::language::operators::{BinaryOperator, UnaryOperator};

pub(super) fn check(program: &Program, file: FileId, findings: &mut Vec<Finding>) {
    for (at, statements) in checkers(program, file) {
        let mut results = Results {
            root: false,
            branches: Vec::new(),
            bound: HashMap::new(),
            binding: None,
            findings: Vec::new(),
        };
        Walk::default().statements(&at, statements, &mut results);
        super::assign_file(&mut results.findings, &at);
        findings.append(&mut results.findings);
    }
}

/// `branches` holds, per open expression, whether its children decide something, as an `if`
/// condition, a `||` operand, a negation or a comparison does, rather than having to hold.
/// `bound` maps a variable holding a signature check to that check, reported where it decides.
/// `binding` is the variable the walked `let` or assignment sets, and its value.
struct Results {
    root: bool,
    branches: Vec<bool>,
    bound: HashMap<LocalId, (Span, &'static str)>,
    binding: Option<(LocalId, ExprId)>,
    findings: Vec<Finding>,
}

impl Visitor for Results {
    fn statement(&mut self, at: &Checker, statement: StmtId) {
        self.root = matches!(at.body.stmts[statement], Stmt::If { .. });
        match &at.body.stmts[statement] {
            Stmt::Let { local, value, .. } => self.binding = Some((*local, *value)),
            Stmt::Assign {
                target: Target::Place(place),
                value,
            } => match place.res {
                Res::Local(local) if place.segments.is_empty() => {
                    self.binding = Some((local, *value))
                }
                _ => {}
            },
            _ => {}
        }
    }

    fn expression(&mut self, at: &Checker, expr: ExprId) {
        let branches = self.branches.last().copied().unwrap_or(self.root);
        let children = match at.node(expr) {
            Expr::Builtin { builtin, .. } if branches && signature_check(at, expr).is_some() => {
                self.report(at.span(expr), builtin.name);
                false
            }
            Expr::Path(place) if branches && place.segments.is_empty() => {
                if let Res::Local(local) = place.res {
                    if let Some((span, check)) = self.bound.remove(&local) {
                        self.report(span, check);
                    }
                }
                false
            }
            Expr::BinaryOp {
                op: BinaryOperator::And,
                ..
            } => branches,
            Expr::BinaryOp { op, .. } => *op == BinaryOperator::Or || op.is_comparison(),
            Expr::Unary {
                op: UnaryOperator::Not,
                ..
            } => true,
            _ => false,
        };
        self.branches.push(children);
    }

    fn leave_expression(&mut self, at: &Checker, _expr: ExprId) {
        self.branches.pop();
        // A variable takes its value only after the value, which can read the old one.
        if self.branches.is_empty() {
            if let Some((local, value)) = self.binding.take() {
                match signature_check(at, value) {
                    Some(check) => self.bound.insert(local, (at.span(value), check)),
                    None => self.bound.remove(&local),
                };
            }
        }
    }
}

impl Results {
    fn report(&mut self, span: Span, check: &'static str) {
        self.findings
            .push(Finding::new(span, FindingKind::SignatureMayFail { check }));
    }
}

fn signature_check(at: &Checker, expr: ExprId) -> Option<&'static str> {
    match at.node(expr) {
        Expr::Builtin { builtin, .. }
            if matches!(
                builtin.id,
                BuiltinId::CheckSig | BuiltinId::CheckSigFromStack | BuiltinId::CheckMultisig
            ) =>
        {
            Some(builtin.name)
        }
        _ => None,
    }
}
