//! Warns where a signature check's result is used as a value that can be false: the VM fails
//! the spend on a non-empty invalid signature, so such a check is false only for an empty one.

use super::walk::{Visitor, Walk};
use super::{Finding, FindingKind};
use crate::hir::body::{Expr, ExprId, Stmt, StmtId};
use crate::hir::{FileId, Program};
use crate::operators::{BinaryOperator, UnaryOperator};
use crate::validator::body::{checkers, Checker};

pub(super) fn check(program: &Program, file: FileId, findings: &mut Vec<Finding>) {
    for (at, statements) in checkers(program, file) {
        let mut results = Results {
            root: false,
            branches: Vec::new(),
            findings: Vec::new(),
        };
        Walk::default().statements(&at, statements, &mut results);
        findings.append(&mut results.findings);
    }
}

/// `branches` holds, per open expression, whether its children decide something, as an `if`
/// condition, a `||` operand, a negation or a comparison does, rather than having to hold.
struct Results {
    root: bool,
    branches: Vec<bool>,
    findings: Vec<Finding>,
}

impl Visitor for Results {
    fn statement(&mut self, at: &Checker, statement: StmtId) {
        self.root = matches!(at.body.stmts[statement], Stmt::If { .. });
    }

    fn expression(&mut self, at: &Checker, expr: ExprId) {
        let branches = self.branches.last().copied().unwrap_or(self.root);
        let children = match at.node(expr) {
            Expr::Builtin { builtin, .. }
                if branches
                    && matches!(
                        builtin.name,
                        "checkSig" | "checkSigFromStack" | "checkMultisig"
                    ) =>
            {
                let kind = FindingKind::SignatureMayFail {
                    check: builtin.name,
                };
                self.findings.push(Finding::new(at.span(expr), kind));
                false
            }
            Expr::BinaryOp {
                op: BinaryOperator::And,
                ..
            } => branches,
            Expr::BinaryOp { op, .. } => *op == BinaryOperator::Or || op.compares(),
            Expr::Unary {
                op: UnaryOperator::Not,
                ..
            } => true,
            _ => false,
        };
        self.branches.push(children);
    }

    fn leave_expression(&mut self, _at: &Checker, _expr: ExprId) {
        self.branches.pop();
    }
}
