//! Warns where a signature check's result is used as a value that can be false: the VM fails
//! the spend on a non-empty invalid signature, so such a check is false only for an empty one.

use std::collections::HashMap;

use super::walk::{Visitor, Walk};
use super::{Finding, FindingKind};
use crate::diagnostics::Span;
use crate::models::{Contract, ExprKind, Expression, LocatedStatement, Statement};
use crate::operators::{BinaryOperator, UnaryOperator};

pub(super) fn check(contract: &Contract, findings: &mut Vec<Finding>) {
    for function in contract.functions.iter().filter(|f| !f.is_imported()) {
        let mut results = Results {
            root: false,
            branches: Vec::new(),
            bound: HashMap::new(),
            findings: Vec::new(),
        };
        Walk::default().statements(&function.statements, &mut results);
        findings.append(&mut results.findings);
    }
}

/// `branches` holds, per open expression, whether its children decide something, as an `if`
/// condition, a `||` operand, a negation or a comparison does, rather than having to hold.
/// `bound` maps a `let` bound to a signature check to that check, reported where it decides.
struct Results<'a> {
    root: bool,
    branches: Vec<bool>,
    bound: HashMap<&'a str, (Span, &'static str)>,
    findings: Vec<Finding>,
}

impl<'a> Visitor<'a> for Results<'a> {
    fn statement(&mut self, statement: &'a LocatedStatement) {
        self.root = matches!(statement.statement, Statement::IfElse { .. });
        if let Statement::LetBinding { name, value, .. } = &statement.statement {
            if let Some(check) = signature_check(value) {
                self.bound.insert(name, (value.span, check));
            }
        }
    }

    fn expression(&mut self, expression: &'a Expression) {
        let branches = self.branches.last().copied().unwrap_or(self.root);
        let children = match &expression.kind {
            ExprKind::Builtin { builtin, .. }
                if branches && signature_check(expression).is_some() =>
            {
                self.report(expression.span, builtin.name);
                false
            }
            ExprKind::Name(path) if branches && path.segments.is_empty() => {
                if let Some((span, check)) = self.bound.remove(path.root.as_str()) {
                    self.report(span, check);
                }
                false
            }
            ExprKind::BinaryOp {
                op: BinaryOperator::And,
                ..
            } => branches,
            ExprKind::BinaryOp { op, .. } => *op == BinaryOperator::Or || op.compares(),
            ExprKind::Unary {
                op: UnaryOperator::Not,
                ..
            } => true,
            _ => false,
        };
        self.branches.push(children);
    }

    fn leave_expression(&mut self, _expression: &'a Expression) {
        self.branches.pop();
    }
}

impl Results<'_> {
    fn report(&mut self, span: Span, check: &'static str) {
        self.findings
            .push(Finding::new(span, FindingKind::SignatureMayFail { check }));
    }
}

fn signature_check(expression: &Expression) -> Option<&'static str> {
    match &expression.kind {
        ExprKind::Builtin { builtin, .. }
            if matches!(
                builtin.name,
                "checkSig" | "checkSigFromStack" | "checkMultisig"
            ) =>
        {
            Some(builtin.name)
        }
        _ => None,
    }
}
