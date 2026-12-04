//! Lints on single expressions, in every function and helper, and on tapscript multisig keys.

use super::walk::{Visitor, Walk};
use super::{Finding, FindingKind};
use crate::models::{Contract, ExprKind, Expression, Function, HashFn, KeyExpr, TapItem, TypeName};
use crate::operators::BinaryOperator;
use crate::types::ArkType;

pub(super) fn check(contract: &Contract, findings: &mut Vec<Finding>) {
    for function in contract.functions.iter().filter(|f| !f.is_imported()) {
        let mut lints = Expressions {
            contract,
            function,
            findings: &mut *findings,
        };
        Walk::default().statements(&function.statements, &mut lints);
    }
    for tapscript in &contract.tapscripts {
        for item in &tapscript.items {
            let TapItem::Sig { keys, .. } = item else {
                continue;
            };
            let repeated = keys
                .iter()
                .enumerate()
                .find_map(|(at, key)| keys[..at].contains(key).then_some(key));
            if let Some(key) = repeated {
                let key = match key {
                    KeyExpr::Ident(name) => format!("'{name}'"),
                    KeyExpr::Literal(key) => key.clone(),
                    KeyExpr::Tweak { base, func } => format!("tweak({base}, {func})"),
                };
                findings.push(Finding::new(
                    tapscript.span,
                    FindingKind::DuplicateMultisigKey { key },
                ));
            }
        }
    }
}

struct Expressions<'f, 'c> {
    contract: &'c Contract,
    function: &'c Function,
    findings: &'f mut Vec<Finding>,
}

impl<'a> Visitor<'a> for Expressions<'_, '_> {
    fn expression(&mut self, expression: &'a Expression) {
        match &expression.kind {
            ExprKind::BinaryOp { left, op, right } => {
                if (op.compares() || matches!(op, BinaryOperator::And | BinaryOperator::Or))
                    && same(left, right)
                {
                    self.findings
                        .push(Finding::new(expression.span, FindingKind::SelfComparison));
                }
                // `(a / b) * b` rounds down to a multiple of b on purpose.
                let divides = |side: &Expression, scale: &Expression| {
                    matches!(&side.kind, ExprKind::BinaryOp {
                        op: BinaryOperator::Div,
                        right: divisor,
                        ..
                    } if divisor.source_text().contains("<expr>")
                        || divisor.source_text() != scale.source_text())
                };
                if *op == BinaryOperator::Mul && (divides(left, right) || divides(right, left)) {
                    self.findings.push(Finding::new(
                        expression.span,
                        FindingKind::DivideBeforeMultiply,
                    ));
                }
            }
            ExprKind::Builtin { builtin, args }
                if builtin.name.starts_with("sha256") || HashFn::parse(builtin.name).is_some() =>
            {
                for data in args {
                    let mut parts = Vec::new();
                    concatenated(data, &mut parts);
                    let variable: Vec<String> = parts
                        .into_iter()
                        .filter(|part| self.variable_length(part))
                        .map(Expression::source_text)
                        .collect();
                    if variable.len() >= 2 {
                        self.findings.push(Finding::new(
                            data.span,
                            FindingKind::AmbiguousHashConcat {
                                hash: builtin.name,
                                parts: variable,
                            },
                        ));
                    }
                }
            }
            ExprKind::Builtin { builtin, args } if builtin.name == "checkMultisig" => {
                if let Some(ExprKind::ArrayLiteral(keys)) = args.first().map(|keys| &keys.kind) {
                    let repeated = keys.iter().enumerate().find_map(|(at, key)| {
                        keys[..at].iter().any(|k| same(k, key)).then_some(key)
                    });
                    if let Some(key) = repeated {
                        let key = format!("'{}'", key.source_text());
                        self.findings.push(Finding::new(
                            expression.span,
                            FindingKind::DuplicateMultisigKey { key },
                        ));
                    }
                }
            }
            _ => {}
        }
    }
}

impl Expressions<'_, '_> {
    /// A `bytes`, `pubkey` or `signature` parameter of the contract or the function, whose
    /// length the witness or the instantiation chooses.
    fn variable_length(&self, expression: &Expression) -> bool {
        match &expression.kind {
            ExprKind::Name(path) if path.segments.is_empty() => self
                .contract
                .parameters
                .iter()
                .chain(&self.function.parameters)
                .any(|p| {
                    p.name == path.root
                        && matches!(&p.param_type, TypeName::Named(name)
                            if matches!(name.as_str(), "bytes" | "pubkey" | "signature"))
                }),
            _ => false,
        }
    }
}

/// Two operands that are the same name or access, so the result never depends on them.
fn same(left: &Expression, right: &Expression) -> bool {
    let text = left.source_text();
    !matches!(left.kind, ExprKind::Literal(_))
        && !text.contains("<expr>")
        && text == right.source_text()
}

/// The operands of a chain of `+` on bytes, in order.
fn concatenated<'a>(expression: &'a Expression, parts: &mut Vec<&'a Expression>) {
    match &expression.kind {
        ExprKind::BinaryOp {
            left,
            op: BinaryOperator::Add,
            right,
        } if expression.ty != ArkType::Int => {
            concatenated(left, parts);
            concatenated(right, parts);
        }
        _ => parts.push(expression),
    }
}
