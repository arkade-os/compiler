//! Lints on single expressions, in every function and helper, and on tapscript multisig keys.

use super::walk::{Visitor, Walk};
use super::{Finding, FindingKind};
use crate::front::program::body::{Expr, ExprId, Res};
use crate::front::program::{DefKind, FileId, Program};
use crate::front::rules::body::{checkers, Checker};
use crate::front::syntax::ast::{Contract, KeyExpr, TapItem};
use crate::language::builtins::BuiltinId;
use crate::language::operators::BinaryOperator;
use crate::language::types::ArkType;
use crate::language::types::TypeName;

pub(super) fn check(
    contract: &Contract,
    (program, file): (&Program, FileId),
    findings: &mut Vec<Finding>,
) {
    for (at, statements) in checkers(program, file) {
        let first = findings.len();
        let mut lints = Expressions {
            findings: &mut *findings,
        };
        Walk::default().statements(&at, statements, &mut lints);
        super::assign_file(&mut findings[first..], &at);
    }
    // TODO(ir): reads the leaf syntax code generation builds leaves from.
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
                findings.push(Finding::at_tapscript(
                    tapscript,
                    FindingKind::DuplicateMultisigKey { key },
                ));
            }
        }
    }
}

struct Expressions<'f> {
    findings: &'f mut Vec<Finding>,
}

impl Visitor for Expressions<'_> {
    fn expression(&mut self, at: &Checker, expr: ExprId) {
        let span = at.span(expr);
        match at.node(expr) {
            Expr::BinaryOp { left, op, right } => {
                if (op.is_comparison() || matches!(op, BinaryOperator::And | BinaryOperator::Or))
                    && same(at, *left, *right)
                {
                    self.findings
                        .push(Finding::new(span, FindingKind::SelfComparison));
                }
                // `(a / b) * b` rounds down to a multiple of b on purpose.
                let divides = |side: ExprId, scale: ExprId| {
                    matches!(at.node(side), Expr::BinaryOp {
                        op: BinaryOperator::Div,
                        right: divisor,
                        ..
                    } if !at.same(*divisor, scale))
                };
                if *op == BinaryOperator::Mul && (divides(*left, *right) || divides(*right, *left))
                {
                    self.findings
                        .push(Finding::new(span, FindingKind::DivideBeforeMultiply));
                }
            }
            Expr::Builtin { builtin, args }
                if matches!(
                    builtin.id,
                    BuiltinId::Sha1
                        | BuiltinId::Sha256
                        | BuiltinId::Sha256Initialize
                        | BuiltinId::Sha256Update
                        | BuiltinId::Sha256Finalize
                        | BuiltinId::Hash256
                        | BuiltinId::Hash160
                        | BuiltinId::Ripemd160
                        | BuiltinId::Digest
                ) =>
            {
                for &data in args {
                    let mut parts = Vec::new();
                    concatenated(at, data, &mut parts);
                    let variable: Vec<String> = parts
                        .into_iter()
                        .filter(|&part| variable_length(at, part))
                        .map(|part| at.text(part))
                        .collect();
                    if variable.len() >= 2 {
                        let kind = FindingKind::AmbiguousHashConcat {
                            hash: builtin.name,
                            parts: variable,
                        };
                        self.findings.push(Finding::new(at.span(data), kind));
                    }
                }
            }
            Expr::Builtin { builtin, args } if builtin.id == BuiltinId::CheckMultisig => {
                if let Some(Expr::ArrayLiteral(keys)) = args.first().map(|&keys| at.node(keys)) {
                    let repeated = keys.iter().enumerate().find_map(|(i, &key)| {
                        keys[..i].iter().any(|&k| same(at, k, key)).then_some(key)
                    });
                    if let Some(key) = repeated {
                        let key = format!("'{}'", at.text(key));
                        self.findings.push(Finding::new(
                            span,
                            FindingKind::DuplicateMultisigKey { key },
                        ));
                    }
                }
            }
            _ => {}
        }
    }
}

/// A `bytes`, `pubkey` or `signature` parameter of the contract or the function, whose
/// length the witness or the instantiation chooses, and not one an instance binds to a value;
/// one it binds to its own parameter has that one's type.
fn variable_length(at: &Checker, expr: ExprId) -> bool {
    let Expr::Path(place) = at.node(expr) else {
        return false;
    };
    let variable = |ty: Option<&TypeName>| {
        matches!(ty, Some(TypeName::Named(name))
            if matches!(name.as_str(), "bytes" | "pubkey" | "signature"))
    };
    place.segments.is_empty()
        && !at.folds_to_literal(expr)
        && match place.res {
            Res::Def(def) => {
                at.program.defs[def].kind == DefKind::Parameter
                    && variable(at.program.written_types.get(&at.bound_def(def)))
            }
            Res::Local(local) => {
                at.body.params.contains(&local) && variable(at.map.types.get(&local))
            }
            Res::Operator(_) | Res::Err => false,
        }
}

/// Two operands that are the same name or access, so the result never depends on them.
fn same(at: &Checker, left: ExprId, right: ExprId) -> bool {
    !at.folds_to_literal(left) && at.same(left, right)
}

/// The operands of a chain of `+` on bytes, in order.
fn concatenated(at: &Checker, expr: ExprId, parts: &mut Vec<ExprId>) {
    match at.node(expr) {
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Add,
            right,
        } if at.ty(expr) != ArkType::Int => {
            concatenated(at, *left, parts);
            concatenated(at, *right, parts);
        }
        _ => parts.push(expr),
    }
}
