//! Lints on single expressions, in every function and helper, and on tapscript multisig keys.

use super::walk::{Visitor, Walk};
use super::{Finding, FindingKind};
use crate::front::program::body::{Expr, ExprId, Res};
use crate::front::program::{DefKind, FileId, Program};
use crate::front::rules::body::{checkers, Checker};
use crate::front::syntax::ast::OPERATOR;
use crate::front::tapscript::{CheckedLeaf, Pushed};
use crate::language::builtins::BuiltinId;
use crate::language::operators::BinaryOperator;
use crate::language::types::ArkType;
use crate::language::types::TypeName;

pub(super) fn check(
    (program, file): (&Program, FileId),
    leaves: &[CheckedLeaf],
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
    for leaf in leaves {
        let pushed = leaf.script().keys();
        let repeated = (1..pushed.len()).find(|&at| pushed[..at].contains(&pushed[at]));
        let Some(at) = repeated else {
            continue;
        };
        // The key as the compiled contract pushes it, with its own parameter names.
        let key = match &pushed[at] {
            Pushed::Literal(key) => key.clone(),
            Pushed::Constructor(name) => format!("'{name}'"),
            Pushed::TweakedConstructor { base, func } => format!("tweak({base}, {func})"),
            Pushed::TweakedOperator(func) => format!("tweak({OPERATOR}, {func})"),
            Pushed::Operator(_) => format!("'{OPERATOR}'"),
        };
        let kind = FindingKind::DuplicateMultisigKey { key };
        findings.push(Finding::at_tapscript((program, file), leaf.tapscript, kind));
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
                } else if matches!(op, BinaryOperator::Eq | BinaryOperator::Ne) {
                    if let Some(kind) = hash_comparison(at, *left, *right) {
                        self.findings.push(Finding::new(span, kind));
                    }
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

/// What comparing `left` with `right` reports when either is a hash: of the same function, the
/// data could be compared instead; of one data, a hash never practically matches the data or
/// another function's hash of it.
fn hash_comparison(at: &Checker, left: ExprId, right: ExprId) -> Option<FindingKind> {
    let hashed = |expr: ExprId| match at.node(expr) {
        Expr::Builtin { builtin, args }
            if args.len() == 1
                && matches!(
                    builtin.id,
                    BuiltinId::Sha1
                        | BuiltinId::Sha256
                        | BuiltinId::Hash256
                        | BuiltinId::Hash160
                        | BuiltinId::Ripemd160
                ) =>
        {
            Some((builtin.id, builtin.name, args[0]))
        }
        _ => None,
    };
    let impossible = |hash, other| FindingKind::ImpossibleHashEquality { hash, other };
    match (hashed(left), hashed(right)) {
        (Some((l, hash, _)), Some((r, ..))) if l == r => {
            Some(FindingKind::HashedComparison { hash })
        }
        (Some((_, l, a)), Some((_, r, b))) => same(at, a, b).then(|| impossible(l, Some(r))),
        (Some((_, hash, data)), None) => same(at, data, right).then(|| impossible(hash, None)),
        (None, Some((_, hash, data))) => same(at, data, left).then(|| impossible(hash, None)),
        (None, None) => None,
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
