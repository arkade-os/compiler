//! Constant evaluation over the AST, for the stages that still read it.

use std::result;

use crate::front::syntax::ast::{Constant, ExprKind, Expression, Path};
use crate::language::constants::{fold_binary, fold_unary, short_circuit, ConstantError};

type Result<T, E = ConstantError> = result::Result<T, E>;

impl ConstantError {
    pub(crate) fn unknown(path: &Path) -> Self {
        ConstantError::UnknownConstant { name: path.key() }
    }
}

pub(crate) fn evaluate(
    expression: &Expression,
    resolve: &mut impl FnMut(&Path) -> Result<String>,
) -> Result<String> {
    match &expression.kind {
        ExprKind::Literal(text) => Ok(text.clone()),
        ExprKind::Name(path) => resolve(path),
        ExprKind::Unary { op, value } => fold_unary(*op, evaluate(value, resolve)?),
        ExprKind::BinaryOp { left, op, right } => {
            let left = evaluate(left, resolve)?;
            match short_circuit(&left, *op) {
                Some(value) => value,
                None => fold_binary(left, *op, evaluate(right, resolve)?),
            }
        }
        _ => Err(ConstantError::NotConstantExpression),
    }
}

/// The literal value of the constant `path` names among `constants`.
pub(crate) fn constant_value(path: &Path, constants: &[Constant]) -> Option<String> {
    let key = path.key();
    match constants
        .iter()
        .find(|c| c.name == key)
        .map(|c| &c.value.kind)
    {
        Some(ExprKind::Literal(value)) => Some(value.clone()),
        _ => None,
    }
}
