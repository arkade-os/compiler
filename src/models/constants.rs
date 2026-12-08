//! Constant evaluation over the AST, for the stages that still read it.

use std::collections::HashMap;
use std::result;

use super::{Constant, ExprKind, Expression, Path};
use crate::language::constants::{binary, short_circuit, unary, ConstantError};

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
        ExprKind::Unary { op, value } => unary(*op, evaluate(value, resolve)?),
        ExprKind::BinaryOp { left, op, right } => {
            let left = evaluate(left, resolve)?;
            match short_circuit(&left, *op) {
                Some(value) => value,
                None => binary(left, *op, evaluate(right, resolve)?),
            }
        }
        _ => Err(ConstantError::NotConstantExpression),
    }
}

/// The value of the constant `path` names among `constants`, evaluating its initializer and the
/// constants that reads, or `None` when it does not evaluate.
// TODO(ir): for `requireRenewal`'s window, which the parser checks until lowering expands it.
pub(crate) fn value_of(path: &Path, constants: &[Constant]) -> Option<String> {
    type Known = HashMap<String, String>;
    fn value(key: &str, constants: &[Constant], depth: usize, known: &mut Known) -> Result<String> {
        if let Some(value) = known.get(key) {
            return Ok(value.clone());
        }
        let constant = constants.iter().find(|c| c.name == key);
        let constant = constant.ok_or_else(|| ConstantError::UnknownConstant {
            name: key.to_string(),
        })?;
        if depth >= 128 {
            return Err(ConstantError::TooDeep);
        }
        let value = evaluate(&constant.value, &mut |path| {
            value(&path.key(), constants, depth + 1, known)
        })?;
        known.insert(key.to_string(), value.clone());
        Ok(value)
    }
    value(&path.key(), constants, 0, &mut HashMap::new()).ok()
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
