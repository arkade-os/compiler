//! Constant folding: evaluates `const` declarations and replaces every reference to one with a
//! literal. Runs before validation, so no later stage sees a constant name.

use std::collections::HashMap;
use std::result;

use crate::compiler::error::CompileError;
use crate::diagnostics::Span;
use crate::language::constants::{binary, kind, short_circuit, unary, ConstantError};
use crate::language::constants::{binary_kind, fits, unary_kind};
use crate::models::{
    self, ArraySize, AssignmentTarget, Constant, Contract, ExprKind, Expression, LocatedStatement,
    Path, Statement, TypeName, RESERVED_NAMES, RESERVED_PLACEHOLDERS,
};

type Result<T, E = ConstantError> = result::Result<T, E>;

impl ConstantError {
    pub(crate) fn unknown(path: &Path) -> Self {
        ConstantError::UnknownConstant { name: path.key() }
    }
}

/// A resolver for expressions that may name no constant.
pub(crate) fn no_names(path: &Path) -> Result<String> {
    Err(ConstantError::unknown(path))
}

/// Fold every constant reference in `contract`'s types and function bodies into its value.
pub(crate) fn fold(contract: &mut Contract) -> Result<(), CompileError> {
    let values = collect(contract)?;
    for parameter in contract
        .parameters
        .iter_mut()
        .chain(contract.structs.iter_mut().flat_map(|s| &mut s.fields))
    {
        fold_type(&mut parameter.param_type, &values).map_err(at(parameter.span))?;
    }
    for function in contract.functions.iter_mut().filter(|f| !f.is_imported()) {
        for parameter in &mut function.parameters {
            fold_type(&mut parameter.param_type, &values).map_err(at(parameter.span))?;
        }
        if let Some(return_type) = &mut function.return_type {
            fold_type(return_type, &values).map_err(at(function.span))?;
        }
        fold_statements(&mut function.statements, &values)?;
    }
    for tapscript in &mut contract.tapscripts {
        for input in &mut tapscript.inputs {
            fold_type(&mut input.param_type, &values).map_err(at(input.span))?;
        }
    }
    Ok(())
}

fn at(span: Span) -> impl Fn(ConstantError) -> CompileError {
    move |error| CompileError::from(error).at(span)
}

/// An imported constant (a dotted name) is declared in another file, so its errors carry no span.
fn at_constant(constant: &Constant) -> impl Fn(ConstantError) -> CompileError + '_ {
    move |error| match constant.name.contains('.') {
        true => CompileError::from(error),
        false => CompileError::from(error).at(constant.span),
    }
}

fn collect(contract: &Contract) -> Result<HashMap<String, String>, CompileError> {
    let mut declarations = HashMap::new();
    for constant in &contract.constants {
        let Constant {
            name, const_type, ..
        } = constant;
        let error = at_constant(constant);
        let name = name.clone();
        if matches!(name.as_str(), "true" | "false")
            || RESERVED_NAMES.contains(&name.as_str())
            || RESERVED_PLACEHOLDERS.contains(&name.as_str())
        {
            return Err(error(ConstantError::ReservedName { name }));
        }
        if declarations.contains_key(&name) {
            return Err(error(ConstantError::Duplicate { name }));
        }
        if contract.parameters.iter().any(|p| p.name == name) {
            return Err(error(ConstantError::CollidesWithParameter { name }));
        }
        if contract.functions.iter().any(|f| f.name == name)
            || contract.tapscripts.iter().any(|t| t.name == name)
        {
            return Err(error(ConstantError::CollidesWithFunction { name }));
        }
        if !matches!(
            const_type.name(),
            Some("int" | "bool" | "bytes" | "bytes20" | "bytes32" | "pubkey")
        ) {
            return Err(error(ConstantError::UnsupportedType { name }));
        }
        declarations.insert(name, constant);
    }
    for constant in contract.constants.iter().filter(|c| !c.name.contains('.')) {
        declarations.insert(format!("{}.{}", contract.name, constant.name), constant);
    }
    let mut values = HashMap::new();
    for constant in &contract.constants {
        resolve_value(&constant.name, &declarations, &mut values, &mut Vec::new())
            .map_err(at_constant(constant))?;
    }
    for constant in contract.constants.iter().filter(|c| !c.name.contains('.')) {
        values.insert(
            format!("{}.{}", contract.name, constant.name),
            values[&constant.name].clone(),
        );
    }
    Ok(values)
}

/// Threshold parsing and import exports need evaluated declarations.
pub(crate) fn resolve(contract: &mut Contract) -> Result<(), CompileError> {
    let values = collect(contract)?;
    for constant in &mut contract.constants {
        constant.value.kind = ExprKind::Literal(values[&constant.name].clone());
    }
    Ok(())
}

fn resolve_value(
    name: &str,
    declarations: &HashMap<String, &Constant>,
    values: &mut HashMap<String, String>,
    active: &mut Vec<String>,
) -> Result<String> {
    let constant = declarations
        .get(name)
        .ok_or_else(|| ConstantError::UnknownConstant {
            name: name.to_string(),
        })?;
    let name = &constant.name;
    if let Some(value) = values.get(name) {
        return Ok(value.clone());
    }
    if active.contains(name) {
        return Err(ConstantError::Cyclic { name: name.clone() });
    }
    // Recursive evaluation is bounded; use an iterative traversal for deeper expressions.
    if active.len() >= 128 {
        return Err(ConstantError::TooDeep);
    }
    active.push(name.clone());
    // A nested failure already names the constant it came from; keep that one name.
    let mut resolve = |path: &Path| resolve_value(&path.key(), declarations, values, active);
    let value = validate_expression(&constant.value, &mut resolve)
        .and_then(|_| evaluate(&constant.value, &mut resolve))
        .map_err(|error| match error {
            ConstantError::InConstant { .. } | ConstantError::InvalidLiteral { .. } => error,
            _ => ConstantError::InConstant {
                name: name.clone(),
                error: Box::new(error),
            },
        })?;
    active.pop();
    if !fits(constant.const_type.name(), &value) {
        return Err(ConstantError::InvalidLiteral {
            name: name.clone(),
            ty: constant.const_type.clone(),
        });
    }
    values.insert(name.clone(), value.clone());
    Ok(value)
}

/// Type-checks the operands `evaluate` short-circuits past, without evaluating arithmetic.
fn validate_expression(
    expression: &Expression,
    resolve: &mut impl FnMut(&Path) -> Result<String>,
) -> Result<&'static str> {
    match &expression.kind {
        ExprKind::Literal(text) => Ok(kind(text)),
        ExprKind::Name(path) => Ok(kind(&resolve(path)?)),
        ExprKind::Unary { op, value } => unary_kind(*op, validate_expression(value, resolve)?),
        ExprKind::BinaryOp { left, op, right } => {
            let left = validate_expression(left, resolve)?;
            binary_kind(left, *op, validate_expression(right, resolve)?)
        }
        _ => Err(ConstantError::NotConstantExpression),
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

fn fold_type(declared_type: &mut TypeName, values: &HashMap<String, String>) -> Result<()> {
    let TypeName::Array(element, size) = declared_type else {
        return Ok(());
    };
    let length = match size {
        ArraySize::Fixed(length) => Some(*length),
        ArraySize::Const(name) => values
            .get(name.as_str())
            .and_then(|value| value.parse().ok()),
    };
    *size = ArraySize::Fixed(length.filter(|length| *length > 0).ok_or_else(|| {
        let written = match size {
            ArraySize::Fixed(length) => length.to_string(),
            ArraySize::Const(name) => name.clone(),
        };
        ConstantError::ArraySizeNotPositive { written }
    })?);
    fold_type(element, values)
}

fn fold_statements(
    statements: &mut [LocatedStatement],
    values: &HashMap<String, String>,
) -> Result<(), CompileError> {
    for statement in statements {
        let at = at(statement.span);
        match &mut statement.statement {
            Statement::Call(expression)
            | Statement::Return(Some(expression))
            | Statement::Require(expression) => fold_expression(expression, values),
            Statement::Declaration { declared_type, .. } => {
                fold_type(declared_type, values).map_err(at)?
            }
            Statement::LetBinding {
                declared_type,
                value,
                ..
            } => {
                if let Some(declared_type) = declared_type {
                    fold_type(declared_type, values).map_err(at)?;
                }
                fold_expression(value, values);
            }
            Statement::VarAssign { target, value } => {
                if let AssignmentTarget::ArrayIndex { index, .. }
                | AssignmentTarget::Access(index) = target
                {
                    fold_expression(index, values);
                }
                fold_expression(value, values);
            }
            Statement::IfElse {
                condition,
                then_body,
                else_body,
            } => {
                fold_expression(condition, values);
                fold_statements(then_body, values)?;
                if let Some(body) = else_body {
                    fold_statements(body, values)?;
                }
            }
            Statement::ForIn { iterable, body, .. } => {
                fold_expression(iterable, values);
                fold_statements(body, values)?;
            }
            Statement::ForCount { count, body } => {
                fold_count(count, values);
                fold_statements(body, values)?;
            }
            Statement::ForRange {
                start, end, body, ..
            } => {
                fold_count(start, values);
                fold_count(end, values);
                fold_statements(body, values)?;
            }
            Statement::Return(None) => {}
        }
    }
    Ok(())
}

fn fold_count(count: &mut Expression, values: &HashMap<String, String>) {
    fold_expression(count, values);
    if let Ok(value) = evaluate(count, &mut no_names) {
        count.kind = ExprKind::Literal(value);
    }
}

fn fold_expression(expression: &mut Expression, values: &HashMap<String, String>) {
    if let ExprKind::Name(path) = &expression.kind {
        if let Some(value) = values.get(&path.key()) {
            expression.kind = ExprKind::Literal(value.clone());
            return;
        }
        if let Some((constant, "length")) = path.split_last() {
            if let Some(value) = values.get(&constant.key()) {
                let value = Box::new(expression.with_kind(ExprKind::Literal(value.clone())));
                let field = "length".to_string();
                expression.kind = ExprKind::FieldAccess { value, field };
                return;
            }
        }
    }
    if let ExprKind::Tunnel { policy, .. } = &mut expression.kind {
        for value in policy.iter_mut() {
            if let Ok(literal) = evaluate(value, &mut |path| {
                values
                    .get(&path.key())
                    .cloned()
                    .ok_or_else(|| ConstantError::unknown(path))
            }) {
                value.kind = ExprKind::Literal(literal);
            }
        }
    }
    for child in models::child_exprs_mut(expression) {
        fold_expression(child, values);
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
