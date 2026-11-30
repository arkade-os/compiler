//! Builtin operand values known only along a path: through a local, a helper's argument or
//! return value, or a loop's index. Each builtin's value checks apply to them as to a literal
//! operand, whatever their width. Statically dead branches and operands are skipped, as code
//! generation drops them.

use super::*;
use crate::diagnostics::Span;
use crate::models::{child_exprs_mut, Function};
use std::collections::BTreeMap;

/// The literal value of each local or parameter path known at a point, such as `x`, `k[1]` or
/// `p.amount`.
type Known = BTreeMap<String, String>;

/// Report each builtin operand value that a function's paths make known and that its checks
/// reject.
pub(super) fn check_values(contract: &Contract, issues: &mut Vec<ValidationIssue>) {
    let mut values = Values {
        contract,
        returns: HashMap::new(),
        at: None,
        errors: Vec::new(),
    };
    for function in contract
        .functions
        .iter()
        .filter(|f| !f.is_imported() && f.has_body)
    {
        values.call(function, Known::new());
    }
    let mut seen = HashSet::new();
    for (message, span) in values.errors {
        if seen.insert((message.clone(), span)) {
            issues.push(ValidationIssue::error(message).at(span));
        }
    }
}

struct Values<'a> {
    contract: &'a Contract,
    /// The value each helper returns, when known, for each set of known parameter values it was
    /// walked with.
    returns: HashMap<(String, Known), Option<String>>,
    /// The outermost call into an imported helper, whose spans index another file.
    at: Option<Span>,
    errors: Vec<(String, Span)>,
}

impl Values<'_> {
    /// Walk `function` with its parameters' `known` values, once for each set of them, and
    /// return the value it returns when every path returns the same known one.
    fn call(&mut self, function: &Function, mut known: Known) -> Option<String> {
        let key = (function.name.clone(), known.clone());
        if let Some(value) = self.returns.get(&key) {
            return value.clone();
        }
        let mut returns = Vec::new();
        self.statements(&function.statements, &mut known, &mut returns);
        let value = match returns.split_first() {
            Some((first, rest)) if rest.iter().all(|value| value == first) => first.clone(),
            _ => None,
        };
        self.returns.insert(key, value.clone());
        value
    }

    /// The value the call to helper `name` returns, after walking it with its arguments.
    fn call_site(
        &mut self,
        name: &str,
        args: &[Expression],
        span: Span,
        known: &Known,
    ) -> Option<String> {
        let contract = self.contract;
        let helper = contract.functions.iter().find(|f| f.name == name)?;
        let mut parameters = Known::new();
        for (parameter, arg) in helper.parameters.iter().zip(args) {
            parameters.extend(self.bind(&parameter.name, arg, known));
        }
        let outer = self.at;
        if helper.is_imported() {
            self.at.get_or_insert(span);
        }
        let value = self.call(helper, parameters);
        self.at = outer;
        value
    }

    /// Walk `statements`, collecting what each `return` returns, and tell whether every path
    /// through them returns.
    fn statements(
        &mut self,
        statements: &[LocatedStatement],
        known: &mut Known,
        returns: &mut Vec<Option<String>>,
    ) -> bool {
        statements
            .iter()
            .any(|statement| self.statement(statement, known, returns))
    }

    fn statement(
        &mut self,
        located: &LocatedStatement,
        known: &mut Known,
        returns: &mut Vec<Option<String>>,
    ) -> bool {
        use crate::models::AssignmentTarget::{Access, ArrayIndex, Binding};
        let statement = &located.statement;
        for expression in statement.expressions() {
            self.expression(expression, known);
        }
        match statement {
            Statement::Return(value) => {
                if let Some(value) = value {
                    returns.push(self.value(value, known));
                }
                return true;
            }
            Statement::LetBinding { name, value, .. } => {
                let bound = self.bind(name, value, known);
                forget(known, name);
                known.extend(bound);
            }
            Statement::Declaration { name, .. } => forget(known, name),
            Statement::VarAssign { target, value } => {
                let path = match target {
                    Binding(path) => Some(path.key()),
                    ArrayIndex { array, index } => self
                        .value(index, known)
                        .map(|index| format!("{array}[{index}]")),
                    Access(_) => None,
                };
                let root = match target {
                    Binding(path) | ArrayIndex { array: path, .. } => path.root.clone(),
                    Access(access) => access.binding_path().map_or_else(String::new, |p| p.root),
                };
                let bound = path.map(|path| self.bind(&path, value, known));
                // An element at an unknown index, or an access, may be any of the binding's.
                forget(known, &root);
                known.extend(bound.into_iter().flatten());
            }
            Statement::IfElse {
                condition,
                then_body,
                else_body,
            } => {
                let else_body = else_body.as_deref().unwrap_or_default();
                return match self.value(condition, known).as_deref() {
                    Some("true") => self.statements(then_body, known, returns),
                    Some("false") => self.statements(else_body, known, returns),
                    _ => {
                        let mut other = known.clone();
                        let then = self.statements(then_body, known, returns);
                        let otherwise = self.statements(else_body, &mut other, returns);
                        known.retain(|path, value| other.get(path) == Some(value));
                        then && otherwise
                    }
                };
            }
            Statement::ForCount { count, body } => {
                let count = self
                    .value(count, known)
                    .and_then(|c| c.parse::<usize>().ok());
                for _ in 0..count.unwrap_or(1) {
                    if self.statements(body, known, returns) {
                        return true;
                    }
                }
            }
            Statement::ForRange {
                index_var,
                start,
                end,
                body,
            } => {
                let bound = |value: Option<String>| value.and_then(|v| v.parse::<usize>().ok());
                let (start, end) = (self.value(start, known), self.value(end, known));
                let indexes: Vec<_> = match (bound(start), bound(end)) {
                    (Some(start), Some(end)) => (start..end).map(Some).collect(),
                    _ => vec![None],
                };
                for index in indexes {
                    forget(known, index_var);
                    known.extend(index.map(|index| (index_var.clone(), index.to_string())));
                    if self.statements(body, known, returns) {
                        return true;
                    }
                }
            }
            Statement::ForIn {
                index_var,
                value_var,
                iterable,
                body,
            } => {
                let length = match &iterable.ty {
                    ArkType::Array(_, length) => *length,
                    _ => 1,
                };
                for index in 0..length {
                    let element = match &iterable.kind {
                        ExprKind::ArrayLiteral(elements) => elements.get(index).cloned(),
                        ExprKind::Name(path) => {
                            Some(iterable.with_kind(ExprKind::Name(path.clone().index(index))))
                        }
                        _ => None,
                    };
                    let bound = match element {
                        Some(element) => self.bind(value_var, &element, known),
                        None => Vec::new(),
                    };
                    forget(known, value_var);
                    forget(known, index_var);
                    known.insert(index_var.clone(), index.to_string());
                    known.extend(bound);
                    if self.statements(body, known, returns) {
                        return true;
                    }
                }
            }
            Statement::Call(_) | Statement::Require(_) => {}
        }
        false
    }

    /// Check the builtins `expression` evaluates on a live path, with the operand values known.
    fn expression(&mut self, expression: &Expression, known: &Known) {
        if let ExprKind::BinaryOp { left, op, right } = &expression.kind {
            if matches!(op, BinaryOperator::And | BinaryOperator::Or) {
                self.expression(left, known);
                // The right operand never runs when the left one decides.
                let decisive = (*op == BinaryOperator::Or).to_string();
                if self.value(left, known) != Some(decisive) {
                    self.expression(right, known);
                }
                return;
            }
        }
        for child in child_exprs(expression) {
            self.expression(child, known);
        }
        if let ExprKind::Call { name, args, .. } = &expression.kind {
            self.call_site(name, args, expression.span, known);
        }
        if operands::operands(expression).is_some() {
            let mut checked = expression.clone();
            for operand in child_exprs_mut(&mut checked) {
                if let Some(value) = self.value(operand, known) {
                    operand.kind = ExprKind::Literal(value);
                }
            }
            for (message, span) in value_errors(&checked) {
                self.errors.push((message, self.at.unwrap_or(span)));
            }
        }
    }

    /// The literal value of `expression` when `known` determines it.
    fn value(&mut self, expression: &Expression, known: &Known) -> Option<String> {
        match &expression.kind {
            ExprKind::Literal(value) => Some(value.clone()),
            ExprKind::Name(path) => known.get(&path.key()).cloned(),
            ExprKind::ArrayIndex { array, index } => {
                let index = self.value(index, known)?;
                known.get(&format!("{array}[{index}]")).cloned()
            }
            ExprKind::IndexAccess { .. } | ExprKind::FieldAccess { .. } => {
                known.get(&expression.static_path()?.key()).cloned()
            }
            ExprKind::Call { name, args, .. } => self.call_site(name, args, expression.span, known),
            ExprKind::BinaryOp { left, op, .. }
                if matches!(op, BinaryOperator::And | BinaryOperator::Or)
                    && self.value(left, known) == Some((*op == BinaryOperator::Or).to_string()) =>
            {
                self.value(left, known)
            }
            ExprKind::Unary { .. } | ExprKind::BinaryOp { .. } => {
                let mut folded = expression.clone();
                for operand in child_exprs_mut(&mut folded) {
                    operand.kind = ExprKind::Literal(self.value(operand, known)?);
                }
                crate::compiler::constants::evaluate(&folded, &mut |path| Err(path.key())).ok()
            }
            _ => None,
        }
    }

    /// The known values `value` gives the path `path`, element by element and field by field.
    fn bind(&mut self, path: &str, value: &Expression, known: &Known) -> Vec<(String, String)> {
        match &value.kind {
            ExprKind::ArrayLiteral(elements) => (elements.iter().enumerate())
                .flat_map(|(i, element)| self.bind(&format!("{path}[{i}]"), element, known))
                .collect(),
            ExprKind::StructLiteral { fields, .. } => (fields.iter())
                .flat_map(|(field, value)| self.bind(&format!("{path}.{field}"), value, known))
                .collect(),
            ExprKind::Name(source) if known.keys().any(|k| within(k, &source.key())) => {
                let source = source.key();
                (known.iter())
                    .filter(|(k, _)| within(k, &source))
                    .map(|(k, v)| (format!("{path}{}", &k[source.len()..]), v.clone()))
                    .collect()
            }
            _ => self
                .value(value, known)
                .map(|v| (path.to_string(), v))
                .into_iter()
                .collect(),
        }
    }
}

/// Whether `key` is `path` or one of its elements or fields.
fn within(key: &str, path: &str) -> bool {
    key.strip_prefix(path)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['[', '.']))
}

/// Forget what is known of `path` and its elements and fields.
fn forget(known: &mut Known, path: &str) {
    known.retain(|key, _| !within(key, path));
}
