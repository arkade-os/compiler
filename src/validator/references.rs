//! The parameters a function body reads, through the private helpers it calls.

use std::collections::HashSet;

use crate::models::{
    child_exprs, AssignmentTarget, ExprKind, Expression, Function, LocatedStatement, Statement,
};

// Parameters are retained whole; pruning individual composite fields needs a sparse stack layout.
pub(crate) fn referenced_parameters<'a>(
    statements: &'a [LocatedStatement],
    functions: &'a [Function],
) -> HashSet<&'a str> {
    let mut names = HashSet::new();
    collect_statements(statements, &mut names, functions, &mut HashSet::new());
    names
}

fn collect_expression<'a>(
    expression: &'a Expression,
    names: &mut HashSet<&'a str>,
    functions: &'a [Function],
    visited: &mut HashSet<&'a str>,
) {
    match &expression.kind {
        ExprKind::Call { name, .. } if visited.insert(name) => {
            // Static helpers cannot capture constructor state and are validated independently.
            if let Some(function) = functions
                .iter()
                .find(|f| f.is_private && !f.is_static && f.name == *name)
            {
                collect_statements(&function.statements, names, functions, visited);
            }
        }
        ExprKind::Name(path) | ExprKind::ArrayIndex { array: path, .. } => {
            names.insert(&path.root);
        }
        _ => {}
    }
    for child in child_exprs(expression) {
        collect_expression(child, names, functions, visited);
    }
}

fn collect_statements<'a>(
    statements: &'a [LocatedStatement],
    names: &mut HashSet<&'a str>,
    functions: &'a [Function],
    visited: &mut HashSet<&'a str>,
) {
    for statement in statements {
        match &statement.statement {
            Statement::Call(expression)
            | Statement::Return(Some(expression))
            | Statement::Require(expression) => {
                collect_expression(expression, names, functions, visited);
            }
            Statement::Return(None) | Statement::Declaration { .. } => {}
            Statement::LetBinding { value, .. } => {
                collect_expression(value, names, functions, visited)
            }
            Statement::VarAssign { target, value } => {
                if let AssignmentTarget::ArrayIndex { index, .. }
                | AssignmentTarget::Access(index) = target
                {
                    collect_expression(index, names, functions, visited);
                }
                collect_expression(value, names, functions, visited);
            }
            Statement::IfElse {
                condition,
                then_body,
                else_body,
            } => {
                collect_expression(condition, names, functions, visited);
                collect_statements(then_body, names, functions, visited);
                if let Some(body) = else_body {
                    collect_statements(body, names, functions, visited);
                }
            }
            Statement::ForIn { iterable, body, .. } => {
                collect_expression(iterable, names, functions, visited);
                collect_statements(body, names, functions, visited);
            }
            Statement::ForCount { count, body } => {
                collect_expression(count, names, functions, visited);
                collect_statements(body, names, functions, visited);
            }
            Statement::ForRange {
                start, end, body, ..
            } => {
                collect_expression(start, names, functions, visited);
                collect_expression(end, names, functions, visited);
                collect_statements(body, names, functions, visited);
            }
        }
    }
}
