//! Each test's `@fails`: once, naming by its message the one `require` the test expects to fail.

use std::collections::{HashMap, HashSet};

use super::{ValidationError, ValidationIssue};
use crate::diagnostics::Span;
use crate::front::program::body::{Expr, Res, Stmt};
use crate::front::program::{DefId, DefKind, Derived, FileId, Program};
use crate::front::syntax::ast::AttributeArg;

pub(super) fn check(program: &Program, file: FileId, issues: &mut Vec<ValidationIssue>) {
    let Some(owner) = program.files[file].contract else {
        return;
    };
    for test in program.children(owner, DefKind::Function) {
        let Some(attributes) = program.fails.get(&test) else {
            continue;
        };
        if let Some(repeated) = attributes.get(1) {
            issues.push(ValidationError::FailsRepeated.at(repeated.span));
            continue;
        }
        // A malformed `@fails` is reported with the other attributes.
        let [AttributeArg::Text(message, _)] = &attributes[0].args[..] else {
            continue;
        };
        let found = requires(program, test, owner, message).len();
        if found != 1 {
            let message = message.clone();
            let error = ValidationError::FailsTarget { message, found };
            issues.push(error.at(attributes[0].span));
        }
    }
}

/// Each `require` with `message` that `function` runs in `contract`, directly or through the
/// functions it calls as lowering dispatches them, by its file and statement span.
fn requires(
    program: &Program,
    function: DefId,
    contract: DefId,
    message: &str,
) -> HashSet<(FileId, Span)> {
    let mut found = HashSet::new();
    let mut seen = HashSet::new();
    let mut next = vec![(function, contract)];
    while let Some((function, contract)) = next.pop() {
        let Some((body, map)) = program.bodies.get(&function) else {
            continue;
        };
        if !seen.insert((function, contract)) {
            continue;
        }
        let file = program.defs[function].file;
        for (statement, node) in body.stmts.iter() {
            if matches!(node, Stmt::Require { message: Some(m), .. } if m == message) {
                found.insert((file, map.stmts[&statement]));
            }
        }
        let view = Derived {
            contract,
            bindings: HashMap::new(),
        };
        for (_, expr) in body.exprs.iter() {
            if let Expr::Call {
                function: Res::Def(callee),
                name,
                ..
            } = expr
            {
                let callee = program.dispatch(Some(&view), *callee, name);
                let owner = program.owner(callee);
                let contract = match program.extends(contract, owner) {
                    true => contract,
                    false => owner,
                };
                next.push((callee, contract));
            }
        }
    }
    found
}
