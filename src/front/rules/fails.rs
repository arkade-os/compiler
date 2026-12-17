//! Each test's `@fails`: once, naming by its message a `require` the test may run. Compiling the
//! test checks that its script holds exactly one statement with that message.

use std::collections::{HashMap, HashSet};

use super::{ValidationError, ValidationIssue};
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
        if !requires(program, test, owner, message) {
            let message = message.clone();
            let error = ValidationError::FailsTarget { message };
            issues.push(error.at(attributes[0].span));
        }
    }
}

/// Whether a `require` with `message` is among the statements `function` has in `contract`,
/// directly or through the functions it calls as lowering dispatches them, whether or not
/// control reaches it.
fn requires(program: &Program, function: DefId, contract: DefId, message: &str) -> bool {
    let mut seen = HashSet::new();
    let mut next = vec![(function, contract)];
    while let Some((function, contract)) = next.pop() {
        let Some((body, _)) = program.bodies.get(&function) else {
            continue;
        };
        if !seen.insert((function, contract)) {
            continue;
        }
        let named =
            |node: &Stmt| matches!(node, Stmt::Require { message: Some(m), .. } if m == message);
        if body.stmts.iter().any(|(_, node)| named(node)) {
            return true;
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
    false
}
