//! The names a function body or tapscript reads, leaving out reads of statements without
//! effect, and the locals nothing reads.

use std::collections::HashSet;

use crate::front::constants;
use crate::front::program::body::{
    access_root, Body, Expr, ExprId, Key, Stmt, StmtId, TapBody, TapCheck, Target,
};
use crate::front::program::Program;

/// The names `statements` read, and the locals nothing reads (calling a helper or not). Reads of
/// a statement without effect are left out: a local or assignment nothing later reads that calls
/// no helper (a helper's requirements still run), or an `if` or loop whose arms or body have none.
pub(crate) fn live_reads<'a>(
    program: &Program,
    body: &'a Body,
    statements: &[StmtId],
) -> (HashSet<&'a str>, Vec<StmtId>) {
    let (mut live, mut dead) = (HashSet::new(), Vec::new());
    collect(program, body, statements, &mut live, &mut dead);
    (live, dead)
}

/// Add the names `statements` read to `live`, which holds the names read after them, and the
/// locals nothing reads to `dead`. Returns whether any statement has an effect.
fn collect<'a>(
    program: &Program,
    body: &'a Body,
    statements: &[StmtId],
    live: &mut HashSet<&'a str>,
    dead: &mut Vec<StmtId>,
) -> bool {
    let mut effect = false;
    for &statement in statements.iter().rev() {
        let exprs = body.statement_exprs(statement);
        let calls = exprs.iter().any(|&expr| calls_helper(body, expr));
        match &body.stmts[statement] {
            Stmt::Declare { local, .. } | Stmt::Let { local, .. } => {
                if !live.remove(body.locals[*local].name.as_str()) {
                    dead.push(statement);
                    if !calls {
                        continue;
                    }
                }
            }
            Stmt::Assign { target, .. } => {
                let root = match target {
                    Target::Place(place) | Target::ArrayIndex { array: place, .. } => {
                        Some(place.written.root.as_str())
                    }
                    Target::Access(value) => {
                        access_root(&body.exprs, *value).map(|place| place.written.root.as_str())
                    }
                };
                if root.is_some_and(|root| !live.contains(root)) && !calls {
                    continue;
                }
            }
            Stmt::If { .. } => {
                let [then, otherwise] = body.blocks(statement)[..] else {
                    unreachable!("an `if` has two arms");
                };
                let mut other = live.clone();
                let then = collect(program, body, then, live, dead);
                let otherwise = collect(program, body, otherwise, &mut other, dead);
                live.extend(other);
                if !then && !otherwise && !calls {
                    continue;
                }
            }
            // An iteration reads what the one before it assigned, so the body is walked until no
            // new name turns up, and only the last walk tells which locals are dead.
            // LIMITATION: re-walking multiplies with nesting depth; summarize each body once if
            // loops ever nest deeply.
            Stmt::ForIn { body: inner, .. }
            | Stmt::ForCount { body: inner, .. }
            | Stmt::ForRange { body: inner, .. } => {
                let acts = loop {
                    let (mut next, mut pass) = (live.clone(), Vec::new());
                    let acts = collect(program, body, inner, &mut next, &mut pass);
                    if next.is_subset(live) {
                        dead.extend(pass);
                        break acts;
                    }
                    live.extend(next);
                };
                match &body.stmts[statement] {
                    Stmt::ForIn { index, value, .. } => {
                        live.remove(body.locals[*index].name.as_str());
                        live.remove(body.locals[*value].name.as_str());
                    }
                    Stmt::ForRange { index, .. } => {
                        live.remove(body.locals[*index].name.as_str());
                    }
                    _ => {}
                }
                if !acts && !calls {
                    continue;
                }
            }
            _ => {}
        }
        effect = true;
        for expr in exprs {
            reads(program, body, expr, live);
        }
    }
    effect
}

fn calls_helper(body: &Body, expr: ExprId) -> bool {
    matches!(body.exprs[expr], Expr::Call { .. })
        || body.exprs[expr]
            .children()
            .into_iter()
            .any(|child| calls_helper(body, child))
}

fn reads<'a>(program: &Program, body: &'a Body, expr: ExprId, names: &mut HashSet<&'a str>) {
    if let Expr::Path(place) | Expr::ArrayIndex { array: place, .. } = &body.exprs[expr] {
        names.insert(&place.written.root);
    }
    for child in constants::evaluated_operands(program, body, expr) {
        reads(program, body, child, names);
    }
}

/// The bindings a tapscript's checks read: `guardians` for `guardians[0]`, `policy` for
/// `policy.owner`, and `i` for `keys[i]`.
pub(crate) fn tapscript_reads(body: &TapBody) -> HashSet<&str> {
    let (mut used, mut exprs) = (HashSet::new(), Vec::new());
    for require in &body.requires {
        match &require.check {
            TapCheck::Hash { preimage, hash, .. } => exprs.extend([*preimage, *hash]),
            TapCheck::Timelock { value, .. } => exprs.push(*value),
            TapCheck::Sig { keys, sigs } => {
                for key in keys {
                    match key {
                        Key::Expr(expr) => exprs.push(*expr),
                        Key::Tweak { base, .. } => {
                            used.insert(base.written.root.as_str());
                        }
                    }
                }
                exprs.extend(sigs);
            }
        }
    }
    for expr in exprs {
        tap_reads(body, expr, &mut used);
    }
    used
}

fn tap_reads<'a>(body: &'a TapBody, expr: ExprId, names: &mut HashSet<&'a str>) {
    if let Expr::Path(place) | Expr::ArrayIndex { array: place, .. } = &body.exprs[expr] {
        names.insert(&place.written.root);
    }
    for child in body.exprs[expr].children() {
        tap_reads(body, child, names);
    }
}
