//! The names a function body or tapscript reads, leaving out reads of statements without
//! effect, and the locals nothing reads.

use std::collections::HashSet;

use super::body::{blocks, statement_exprs};
use crate::hir::body::{Body, Expr, ExprId, Key, Res, Stmt, StmtId, TapBody, TapCheck, Target};
use crate::hir::{Arena, Program};

/// The names `statements` read, and the locals nothing reads (calling a helper or not). Reads of
/// a statement without effect are left out: a local or assignment nothing later reads that calls
/// no helper (a helper's requirements still run), or an `if` or loop whose arms or body have none.
pub(crate) fn live_reads<'a>(
    body: &'a Body,
    statements: &[StmtId],
) -> (HashSet<&'a str>, Vec<StmtId>) {
    let (mut live, mut dead) = (HashSet::new(), Vec::new());
    collect(body, statements, &mut live, &mut dead);
    (live, dead)
}

/// Add the names `statements` read to `live`, which holds the names read after them, and the
/// locals nothing reads to `dead`. Returns whether any statement has an effect.
fn collect<'a>(
    body: &'a Body,
    statements: &[StmtId],
    live: &mut HashSet<&'a str>,
    dead: &mut Vec<StmtId>,
) -> bool {
    let mut effect = false;
    for &statement in statements.iter().rev() {
        let exprs = statement_exprs(body, statement);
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
                    Target::Access(value) => access_root(&body.exprs, *value),
                };
                if root.is_some_and(|root| !live.contains(root)) && !calls {
                    continue;
                }
            }
            Stmt::If { .. } => {
                let [then, otherwise] = blocks(body, statement)[..] else {
                    unreachable!("an `if` has two arms");
                };
                let mut other = live.clone();
                let then = collect(body, then, live, dead);
                let otherwise = collect(body, otherwise, &mut other, dead);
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
                    let acts = collect(body, inner, &mut next, &mut pass);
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
            reads(body, expr, live);
        }
    }
    effect
}

/// The root an assignment through `expr` writes, as `ps` in `ps[0].x`.
fn access_root(exprs: &Arena<Expr>, expr: ExprId) -> Option<&str> {
    match &exprs[expr] {
        Expr::Path(place) | Expr::ArrayIndex { array: place, .. } => Some(&place.written.root),
        Expr::IndexAccess { value, .. } | Expr::FieldAccess { value, .. } => {
            access_root(exprs, *value)
        }
        _ => None,
    }
}

fn calls_helper(body: &Body, expr: ExprId) -> bool {
    matches!(body.exprs[expr], Expr::Call { .. })
        || body.exprs[expr]
            .children()
            .into_iter()
            .any(|child| calls_helper(body, child))
}

fn reads<'a>(body: &'a Body, expr: ExprId, names: &mut HashSet<&'a str>) {
    if let Expr::Path(place) | Expr::ArrayIndex { array: place, .. } = &body.exprs[expr] {
        names.insert(&place.written.root);
    }
    for child in body.exprs[expr].children() {
        reads(body, child, names);
    }
}

/// The bindings a tapscript's checks read: `guardians` for `guardians[0]`, `policy` for
/// `policy.owner`.
pub(crate) fn tapscript_reads<'a>(program: &'a Program, body: &'a TapBody) -> HashSet<&'a str> {
    let (mut used, mut exprs) = (HashSet::new(), Vec::new());
    for require in &body.requires {
        match &require.check {
            TapCheck::Hash { preimage, hash, .. } => exprs.extend([*preimage, *hash]),
            TapCheck::Timelock { value, .. } => exprs.push(*value),
            TapCheck::Sig { keys, sigs } => {
                for key in keys {
                    match key {
                        Key::Expr(expr) => exprs.push(*expr),
                        Key::Tweak { base, .. } => used.extend(match base {
                            Res::Def(def) => Some(program.defs[*def].name.as_str()),
                            Res::Local(local) => Some(body.locals[*local].name.as_str()),
                            Res::Operator(_) | Res::Err => None,
                        }),
                    }
                }
                exprs.extend(sigs);
            }
        }
    }
    let roots = exprs
        .into_iter()
        .filter_map(|expr| access_root(&body.exprs, expr));
    used.extend(roots);
    used
}
