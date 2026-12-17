//! Checks that every Asset ID operand (`lookup`, `has`, `tryLookup`, `controlIs`) is an `AssetId`
//! and that a literal's constant `gidx` fits in a u16.

use super::body::{checkers, Checker};
use super::error::ValueContext;
use super::{default_span, ValidationIssue};
use crate::front::program::body::{Expr, ExprId, StmtId};
use crate::front::program::{FileId, Program};
use crate::language::types::TypeName;

/// Catches at compile time what the operator's `popAssetID` check would reject when the script
/// runs.
pub(super) fn check(program: &Program, file: FileId, issues: &mut Vec<ValidationIssue>) {
    for (checker, statements) in checkers(program, file) {
        let first = issues.len();
        checker.asset_ids_in(statements, issues);
        checker.assign_file(&mut issues[first..]);
    }
}

impl Checker<'_> {
    fn asset_ids_in(&self, statements: &[StmtId], issues: &mut Vec<ValidationIssue>) {
        for &statement in statements {
            let first = issues.len();
            for expr in self.body.statement_exprs(statement) {
                self.asset_ids(expr, issues);
            }
            for block in self.body.blocks(statement) {
                self.asset_ids_in(block, issues);
            }
            default_span(&mut issues[first..], self.map.stmts[&statement]);
        }
    }

    fn asset_ids(&self, expr: ExprId, issues: &mut Vec<ValidationIssue>) {
        match self.node(expr) {
            Expr::AssetLookup { asset_id, .. }
            | Expr::AssetHas { asset_id, .. }
            | Expr::AssetTryLookup { asset_id, .. }
            | Expr::GroupLookup { asset_id }
            | Expr::GroupHas { asset_id }
            | Expr::GroupControlIs { asset_id, .. } => {
                let asset = TypeName::Named("AssetId".to_string());
                self.check_literal(&asset, *asset_id, ValueContext::AssetId, issues);
            }
            _ => {}
        }
        for child in self.node(expr).children() {
            self.asset_ids(child, issues);
        }
    }
}
