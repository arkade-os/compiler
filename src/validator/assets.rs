//! Checks that every Asset ID operand (`lookup`, `has`, `tryLookup`, `controlIs`) is an `AssetId`
//! and that a literal's constant `gidx` fits in a u16.

use super::body::{blocks, checkers, statement_exprs, Checker};
use super::error::ValueContext;
use super::{locate, ValidationIssue};
use crate::hir::body::{Expr, ExprId, StmtId};
use crate::hir::{FileId, Program};
use crate::models::TypeName;

/// Catches at compile time what the operator's `popAssetID` check would reject when the script
/// runs.
pub(super) fn check(program: &Program, file: FileId, issues: &mut Vec<ValidationIssue>) {
    for (checker, statements) in checkers(program, file) {
        checker.asset_ids_in(statements, issues);
    }
}

impl Checker<'_> {
    fn asset_ids_in(&self, statements: &[StmtId], issues: &mut Vec<ValidationIssue>) {
        for &statement in statements {
            let first = issues.len();
            for expr in statement_exprs(self.body, statement) {
                self.asset_ids(expr, issues);
            }
            for block in blocks(self.body, statement) {
                self.asset_ids_in(block, issues);
            }
            locate(&mut issues[first..], self.map.stmts[&statement]);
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
                self.literal(&asset, *asset_id, ValueContext::AssetId, issues);
            }
            _ => {}
        }
        for child in self.node(expr).children() {
            self.asset_ids(child, issues);
        }
    }
}
