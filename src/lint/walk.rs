//! The one traversal every lint uses: each statement, then the expressions it evaluates (a
//! parent before its children), optionally into the helpers a function calls.

use crate::diagnostics::Span;
use crate::hir::body::{Expr, ExprId, Res, Root, StmtId};
use crate::hir::DefKind;
use crate::validator::body::{blocks, statement_exprs, Checker};

/// What a lint sees during a [`Walk`]; `at` is the body being walked, a helper's inside one.
pub(super) trait Visitor {
    fn statement(&mut self, _at: &Checker, _statement: StmtId) {}
    fn expression(&mut self, _at: &Checker, _expr: ExprId) {}
    /// After the expression's children, including any helper it calls.
    fn leave_expression(&mut self, _at: &Checker, _expr: ExprId) {}
    /// Around the `then` or else arm of the `if` numbered `id` in the walk; an absent `else` is
    /// an empty arm.
    fn enter_arm(&mut self, _id: usize, _then: bool) {}
    fn exit_arm(&mut self) {}
    /// Around the body of an imported helper, whose spans index another file, entered from
    /// the call at `call` in the walked file.
    fn enter_import(&mut self, _call: Span) {}
    fn exit_import(&mut self) {}
}

#[derive(Default)]
pub(super) struct Walk {
    /// Whether a call is followed into its helper, at every call, so each call's facts belong
    /// to the arm it sits in. Validation rejects recursive calls.
    helpers: bool,
    ifs: usize,
}

impl Walk {
    pub(super) fn into_helpers() -> Self {
        Walk {
            helpers: true,
            ..Walk::default()
        }
    }

    pub(super) fn statements(
        &mut self,
        at: &Checker,
        statements: &[StmtId],
        visitor: &mut impl Visitor,
    ) {
        for &statement in statements {
            visitor.statement(at, statement);
            for expr in statement_exprs(at.body, statement) {
                self.expression(at, expr, visitor);
            }
            let blocks = blocks(at.body, statement);
            if let [then, otherwise] = blocks[..] {
                let id = self.ifs;
                self.ifs += 1;
                for (arm, then) in [(then, true), (otherwise, false)] {
                    visitor.enter_arm(id, then);
                    self.statements(at, arm, visitor);
                    visitor.exit_arm();
                }
            } else {
                for block in blocks {
                    self.statements(at, block, visitor);
                }
            }
        }
    }

    fn expression(&mut self, at: &Checker, expr: ExprId, visitor: &mut impl Visitor) {
        visitor.expression(at, expr);
        if let Some(helper) = self.helper(at, expr) {
            let (helper, statements) = helper;
            let imported = helper.file != at.file;
            if imported {
                visitor.enter_import(at.span(expr));
            }
            self.statements(&helper, statements, visitor);
            if imported {
                visitor.exit_import();
            }
        }
        for child in at.node(expr).children() {
            self.expression(at, child, visitor);
        }
        visitor.leave_expression(at, expr);
    }

    /// The helper `expr` calls, when the walk follows calls.
    fn helper<'a>(&self, at: &Checker<'a>, expr: ExprId) -> Option<(Checker<'a>, &'a [StmtId])> {
        let program = at.program;
        let Expr::Call {
            function: Res::Def(function),
            ..
        } = at.node(expr)
        else {
            return None;
        };
        if !self.helpers || program.defs[*function].kind != DefKind::Function {
            return None;
        }
        let file = program.defs[*function].file;
        let owner = program.files[file].contract?;
        let (body, map) = program.bodies.get(function)?;
        let types = program.typeck.get(function)?;
        let Root::Statements(statements) = &body.root else {
            return None;
        };
        let checker = Checker::new(program, file, owner, *function, (body, map), types);
        Some((checker, statements))
    }
}
