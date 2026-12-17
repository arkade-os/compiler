//! Reports a function that reads one multi-result inspection more than once, so the
//! author can bind the whole result once instead of repeating the opcode.

use std::collections::HashSet;

use super::walk::{Visitor, Walk};
use super::{Finding, FindingKind};
use crate::diagnostics::Span;
use crate::front::program::body::{access_root, Expr, ExprId, Stmt, StmtId, Target};
use crate::front::program::{FileId, Program};
use crate::front::rules::body::{checkers, Checker};
use crate::front::syntax::ast::AssetLookupSource;
use crate::language::properties::{InputProperty, OutputProperty, ThisProperty};

/// The `if` arms a read sits in, as (if id, then-arm) pairs.
type Arms = Vec<(usize, bool)>;

struct Read {
    whole: String,
    fields: &'static str,
    arms: Arms,
    span: Span,
}

pub(super) fn check(program: &Program, file: FileId, findings: &mut Vec<Finding>) {
    for (at, statements) in checkers(program, file) {
        let first = findings.len();
        let mut assigned = Assigned::default();
        Walk::default().statements(&at, statements, &mut assigned);
        let mut walk = Reads {
            assigned: assigned.0,
            reads: Vec::new(),
            arms: Vec::new(),
        };
        Walk::default().statements(&at, statements, &mut walk);
        let mut warned = HashSet::new();
        for (i, read) in walk.reads.iter().enumerate() {
            if warned.contains(&read.whole) {
                continue;
            }
            let same: Vec<_> = walk.reads[i..]
                .iter()
                .filter(|other| other.whole == read.whole)
                .collect();
            // Reads in opposite arms of one `if` never both run.
            let together = same.iter().enumerate().any(|(j, a)| {
                same[j + 1..]
                    .iter()
                    .any(|b| !a.arms.iter().any(|(id, arm)| b.arms.contains(&(*id, !arm))))
            });
            if together {
                warned.insert(read.whole.clone());
                let kind = FindingKind::RepeatedInspection {
                    whole: read.whole.clone(),
                    function: at.function_name(),
                    fields: read.fields,
                };
                findings.push(Finding::new(read.span, kind));
            }
        }
        super::assign_file(&mut findings[first..], &at);
    }
}

/// The roots of every binding the function assigns.
#[derive(Default)]
struct Assigned(HashSet<String>);

impl Visitor for Assigned {
    fn statement(&mut self, at: &Checker, statement: StmtId) {
        if let Stmt::Assign { target, .. } = &at.body.stmts[statement] {
            let root = match target {
                Target::Place(place) | Target::ArrayIndex { array: place, .. } => {
                    Some(place.written.root.clone())
                }
                Target::Access(value) => {
                    access_root(&at.body.exprs, *value).map(|place| place.written.root.clone())
                }
            };
            self.0.extend(root);
        }
    }
}

struct Reads {
    assigned: HashSet<String>,
    reads: Vec<Read>,
    arms: Arms,
}

impl Visitor for Reads {
    fn expression(&mut self, at: &Checker, expr: ExprId) {
        if let Some((whole, fields)) = self.whole_read(at, expr) {
            let (arms, span) = (self.arms.clone(), at.span(expr));
            self.reads.push(Read {
                whole,
                fields,
                arms,
                span,
            });
        }
    }

    fn enter_arm(&mut self, id: usize, then: bool) {
        self.arms.push((id, then));
    }

    fn exit_arm(&mut self) {
        self.arms.pop();
    }
}

impl Reads {
    /// The whole-result spelling of a single-field multi-result read, when its operands
    /// name the same value wherever they appear in the function.
    fn whole_read(&self, at: &Checker, expr: ExprId) -> Option<(String, &'static str)> {
        let source = |source: &AssetLookupSource| match source {
            AssetLookupSource::Input => "inputs",
            AssetLookupSource::Output => "outputs",
        };
        let (whole, fields, operands) = match at.node(expr) {
            Expr::InputIntrospection {
                index,
                property: InputProperty::Script | InputProperty::WitnessVersion,
            } => {
                let whole = if matches!(at.node(*index), Expr::This(ThisProperty::ActiveInputIndex)) {
                    "tx.input.current.script".to_string()
                } else {
                    format!("tx.inputs[{}].script", at.text(*index))
                };
                (whole, "`x.program` and `x.version`", vec![*index])
            }
            Expr::OutputIntrospection {
                index,
                property: OutputProperty::Script | OutputProperty::WitnessVersion,
            } => (
                format!("tx.outputs[{}].script", at.text(*index)),
                "`x.program` and `x.version`",
                vec![*index],
            ),
            Expr::AssetAt {
                source: io,
                io_index,
                asset_index,
                property: Some(_),
            } => (
                format!("tx.{}[{}].assets[{}]", source(io), at.text(*io_index), at.text(*asset_index)),
                "`x.assetId` and `x.amount`",
                vec![*io_index, *asset_index],
            ),
            Expr::AssetLookup { source: io, index, asset_id } | Expr::AssetHas { source: io, index, asset_id } => (
                format!("tx.{}[{}].assets.tryLookup({})", source(io), at.text(*index), at.text(*asset_id)),
                "`x.amount` and `x.found`, adding `require(x.found);` where `lookup` aborted on a missing asset",
                vec![*index, *asset_id],
            ),
            _ => return None,
        };
        operands
            .into_iter()
            .all(|operand| self.stable(at, operand))
            .then_some((whole, fields))
    }

    fn stable(&self, at: &Checker, expr: ExprId) -> bool {
        // The AST read `b.length` and group properties as nodes of their own, which are not stable.
        if at.is_rewritten(expr) {
            return false;
        }
        match at.node(expr) {
            Expr::Literal(_) | Expr::This(_) => true,
            Expr::Path(place) => {
                !place.written.key().contains('[') && !self.assigned.contains(&place.written.root)
            }
            Expr::ArrayIndex { array, index } => {
                !self.assigned.contains(&array.written.root) && self.stable(at, *index)
            }
            Expr::IndexAccess { value, index } => {
                self.stable(at, *value) && self.stable(at, *index)
            }
            Expr::FieldAccess { value, .. } => self.stable(at, *value),
            Expr::StructLiteral { fields, .. } => {
                fields.iter().all(|&(_, value)| self.stable(at, value))
            }
            _ => false,
        }
    }
}
