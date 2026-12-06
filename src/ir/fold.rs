//! Sparse conditional constant propagation. Without loops the regions form a tree, so one pass
//! in order reaches the fixed point: an instruction on constants becomes a constant, a check of
//! a true constant goes, and an `if` on a constant becomes the arm it takes.

use std::collections::HashMap;

use super::eval::{eval, truth};
use super::rebuild::{Rebuild, Rewrite};
use super::{InstId, InstKind, Literal, Module, RegionId, ValueId};
use crate::opcodes::Opcode;

impl Module {
    pub(crate) fn fold(&self) -> Module {
        self.map(|function| function.rebuild(&mut Folder::default()))
    }
}

#[derive(Default)]
struct Folder {
    /// The copy's values known to be constants.
    constants: HashMap<ValueId, Literal>,
}

impl Rewrite for Folder {
    fn inst(&mut self, ir: &mut Rebuild, id: InstId, into: RegionId) -> Vec<ValueId> {
        let inst = &ir.from.insts[id];
        let args = ir.args(id);
        let known: Option<Vec<Literal>> = args
            .iter()
            .map(|arg| self.constants.get(arg).cloned())
            .collect();
        match (&inst.kind, known) {
            (InstKind::If { then, otherwise }, Some(condition)) => match truth(&condition[0]) {
                Some(taken) => ir.region(self, if taken { *then } else { *otherwise }, into),
                None => ir.keep(self, id, into),
            },
            (InstKind::Op(opcode), Some(literals)) if holds(*opcode, &literals) => Vec::new(),
            (InstKind::Op(opcode), Some(literals)) if inst.results.len() == 1 => {
                match eval(*opcode, &literals) {
                    Some(literal) => {
                        let constant = InstKind::Const(literal.clone());
                        let results = ir.push(id, constant, Vec::new(), into);
                        self.constants.insert(results[0], literal);
                        results
                    }
                    None => ir.keep(self, id, into),
                }
            }
            (InstKind::Cast, Some(literals)) => {
                let results = ir.keep(self, id, into);
                self.constants.insert(results[0], literals[0].clone());
                results
            }
            (InstKind::Const(literal), _) => {
                let literal = literal.clone();
                let results = ir.keep(self, id, into);
                self.constants.insert(results[0], literal);
                results
            }
            _ => ir.keep(self, id, into),
        }
    }
}

/// Whether `opcode` is a check that passes on `literals`.
fn holds(opcode: Opcode, literals: &[Literal]) -> bool {
    let compared = match opcode {
        Opcode::Verify => return truth(&literals[0]) == Some(true),
        Opcode::EqualVerify => Opcode::Equal,
        _ => return false,
    };
    eval(compared, literals).and_then(|result| truth(&result)) == Some(true)
}
