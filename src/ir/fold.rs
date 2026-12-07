//! Sparse conditional constant propagation. Without loops the regions form a tree, so one pass
//! in order reaches the fixed point: an instruction on constants becomes a constant, a check of
//! a true constant goes, and an `if` on a constant becomes the arm it takes.

use std::collections::HashMap;

use super::eval::{eval, truth};
use super::rebuild::{Rebuild, Rewrite};
use super::stack::Origin;
use super::{Check, Def, InstId, InstKind, Literal, Module, RegionId, ValueId};
use crate::opcodes::Opcode;

impl Module {
    pub(crate) fn fold(&self) -> Module {
        self.map(|function| function.rebuild(&mut Folder::default()))
    }

    /// The first source check that fails on constants in code that runs, with its value and the
    /// statement it is in.
    pub(crate) fn failed_check(&self) -> Option<(Check, Literal, Origin)> {
        self.functions.iter().find_map(|(_, function)| {
            let mut folder = Folder::default();
            function.rebuild(&mut folder);
            folder.failed
        })
    }
}

#[derive(Default)]
struct Folder {
    /// The copy's values known to be constants.
    constants: HashMap<ValueId, Literal>,
    failed: Option<(Check, Literal, Origin)>,
}

impl Rewrite for Folder {
    fn inst(&mut self, ir: &mut Rebuild, id: InstId, into: RegionId) -> Vec<ValueId> {
        let inst = &ir.from.insts[id];
        let args = ir.args(id);
        if let Some(element) = self.indexed(&inst.kind, &args) {
            return element;
        }
        let known: Option<Vec<Literal>> = args
            .iter()
            .map(|arg| self.constants.get(arg).cloned())
            .collect();
        match (&inst.kind, known) {
            (InstKind::If { then, otherwise }, Some(condition)) => match truth(&condition[0]) {
                Some(taken) => ir.region(self, if taken { *then } else { *otherwise }, into),
                None => self.branch(ir, id, into),
            },
            (InstKind::If { .. }, None) => self.branch(ir, id, into),
            (InstKind::Op(opcode), Some(literals)) if holds(*opcode, &literals) => Vec::new(),
            (InstKind::Op(opcode), Some(literals)) if inst.results.len() == 1 => {
                match eval(*opcode, &literals) {
                    Some(literal) => {
                        if let (Some(check), Some(false)) = (&inst.check, truth(&literal)) {
                            let failed = (check.clone(), literals[0].clone(), inst.origin);
                            self.failed.get_or_insert(failed);
                        }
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

impl Folder {
    /// An `if` copied with its arms, a result both arms yield as one constant being that constant.
    fn branch(&mut self, ir: &mut Rebuild, id: InstId, into: RegionId) -> Vec<ValueId> {
        let mut results = ir.keep(self, id, into);
        let Some(Def::Result(copy, _)) = results.first().map(|&v| ir.to.values[v].def) else {
            return results;
        };
        let InstKind::If { then, otherwise } = ir.to.insts[copy].kind else {
            unreachable!("an if copies as an if");
        };
        for (at, result) in results.iter_mut().enumerate() {
            let arms = [then, otherwise].map(|arm| ir.to.regions[arm].yields[at]);
            let [Some(a), Some(b)] = arms.map(|value| self.constants.get(&value)) else {
                continue;
            };
            if a == b {
                let literal = a.clone();
                let ty = ir.to.values[*result].ty;
                let constant = InstKind::Const(literal.clone());
                *result = ir.emit(id, constant, Vec::new(), &[ty], into)[0];
                self.constants.insert(*result, literal);
            }
        }
        results
    }

    /// What a select or insert at a constant index gives.
    fn indexed(&self, kind: &InstKind, args: &[ValueId]) -> Option<Vec<ValueId>> {
        if !matches!(kind, InstKind::Select | InstKind::Insert) {
            return None;
        }
        let at = match self.constants.get(&args[0])? {
            Literal::Int(number) => number.parse::<usize>().ok()?,
            Literal::Bytes(_) => return None,
        };
        match kind {
            InstKind::Select => Some(vec![*args.get(1 + at)?]),
            _ => {
                let mut elements = args[2..].to_vec();
                *elements.get_mut(at)? = args[1];
                Some(elements)
            }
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
