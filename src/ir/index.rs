//! Expands an element read or write at a runtime index into a branch per element, which the
//! scheduler and validator already handle. Lowering checks the index is in bounds first, so the
//! last element of a read needs no comparison.
// LIMITATION: the script grows with the array's length; a depth computed from the index
// (`OP_PICK`/`OP_PUT`, as the emitter does) stays shorter once the validator can trace it.

use super::rebuild::{Rebuild, Rewrite};
use super::{InstId, InstKind, Literal, Module, RegionId, Ty, ValueId};
use crate::opcodes::Opcode;

impl Module {
    pub(crate) fn expand_indexing(&self) -> Module {
        self.map(|function| function.rebuild(&mut Expander))
    }
}

struct Expander;

impl Rewrite for Expander {
    fn inst(&mut self, ir: &mut Rebuild, id: InstId, into: RegionId) -> Vec<ValueId> {
        let args = ir.args(id);
        match ir.from.insts[id].kind {
            InstKind::Select => vec![select(ir, id, args[0], &args[1..], 0, into)],
            InstKind::Insert => {
                let (index, new) = (args[0], args[1]);
                let elements = args[2..].iter().enumerate();
                let update = |(at, &old)| branch(ir, id, index, at, new, old, into);
                elements.map(update).collect()
            }
            _ => ir.keep(self, id, into),
        }
    }
}

/// `elements[index - first]`, comparing `index` with each position but the last.
fn select(
    ir: &mut Rebuild,
    id: InstId,
    index: ValueId,
    elements: &[ValueId],
    first: usize,
    into: RegionId,
) -> ValueId {
    let [element, rest @ ..] = elements else {
        unreachable!("the verifier rejects a select of no elements");
    };
    if rest.is_empty() {
        return *element;
    }
    let (inst, otherwise) = test(ir, id, index, first, *element, into);
    let other = select(ir, id, index, rest, first + 1, otherwise);
    ir.to.regions[otherwise].yields = vec![other];
    ir.to.insts[inst].results[0]
}

/// `index == at ? then : otherwise`.
fn branch(
    ir: &mut Rebuild,
    id: InstId,
    index: ValueId,
    at: usize,
    then: ValueId,
    otherwise: ValueId,
    into: RegionId,
) -> ValueId {
    let (inst, arm) = test(ir, id, index, at, then, into);
    ir.to.regions[arm].yields = vec![otherwise];
    ir.to.insts[inst].results[0]
}

/// An `if index == at` in place of `id` whose first arm yields `then`, and its other arm.
fn test(
    ir: &mut Rebuild,
    id: InstId,
    index: ValueId,
    at: usize,
    then: ValueId,
    into: RegionId,
) -> (InstId, RegionId) {
    let origin = ir.from.insts[id].origin;
    let position = InstKind::Const(Literal::Int(at.to_string()));
    let position = ir.to.push_value(into, position, Vec::new(), Ty::Int);
    let equal = InstKind::Op(Opcode::NumEqual);
    let equal = ir
        .to
        .push_value(into, equal, vec![index, position], Ty::Bool);
    let ty = ir.to.values[then].ty;
    let (inst, arm, otherwise) = ir.to.push_if(into, equal, &[ty]);
    ir.to.regions[arm].yields = vec![then];
    let added = ir.to.regions[into].insts.iter().rev().take(3);
    for &added in added.collect::<Vec<_>>() {
        ir.to.insts[added].origin = origin;
    }
    (inst, otherwise)
}
