//! Global value numbering: an instruction that repeats one before it in its own or an enclosing
//! region, on the same operands, is dropped and its uses take the earlier one's results. Pushes
//! move to the top of the function, so arms share them; the scheduler pushes them only where
//! they are used.

use std::collections::HashMap;

use crate::middle::ir::rebuild::{Rebuild, Rewrite};
use crate::middle::ir::{InstId, InstKind, Module, RegionId, Ty, ValueId};
use crate::vm::rewrites::COMMUTATIVE;
use crate::vm::Opcode;

type Key = (InstKind, Vec<ValueId>, Vec<Ty>);

/// One-byte reads that cannot fail, cheaper to read again than to keep on the stack.
const REREAD: [Opcode; 7] = [
    Opcode::PushCurrentInputIndex,
    Opcode::InspectVersion,
    Opcode::InspectLockTime,
    Opcode::InspectNumInputs,
    Opcode::InspectNumOutputs,
    Opcode::InspectNumAssetGroups,
    Opcode::TxWeight,
];

impl Module {
    pub(crate) fn gvn(&self) -> Module {
        self.map(|function| function.rebuild(&mut Numbering::default()))
    }
}

#[derive(Default)]
struct Numbering {
    /// The instructions of the regions being copied, by what they compute.
    known: HashMap<Key, Vec<ValueId>>,
    /// The keys each region being copied added, which go when it ends.
    scopes: Vec<Vec<Key>>,
    hoisted: usize,
}

impl Rewrite for Numbering {
    fn inst(&mut self, ir: &mut Rebuild, id: InstId, into: RegionId) -> Vec<ValueId> {
        let inst = &ir.from.insts[id];
        let kind = &inst.kind;
        let reread = matches!(kind, InstKind::Op(opcode) if REREAD.contains(opcode));
        if reread || matches!(kind, InstKind::If { .. }) {
            return ir.keep(self, id, into);
        }
        let args = ir.args(id);
        let mut operands = args.clone();
        if matches!(kind, InstKind::Op(opcode) if COMMUTATIVE.contains(opcode)) {
            operands.sort_by_key(|value| value.index());
        }
        let key = (kind.clone(), operands, ir.from.types(&inst.results));
        if let Some(results) = self.known.get(&key) {
            return results.clone();
        }
        let body = ir.to.body;
        let push = matches!(
            kind,
            InstKind::Const(_) | InstKind::Constructor(_) | InstKind::Contract { .. }
        );
        let at = if push { body } else { into };
        let results = ir.push(id, kind.clone(), args, at);
        if at == body && into != body {
            let insts = &mut ir.to.regions[body].insts;
            let copy = insts.pop().expect("an instruction was just pushed");
            insts.insert(self.hoisted, copy);
        }
        if at == body {
            self.hoisted += 1;
        }
        self.known.insert(key.clone(), results.clone());
        if at == into {
            self.scopes.last_mut().expect("in a region").push(key);
        }
        results
    }

    fn enter(&mut self, _region: RegionId) {
        self.scopes.push(Vec::new());
    }

    fn leave(&mut self, _region: RegionId) {
        for key in self.scopes.pop().expect("in a region") {
            self.known.remove(&key);
        }
    }
}
