//! Global value numbering: an instruction that repeats one before it in its own or an enclosing
//! region, on the same operands, is dropped and its uses take the earlier one's results. Pushes
//! move to the top of the function, so arms share them; the scheduler pushes them only where
//! they are used.

use std::collections::{HashMap, HashSet};

use crate::middle::ir::rebuild::{Rebuild, Rewrite};
use crate::middle::ir::{InstId, InstKind, Module, RegionId, Ty, ValueId};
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
        if let InstKind::If { then, otherwise } = *kind {
            self.hoist(ir, then, otherwise, into);
            return ir.copy(self, id, into);
        }
        if rereads(kind) {
            return ir.copy(self, id, into);
        }
        let args = ir.args(id);
        let key = key(ir, id, args.clone());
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

impl Numbering {
    /// Computes before an `if` what both its arms compute from the same values, so each arm
    /// finds it numbered. A check both arms make runs on every path either way.
    fn hoist(&mut self, ir: &mut Rebuild, then: RegionId, otherwise: RegionId, into: RegionId) {
        let resolved = |ir: &Rebuild, id: InstId| {
            let args = ir.from.insts[id].args.iter();
            args.map(|arg| ir.values.get(arg).copied())
                .collect::<Option<Vec<ValueId>>>()
        };
        let mut matched = HashSet::new();
        for &a in &ir.from.regions[then].insts {
            let kind = &ir.from.insts[a].kind;
            if matches!(kind, InstKind::If { .. }) || rereads(kind) {
                continue;
            }
            let Some(args) = resolved(ir, a) else {
                continue;
            };
            let wanted = key(ir, a, args);
            let twin = ir.from.regions[otherwise].insts.iter().copied().find(|&b| {
                !matched.contains(&b)
                    && resolved(ir, b).is_some_and(|args| key(ir, b, args) == wanted)
            });
            let Some(b) = twin else {
                continue;
            };
            matched.insert(b);
            let results = self.inst(ir, a, into);
            for id in [a, b] {
                let from = ir.from.insts[id].results.iter().copied();
                ir.values.extend(from.zip(results.iter().copied()));
            }
        }
    }
}

/// What `id` computes from `args`, the same for every instruction computing it.
fn key(ir: &Rebuild, id: InstId, mut args: Vec<ValueId>) -> Key {
    let inst = &ir.from.insts[id];
    if matches!(inst.kind, InstKind::Op(opcode) if opcode.is_commutative()) {
        args.sort_by_key(|value| value.index());
    }
    (inst.kind.clone(), args, ir.from.types(&inst.results))
}

fn rereads(kind: &InstKind) -> bool {
    matches!(kind, InstKind::Op(opcode) if REREAD.contains(opcode))
}
