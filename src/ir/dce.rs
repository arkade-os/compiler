//! Drops instructions whose results nothing uses and that cannot fail, and the results of an `if`
//! nothing reads, with what each arm yields for them. An opcode may fail, as
//! `OP_ADD` does on an operand over four bytes, so it stays: dropping it would let a spend through
//! that the source rejects. A select or insert cannot fail once lowering has checked its index.

use std::collections::{HashMap, HashSet};

use super::rebuild::{Rebuild, Rewrite};
use super::{Function, InstId, InstKind, Module, RegionId, ValueId};

impl Module {
    pub(crate) fn dce(&self) -> Module {
        self.map(|function| {
            let mut uses = HashMap::new();
            let args = function.insts.iter().flat_map(|(_, inst)| &inst.args);
            let yields = function
                .regions
                .iter()
                .flat_map(|(_, region)| &region.yields);
            for &value in args.chain(yields) {
                *uses.entry(value).or_insert(0usize) += 1;
            }
            let mut dead = Dead::default();
            sweep(function, function.body, &mut uses, &mut dead);
            function.rebuild(&mut dead)
        })
    }
}

/// Marks `region`'s dead instructions, last first, so each is judged after all its uses.
fn sweep(
    function: &Function,
    region: RegionId,
    uses: &mut HashMap<ValueId, usize>,
    dead: &mut Dead,
) {
    for &id in function.regions[region].insts.iter().rev() {
        let inst = &function.insts[id];
        if let InstKind::If { then, otherwise } = inst.kind {
            let read = |value: &ValueId| uses.get(value).is_some_and(|&n| n > 0);
            let kept: Vec<bool> = inst.results.iter().map(read).collect();
            if kept.contains(&false) {
                for arm in [then, otherwise] {
                    let yields = function.regions[arm].yields.iter().zip(&kept);
                    for (value, _) in yields.filter(|(_, &kept)| !kept) {
                        *uses.get_mut(value).expect("a yield is a use") -= 1;
                    }
                }
                dead.results.insert(id, kept);
            }
            sweep(function, otherwise, uses, dead);
            sweep(function, then, uses, dead);
            continue;
        }
        let unused = inst
            .results
            .iter()
            .all(|value| uses.get(value).is_none_or(|&n| n == 0));
        if unused && cannot_fail(&inst.kind) {
            dead.insts.insert(id);
            for arg in &inst.args {
                *uses.get_mut(arg).expect("an argument is a use") -= 1;
            }
        }
    }
}

fn cannot_fail(kind: &InstKind) -> bool {
    matches!(
        kind,
        InstKind::Const(_)
            | InstKind::Constructor(_)
            | InstKind::Contract { .. }
            | InstKind::Cast
            | InstKind::Select
            | InstKind::Insert
    )
}

#[derive(Default)]
struct Dead {
    insts: HashSet<InstId>,
    /// Which results of each `if` that loses some are read.
    results: HashMap<InstId, Vec<bool>>,
}

impl Rewrite for Dead {
    fn inst(&mut self, ir: &mut Rebuild, id: InstId, into: RegionId) -> Vec<ValueId> {
        if self.insts.contains(&id) {
            return Vec::new();
        }
        match self.results.get(&id).cloned() {
            Some(kept) => ir.keep_if(self, id, into, &kept),
            None => ir.keep(self, id, into),
        }
    }
}
