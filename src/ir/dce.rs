//! Drops instructions whose results nothing uses and that cannot fail. An opcode may fail, as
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
            let mut dead = HashSet::new();
            sweep(function, function.body, &mut uses, &mut dead);
            function.rebuild(&mut Dead(dead))
        })
    }
}

/// Marks `region`'s dead instructions, last first, so each is judged after all its uses.
fn sweep(
    function: &Function,
    region: RegionId,
    uses: &mut HashMap<ValueId, usize>,
    dead: &mut HashSet<InstId>,
) {
    for &id in function.regions[region].insts.iter().rev() {
        let inst = &function.insts[id];
        if let InstKind::If { then, otherwise } = inst.kind {
            sweep(function, otherwise, uses, dead);
            sweep(function, then, uses, dead);
            continue;
        }
        let unused = inst
            .results
            .iter()
            .all(|value| uses.get(value).is_none_or(|&n| n == 0));
        if unused && cannot_fail(&inst.kind) {
            dead.insert(id);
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

struct Dead(HashSet<InstId>);

impl Rewrite for Dead {
    fn inst(&mut self, ir: &mut Rebuild, id: InstId, into: RegionId) -> Vec<ValueId> {
        if self.0.contains(&id) {
            return Vec::new();
        }
        ir.keep(self, id, into)
    }
}
