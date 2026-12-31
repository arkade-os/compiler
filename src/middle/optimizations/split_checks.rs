//! Splits a check of a conjunction into a check of each part, so each comparison can fuse with
//! its `OP_VERIFY`. A conjunction is an `OP_BOOLAND` or the `if` that `&&` lowers to, whose arm
//! runs after its condition's check. Only conjunctions of 0-or-1 operands: `OP_BOOLAND` and
//! `OP_IF` fail on an operand that is not a minimally encoded 0 or 1, where `OP_VERIFY` would not.

use std::collections::{HashMap, HashSet};

use crate::middle::analysis::booleans::Booleans;
use crate::middle::ir::rebuild::{Rebuild, Rewrite};
use crate::middle::ir::{Def, Function, InstId, InstKind, Module, RegionId, ValueId};
use crate::vm::eval::as_bool;
use crate::vm::Opcode;

impl Module {
    pub(crate) fn split_checks(&self) -> Module {
        self.map(|function| {
            let mut uses: HashMap<ValueId, usize> = HashMap::new();
            let args = function.insts.iter().flat_map(|(_, inst)| &inst.args);
            let yields = function
                .regions
                .iter()
                .flat_map(|(_, region)| &region.yields);
            for &value in args.chain(yields) {
                *uses.entry(value).or_default() += 1;
            }
            function.rebuild(&mut Splitter {
                from: function,
                booleans: Booleans::new(function),
                uses,
                split: HashSet::new(),
            })
        })
    }
}

struct Splitter<'a> {
    from: &'a Function,
    booleans: Booleans,
    uses: HashMap<ValueId, usize>,
    /// Conjunctions whose only use is a check being split, so they are not copied.
    split: HashSet<InstId>,
}

impl Rewrite for Splitter<'_> {
    fn inst(&mut self, ir: &mut Rebuild, id: InstId, into: RegionId) -> Vec<ValueId> {
        let inst = &self.from.insts[id];
        if self.split.contains(&id) {
            return Vec::new();
        }
        if inst.kind != InstKind::Op(Opcode::Verify) {
            return ir.copy(self, id, into);
        }
        self.check(ir, id, inst.args[0], inst.region, into);
        Vec::new()
    }

    fn enter(&mut self, region: RegionId) {
        for &id in &self.from.regions[region].insts {
            if self.from.insts[id].kind == InstKind::Op(Opcode::Verify) {
                self.mark(self.from.insts[id].args[0], region);
            }
        }
    }
}

impl Splitter<'_> {
    /// The conjunction in `region` defining `value`, if only this check uses it, with the region
    /// its second operand is computed in.
    fn conjunction(&self, value: ValueId, region: RegionId) -> Option<(InstId, RegionId)> {
        let Def::Result(def, 0) = self.from.values[value].def else {
            return None;
        };
        let inst = &self.from.insts[def];
        if self.uses.get(&value) != Some(&1) || inst.region != region {
            return None;
        }
        match inst.kind {
            InstKind::Op(Opcode::BoolAnd)
                if inst.args.iter().all(|&arg| self.booleans.holds(arg)) =>
            {
                Some((def, region))
            }
            InstKind::If { then, otherwise } if self.and(inst.args[0], otherwise) => {
                Some((def, then))
            }
            _ => None,
        }
    }

    /// Whether `condition` is 0 or 1 and the `otherwise` arm only yields false.
    fn and(&self, condition: ValueId, otherwise: RegionId) -> bool {
        let arm = &self.from.regions[otherwise];
        let false_ = |value: ValueId| match self.from.values[value].def {
            Def::Result(def, 0) => match &self.from.insts[def].kind {
                InstKind::Const(literal) => as_bool(literal) == Some(false),
                _ => false,
            },
            Def::Param(..) | Def::Result(..) => false,
        };
        let yields_false = |id: &InstId| self.from.insts[*id].results.first() == arm.yields.first();
        arm.yields.len() == 1
            && false_(arm.yields[0])
            && arm.insts.iter().all(yields_false)
            && self.booleans.holds(condition)
    }

    fn mark(&mut self, value: ValueId, region: RegionId) {
        let Some((def, second)) = self.conjunction(value, region) else {
            return;
        };
        self.split.insert(def);
        let args = &self.from.insts[def].args;
        let (first, last) = match self.from.insts[def].kind {
            InstKind::If { then, .. } => (args[0], self.from.regions[then].yields[0]),
            _ => (args[0], args[1]),
        };
        self.mark(first, region);
        self.mark(last, second);
    }

    /// Checks `value`, each part of a conjunction on its own, the arm of an `if` between them.
    fn check(
        &mut self,
        ir: &mut Rebuild,
        id: InstId,
        value: ValueId,
        region: RegionId,
        into: RegionId,
    ) {
        let Some((def, second)) = self.conjunction(value, region) else {
            let check = InstKind::Op(Opcode::Verify);
            ir.push(id, check, vec![ir.values[&value]], into);
            return;
        };
        let inst = &self.from.insts[def];
        let first = inst.args[0];
        let last = match inst.kind {
            InstKind::If { then, .. } => {
                self.check(ir, id, first, region, into);
                ir.insts(self, then, into);
                self.from.regions[then].yields[0]
            }
            _ => {
                self.check(ir, id, first, region, into);
                inst.args[1]
            }
        };
        self.check(ir, id, last, second, into);
    }
}
