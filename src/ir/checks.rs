//! Splits a check of a conjunction into a check of each part, so each comparison can fuse with
//! its `OP_VERIFY`. Only conjunctions of 0-or-1 results: `OP_BOOLAND` fails on an operand over
//! four bytes, where `OP_VERIFY` would not.

use std::collections::{HashMap, HashSet};

use super::rebuild::{Rebuild, Rewrite};
use super::{Def, Function, InstId, InstKind, Module, RegionId, ValueId};
use crate::opcodes::rewrites::BOOLEAN_RESULTS;
use crate::opcodes::Opcode;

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
                uses,
                split: HashSet::new(),
            })
        })
    }
}

struct Splitter<'a> {
    from: &'a Function,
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
            return ir.keep(self, id, into);
        }
        for part in self.parts(inst.args[0], inst.region) {
            let check = InstKind::Op(Opcode::Verify);
            ir.push(id, check, vec![ir.values[&part]], into);
        }
        Vec::new()
    }

    fn enter(&mut self, _ir: &Rebuild, region: RegionId) {
        for &id in &self.from.regions[region].insts {
            if self.from.insts[id].kind == InstKind::Op(Opcode::Verify) {
                self.mark(self.from.insts[id].args[0], region);
            }
        }
    }
}

impl Splitter<'_> {
    /// The conjunction in `region` defining `value`, if only this check uses it and both its
    /// operands are 0 or 1.
    fn conjunction(&self, value: ValueId, region: RegionId) -> Option<InstId> {
        let Def::Result(def, 0) = self.from.values[value].def else {
            return None;
        };
        let inst = &self.from.insts[def];
        let boolean = |&arg: &ValueId| match self.from.values[arg].def {
            Def::Result(def, 0) => matches!(
                self.from.insts[def].kind,
                InstKind::Op(opcode) if BOOLEAN_RESULTS.contains(&opcode)
            ),
            Def::Param(..) | Def::Result(..) => false,
        };
        let only = self.uses.get(&value) == Some(&1);
        let and = inst.kind == InstKind::Op(Opcode::BoolAnd) && inst.region == region;
        (only && and && inst.args.iter().all(boolean)).then_some(def)
    }

    fn mark(&mut self, value: ValueId, region: RegionId) {
        if let Some(def) = self.conjunction(value, region) {
            self.split.insert(def);
            for &arg in &self.from.insts[def].args {
                self.mark(arg, region);
            }
        }
    }

    fn parts(&self, value: ValueId, region: RegionId) -> Vec<ValueId> {
        match self.conjunction(value, region) {
            Some(def) => {
                let args = self.from.insts[def].args.iter();
                args.flat_map(|&arg| self.parts(arg, region)).collect()
            }
            None => vec![value],
        }
    }
}
