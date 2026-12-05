//! Splits a check of a conjunction into a check of each part, so each comparison can fuse with
//! its `OP_VERIFY`. Only conjunctions of 0-or-1 results: `OP_BOOLAND` fails on an operand over
//! four bytes, where `OP_VERIFY` would not.

use std::collections::{HashMap, HashSet};

use super::{Def, Function, InstId, InstKind, Module, RegionId, ValueId};
use crate::compiler::BOOLEAN_RESULTS;
use crate::opcodes::Opcode;

impl Module {
    pub(crate) fn split_checks(&self) -> Module {
        let mut module = Module::default();
        for (_, function) in self.functions.iter() {
            module.functions.alloc(function.split_checks());
        }
        module
    }
}

impl Function {
    fn split_checks(&self) -> Function {
        let mut uses: HashMap<ValueId, usize> = HashMap::new();
        for (_, inst) in self.insts.iter() {
            for &arg in &inst.args {
                *uses.entry(arg).or_default() += 1;
            }
        }
        for (_, region) in self.regions.iter() {
            for &value in &region.yields {
                *uses.entry(value).or_default() += 1;
            }
        }
        let params: Vec<_> = self.params().iter().map(|&v| self.values[v].ty).collect();
        let mut copy = Function::new(&self.name, &params, self.results.clone());
        let renamed = self.params().iter().copied().zip(copy.params().to_vec());
        let body = copy.body;
        let mut splitter = Splitter {
            from: self,
            to: &mut copy,
            values: renamed.collect(),
            uses,
            split: HashSet::new(),
        };
        let yields = splitter.region(self.body, body);
        copy.regions[body].yields = yields;
        copy
    }
}

struct Splitter<'a> {
    from: &'a Function,
    to: &'a mut Function,
    values: HashMap<ValueId, ValueId>,
    uses: HashMap<ValueId, usize>,
    /// Conjunctions whose only use is a check being split, so they are not copied.
    split: HashSet<InstId>,
}

impl Splitter<'_> {
    fn region(&mut self, region: RegionId, into: RegionId) -> Vec<ValueId> {
        let insts = &self.from.regions[region].insts;
        for &id in insts {
            if self.from.insts[id].kind == InstKind::Op(Opcode::Verify) {
                self.mark(self.from.insts[id].args[0], region);
            }
        }
        for &id in insts {
            if self.split.contains(&id) {
                continue;
            }
            let inst = &self.from.insts[id];
            if inst.kind == InstKind::Op(Opcode::Verify) {
                for part in self.parts(inst.args[0], region) {
                    let check = InstKind::Op(Opcode::Verify);
                    let copy = self.to.push(into, check, vec![self.values[&part]], &[]);
                    self.to.insts[copy].origin = inst.origin;
                }
                continue;
            }
            let args: Vec<ValueId> = inst.args.iter().map(|arg| self.values[arg]).collect();
            let types: Vec<_> = inst
                .results
                .iter()
                .map(|&v| self.from.values[v].ty)
                .collect();
            let results = match &inst.kind {
                InstKind::If { then, otherwise } => {
                    let (copy, then_copy, else_copy) = self.to.push_if(into, args[0], &types);
                    self.to.insts[copy].origin = inst.origin;
                    let yields = self.region(*then, then_copy);
                    self.to.regions[then_copy].yields = yields;
                    let yields = self.region(*otherwise, else_copy);
                    self.to.regions[else_copy].yields = yields;
                    self.to.insts[copy].results.clone()
                }
                kind => {
                    let copy = self.to.push(into, kind.clone(), args, &types);
                    self.to.insts[copy].origin = inst.origin;
                    self.to.insts[copy].results.clone()
                }
            };
            self.values
                .extend(inst.results.iter().copied().zip(results));
        }
        let yields = &self.from.regions[region].yields;
        yields.iter().map(|value| self.values[value]).collect()
    }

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
