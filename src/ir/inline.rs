//! Replaces each call with a copy of its callee's body.

use std::collections::{HashMap, HashSet};

use super::{Function, InstKind, Module, RegionId, ValueId};

impl Module {
    /// The module's entry functions, each with every call inlined. Lowering adds a callee before
    /// its callers, so each callee is already free of calls when it is copied.
    pub(crate) fn inline(&self) -> Module {
        let mut inlined: Vec<Function> = Vec::new();
        let mut called = HashSet::new();
        for (_, function) in self.functions.iter() {
            let params = function.params().iter().map(|&v| function.values[v].ty);
            let params: Vec<_> = params.collect();
            let mut copy = Function::new(&function.name, &params, function.results.clone());
            let renamed = function
                .params()
                .iter()
                .copied()
                .zip(copy.params().to_vec());
            let mut values: HashMap<ValueId, ValueId> = renamed.collect();
            let body = copy.body;
            let mut copier = Copier {
                to: &mut copy,
                callees: &inlined,
            };
            let yields = copier.region(function, function.body, body, &mut values);
            copy.regions[body].yields = yields;
            for (_, inst) in function.insts.iter() {
                if let InstKind::Call(callee) = inst.kind {
                    called.insert(callee.index());
                }
            }
            inlined.push(copy);
        }
        let mut module = Module::default();
        for (index, function) in inlined.into_iter().enumerate() {
            if !called.contains(&index) {
                module.functions.alloc(function);
            }
        }
        module
    }
}

struct Copier<'a> {
    to: &'a mut Function,
    callees: &'a [Function],
}

impl Copier<'_> {
    /// Appends `region` of `from` to `into`, renaming its values through `values`, and returns
    /// what it yields.
    fn region(
        &mut self,
        from: &Function,
        region: RegionId,
        into: RegionId,
        values: &mut HashMap<ValueId, ValueId>,
    ) -> Vec<ValueId> {
        for &id in &from.regions[region].insts {
            let inst = &from.insts[id];
            let args: Vec<ValueId> = inst.args.iter().map(|arg| values[arg]).collect();
            let types: Vec<_> = inst.results.iter().map(|&v| from.values[v].ty).collect();
            let results = match &inst.kind {
                InstKind::Call(callee) => {
                    let callee = &self.callees[callee.index()];
                    let params = callee.params().iter().copied();
                    let mut inner = params.zip(args).collect();
                    self.region(callee, callee.body, into, &mut inner)
                }
                InstKind::If { then, otherwise } => {
                    let (copy, then_copy, else_copy) = self.to.push_if(into, args[0], &types);
                    self.to.insts[copy].origin = inst.origin;
                    let yields = self.region(from, *then, then_copy, values);
                    self.to.regions[then_copy].yields = yields;
                    let yields = self.region(from, *otherwise, else_copy, values);
                    self.to.regions[else_copy].yields = yields;
                    self.to.insts[copy].results.clone()
                }
                kind => {
                    let copy = self.to.push(into, kind.clone(), args, &types);
                    self.to.insts[copy].origin = inst.origin;
                    self.to.insts[copy].results.clone()
                }
            };
            values.extend(inst.results.iter().copied().zip(results));
        }
        let yields = &from.regions[region].yields;
        yields.iter().map(|value| values[value]).collect()
    }
}
