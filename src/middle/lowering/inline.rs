//! Replaces each call with a copy of its callee's body.

use std::collections::HashSet;

use crate::middle::ir::rebuild::{Rebuild, Rewrite};
use crate::middle::ir::{Function, InstId, InstKind, Module, RegionId, ValueId};

impl Module {
    /// The module's entry functions, each with every call inlined. Lowering adds a callee before
    /// its callers, so each callee is already free of calls when it is copied.
    pub(crate) fn inline(&self) -> Module {
        let mut inlined: Vec<Function> = Vec::new();
        let mut called = HashSet::new();
        for (_, function) in self.functions.iter() {
            let copy = function.rebuild(&mut Inliner { callees: &inlined });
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

    /// This module with each instruction inlined from another file at its call's statement, as a
    /// script's source map, which covers its own file only, reports it.
    pub(crate) fn at_call_sites(mut self) -> Module {
        let functions: Vec<_> = self.functions.iter().map(|(id, _)| id).collect();
        for function in functions {
            let function = &mut self.functions[function];
            let insts: Vec<_> = function.insts.iter().map(|(id, _)| id).collect();
            for inst in insts {
                let inst = &mut function.insts[inst];
                inst.origin = inst.site.or(inst.origin);
            }
        }
        self
    }
}

struct Inliner<'a> {
    callees: &'a [Function],
}

impl Rewrite for Inliner<'_> {
    fn inst(&mut self, ir: &mut Rebuild, id: InstId, into: RegionId) -> Vec<ValueId> {
        let InstKind::Call(callee) = ir.from.insts[id].kind else {
            return ir.copy(self, id, into);
        };
        let callee = &self.callees[callee.index()];
        let values = callee.params().iter().copied().zip(ir.args(id)).collect();
        let mut body = Rebuild {
            from: callee,
            to: &mut *ir.to,
            values,
            site: (ir.site).or(ir.from.insts[id].site.or(ir.from.insts[id].origin)),
        };
        body.region(self, callee.body, into)
    }
}
