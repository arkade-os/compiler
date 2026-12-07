//! The walk every pass shares: a function is copied region by region into a new one, and a pass
//! decides what each instruction becomes.

use std::collections::HashMap;

use super::stack::Origin;
use super::{Function, InstId, InstKind, Module, RegionId, Ty, ValueId};

pub(super) trait Rewrite {
    /// The copy's values for `id`'s results.
    fn inst(&mut self, ir: &mut Rebuild, id: InstId, into: RegionId) -> Vec<ValueId> {
        ir.keep(self, id, into)
    }

    fn enter(&mut self, _region: RegionId) {}

    fn leave(&mut self, _region: RegionId) {}
}

pub(super) struct Rebuild<'a> {
    pub(super) from: &'a Function,
    pub(super) to: &'a mut Function,
    pub(super) values: HashMap<ValueId, ValueId>,
    /// The call an inlined body is copied for: its statement replaces any of another file.
    pub(super) site: Origin,
}

impl Module {
    pub(super) fn map(&self, pass: impl Fn(&Function) -> Function) -> Module {
        let mut module = Module::default();
        for (_, function) in self.functions.iter() {
            module.functions.alloc(pass(function));
        }
        module
    }
}

impl Function {
    pub(super) fn types(&self, values: &[ValueId]) -> Vec<Ty> {
        values.iter().map(|&v| self.values[v].ty).collect()
    }

    /// A copy of this function with each instruction as `pass` rewrites it.
    pub(super) fn rebuild(&self, pass: &mut impl Rewrite) -> Function {
        let mut copy = Function::new(&self.name, &self.types(self.params()), self.results.clone());
        let renamed = self.params().iter().copied().zip(copy.params().to_vec());
        let body = copy.body;
        let mut ir = Rebuild {
            from: self,
            to: &mut copy,
            values: renamed.collect(),
            site: None,
        };
        let yields = ir.region(pass, self.body, body);
        copy.regions[body].yields = yields;
        copy
    }
}

impl Rebuild<'_> {
    /// Appends `region` to `into` and returns what it yields in the copy.
    pub(super) fn region<P: Rewrite + ?Sized>(
        &mut self,
        pass: &mut P,
        region: RegionId,
        into: RegionId,
    ) -> Vec<ValueId> {
        pass.enter(region);
        for &id in &self.from.regions[region].insts {
            let results = pass.inst(self, id, into);
            let original = self.from.insts[id].results.iter().copied();
            self.values.extend(original.zip(results));
        }
        pass.leave(region);
        let yields = &self.from.regions[region].yields;
        yields.iter().map(|value| self.values[value]).collect()
    }

    /// `id` copied as it is, an `if` with its arms rewritten by `pass`.
    pub(super) fn keep<P: Rewrite + ?Sized>(
        &mut self,
        pass: &mut P,
        id: InstId,
        into: RegionId,
    ) -> Vec<ValueId> {
        let inst = &self.from.insts[id];
        let args = self.args(id);
        let InstKind::If { then, otherwise } = inst.kind else {
            return self.push(id, inst.kind.clone(), args, into);
        };
        let types = self.from.types(&inst.results);
        let (copy, then_copy, else_copy) = self.to.push_if(into, args[0], &types);
        self.to.insts[copy].origin = self.origin(id);
        let yields = self.region(pass, then, then_copy);
        self.to.regions[then_copy].yields = yields;
        let yields = self.region(pass, otherwise, else_copy);
        self.to.regions[else_copy].yields = yields;
        self.to.insts[copy].results.clone()
    }

    /// `id`'s operands in the copy.
    pub(super) fn args(&self, id: InstId) -> Vec<ValueId> {
        let args = self.from.insts[id].args.iter();
        args.map(|arg| self.values[arg]).collect()
    }

    /// `kind` on `args` appended to `into` in place of `id`, with its result types and origin.
    pub(super) fn push(
        &mut self,
        id: InstId,
        kind: InstKind,
        args: Vec<ValueId>,
        into: RegionId,
    ) -> Vec<ValueId> {
        let types = self.from.types(&self.from.insts[id].results);
        self.emit(id, kind, args, &types, into)
    }

    /// `kind` on `args` with results of `types` appended to `into`, with `id`'s origin.
    pub(super) fn emit(
        &mut self,
        id: InstId,
        kind: InstKind,
        args: Vec<ValueId>,
        types: &[Ty],
        into: RegionId,
    ) -> Vec<ValueId> {
        let copy = self.to.push(into, kind, args, types);
        self.to.insts[copy].origin = self.origin(id);
        self.to.insts[copy].check = self.from.insts[id].check.clone();
        self.to.insts[copy].results.clone()
    }

    fn origin(&self, id: InstId) -> Origin {
        let origin = self.from.insts[id].origin;
        match (self.site, origin) {
            (Some(site), Some((file, _))) if file != site.0 => Some(site),
            _ => origin,
        }
    }
}
