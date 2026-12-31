//! The walk every pass shares: a function is copied region by region into a new one, and a pass
//! decides what each instruction becomes.

use std::collections::HashMap;

use super::{Function, InstId, InstKind, Module, Operand, Origin, RegionId, Ty, ValueId};

pub(crate) trait Rewrite {
    /// The copy's values for `id`'s results.
    fn inst(&mut self, ir: &mut Rebuild, id: InstId, into: RegionId) -> Vec<ValueId> {
        ir.copy(self, id, into)
    }

    fn enter(&mut self, _region: RegionId) {}

    fn leave(&mut self, _region: RegionId) {}
}

pub(crate) struct Rebuild<'a> {
    pub(crate) from: &'a Function,
    pub(crate) to: &'a mut Function,
    pub(crate) values: HashMap<ValueId, ValueId>,
    /// The region of the copy each region copied so far went into.
    pub(crate) regions: HashMap<RegionId, RegionId>,
    /// The call an inlined body is copied for: its statement replaces any of another file.
    pub(crate) site: Origin,
}

impl Module {
    pub(crate) fn map(&self, pass: impl Fn(&Function) -> Function) -> Module {
        let mut module = Module::default();
        for (_, function) in self.functions.iter() {
            module.functions.alloc(pass(function));
        }
        module
    }
}

impl Function {
    pub(crate) fn types(&self, values: &[ValueId]) -> Vec<Ty> {
        values.iter().map(|&v| self.values[v].ty).collect()
    }

    /// A copy of this function with each instruction as `pass` rewrites it.
    pub(crate) fn rebuild(&self, pass: &mut impl Rewrite) -> Function {
        let mut copy = Function::new(
            &self.name,
            &self.types(self.params()),
            self.result_types.clone(),
        );
        let renamed = self.params().iter().copied().zip(copy.params().to_vec());
        let body = copy.body;
        let mut ir = Rebuild {
            from: self,
            to: &mut copy,
            values: renamed.collect(),
            regions: HashMap::new(),
            site: None,
        };
        let yields = ir.region(pass, self.body, body);
        let operands = ir.operands(self);
        copy.regions[body].yields = yields;
        copy.operands.extend(operands);
        copy
    }
}

impl Rebuild<'_> {
    /// Appends `region` to `into` and returns what it yields in the copy.
    pub(crate) fn region<P: Rewrite + ?Sized>(
        &mut self,
        pass: &mut P,
        region: RegionId,
        into: RegionId,
    ) -> Vec<ValueId> {
        self.insts(pass, region, into);
        let yields = &self.from.regions[region].yields;
        yields.iter().map(|value| self.values[value]).collect()
    }

    /// Appends `region`'s instructions to `into`.
    pub(crate) fn insts<P: Rewrite + ?Sized>(
        &mut self,
        pass: &mut P,
        region: RegionId,
        into: RegionId,
    ) {
        self.regions.insert(region, into);
        pass.enter(region);
        for &id in &self.from.regions[region].insts {
            let results = pass.inst(self, id, into);
            let original = self.from.insts[id].results.iter().copied();
            self.values.extend(original.zip(results));
        }
        pass.leave(region);
    }

    /// `id` copied as it is, an `if` with its arms rewritten by `pass`.
    pub(crate) fn copy<P: Rewrite + ?Sized>(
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

    /// The `if` `id` with only the results `kept` marks and what its arms yield for them. It maps
    /// the kept results itself and returns none, as nothing reads the others.
    pub(crate) fn copy_pruned_if<P: Rewrite + ?Sized>(
        &mut self,
        pass: &mut P,
        id: InstId,
        into: RegionId,
        kept: &[bool],
    ) -> Vec<ValueId> {
        let inst = &self.from.insts[id];
        let InstKind::If { then, otherwise } = inst.kind else {
            unreachable!("only an if has results to keep");
        };
        let only = |values: &[ValueId]| -> Vec<ValueId> {
            let kept = values.iter().zip(kept).filter(|(_, &kept)| kept);
            kept.map(|(&value, _)| value).collect()
        };
        let results = only(&inst.results);
        let condition = self.args(id)[0];
        let (copy, then_copy, else_copy) =
            self.to.push_if(into, condition, &self.from.types(&results));
        self.to.insts[copy].origin = self.origin(id);
        for (arm, arm_copy) in [(then, then_copy), (otherwise, else_copy)] {
            self.insts(pass, arm, arm_copy);
            let yields = only(&self.from.regions[arm].yields);
            self.to.regions[arm_copy].yields = yields.iter().map(|v| self.values[v]).collect();
        }
        let copies = self.to.insts[copy].results.clone();
        self.values.extend(results.into_iter().zip(copies));
        Vec::new()
    }

    /// The row select `id` with only the columns `kept` marks. It maps the kept results itself
    /// and returns none, as nothing reads the others.
    pub(crate) fn copy_pruned_select(
        &mut self,
        id: InstId,
        into: RegionId,
        kept: &[bool],
    ) -> Vec<ValueId> {
        let only = |values: &[ValueId]| -> Vec<ValueId> {
            let kept = values.iter().zip(kept).filter(|(_, &kept)| kept);
            kept.map(|(&value, _)| value).collect()
        };
        let args = &self.from.insts[id].args;
        let mut narrowed = vec![args[0]];
        narrowed.extend(args[1..].chunks(kept.len()).flat_map(only));
        let narrowed = narrowed.iter().map(|arg| self.values[arg]).collect();
        let results = only(&self.from.insts[id].results);
        let types = self.from.types(&results);
        let copies = self.push_typed(id, InstKind::Select, narrowed, &types, into);
        self.values.extend(results.into_iter().zip(copies));
        Vec::new()
    }

    /// `id`'s operands in the copy.
    pub(crate) fn args(&self, id: InstId) -> Vec<ValueId> {
        let args = self.from.insts[id].args.iter();
        args.map(|arg| self.values[arg]).collect()
    }

    /// `kind` on `args` appended to `into` in place of `id`, with its result types and origin.
    pub(crate) fn push(
        &mut self,
        id: InstId,
        kind: InstKind,
        args: Vec<ValueId>,
        into: RegionId,
    ) -> Vec<ValueId> {
        let types = self.from.types(&self.from.insts[id].results);
        self.push_typed(id, kind, args, &types, into)
    }

    /// `kind` on `args` with results of `types` appended to `into`, with `id`'s origin.
    pub(crate) fn push_typed(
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
        self.to.insts[copy].asserts = self.from.insts[id].asserts;
        self.to.insts[copy].results.clone()
    }

    /// The operands of `function` read in code the copy kept, as the copy names and places them.
    pub(crate) fn operands(&self, function: &Function) -> Vec<Operand> {
        let kept = function.operands.iter().filter_map(|operand| {
            Some(Operand {
                value: *self.values.get(&operand.value)?,
                region: *self.regions.get(&operand.region)?,
                at: self.seen(operand.at),
                ..operand.clone()
            })
        });
        kept.collect()
    }

    fn origin(&self, id: InstId) -> Origin {
        self.seen(self.from.insts[id].origin)
    }

    fn seen(&self, origin: Origin) -> Origin {
        match (self.site, origin) {
            (Some(site), Some((file, _))) if file != site.0 => Some(site),
            _ => origin,
        }
    }
}
