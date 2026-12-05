//! Global value numbering: an instruction that repeats one before it in its own or an enclosing
//! region, on the same operands, is dropped and its uses take the earlier one's results. Pushes
//! move to the top of the function, so arms share them; the scheduler pushes them only where
//! they are used.

use std::collections::HashMap;

use super::{Function, InstKind, Module, RegionId, Ty, ValueId, COMMUTATIVE};

type Key = (InstKind, Vec<ValueId>, Vec<Ty>);

impl Module {
    pub(crate) fn gvn(&self) -> Module {
        let mut module = Module::default();
        for (_, function) in self.functions.iter() {
            module.functions.alloc(function.gvn());
        }
        module
    }
}

impl Function {
    fn gvn(&self) -> Function {
        let params: Vec<_> = self.params().iter().map(|&v| self.values[v].ty).collect();
        let mut copy = Function::new(&self.name, &params, self.results.clone());
        let renamed = self.params().iter().copied().zip(copy.params().to_vec());
        let body = copy.body;
        let mut numbering = Numbering {
            from: self,
            to: &mut copy,
            values: renamed.collect(),
            known: HashMap::new(),
            hoisted: 0,
        };
        let yields = numbering.region(self.body, body);
        copy.regions[body].yields = yields;
        copy
    }
}

struct Numbering<'a> {
    from: &'a Function,
    to: &'a mut Function,
    values: HashMap<ValueId, ValueId>,
    /// The instructions of the regions being copied, by what they compute.
    known: HashMap<Key, Vec<ValueId>>,
    hoisted: usize,
}

impl Numbering<'_> {
    fn region(&mut self, region: RegionId, into: RegionId) -> Vec<ValueId> {
        let mut added = Vec::new();
        for &id in &self.from.regions[region].insts {
            let inst = &self.from.insts[id];
            let args: Vec<ValueId> = inst.args.iter().map(|arg| self.values[arg]).collect();
            let types: Vec<Ty> = inst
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
                    let mut operands = args.clone();
                    if matches!(kind, InstKind::Op(opcode) if COMMUTATIVE.contains(opcode)) {
                        operands.sort_by_key(|value| value.index());
                    }
                    let key = (kind.clone(), operands, types.clone());
                    if let Some(results) = self.known.get(&key) {
                        results.clone()
                    } else {
                        let body = self.to.body;
                        let push = matches!(
                            kind,
                            InstKind::Const(_)
                                | InstKind::Constructor(_)
                                | InstKind::Contract { .. }
                        );
                        let at = if push { body } else { into };
                        let copy = self.to.push(at, kind.clone(), args, &types);
                        self.to.insts[copy].origin = inst.origin;
                        if at == body && into != body {
                            let insts = &mut self.to.regions[body].insts;
                            insts.pop();
                            insts.insert(self.hoisted, copy);
                        }
                        if at == body {
                            self.hoisted += 1;
                        }
                        let results = self.to.insts[copy].results.clone();
                        self.known.insert(key.clone(), results.clone());
                        if at == into {
                            added.push(key);
                        }
                        results
                    }
                }
            };
            self.values
                .extend(inst.results.iter().copied().zip(results));
        }
        for key in added {
            self.known.remove(&key);
        }
        let yields = &self.from.regions[region].yields;
        yields.iter().map(|value| self.values[value]).collect()
    }
}
