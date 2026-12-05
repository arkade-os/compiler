//! Sparse conditional constant propagation. Without loops the regions form a tree, so one pass
//! in order reaches the fixed point: an instruction on constants becomes a constant, a check of
//! a true constant goes, and an `if` on a constant becomes the arm it takes.

use std::collections::HashMap;

use super::eval::{eval, truth};
use super::{Function, InstId, InstKind, Literal, Module, RegionId, ValueId};
use crate::opcodes::Opcode;

impl Module {
    pub(crate) fn fold(&self) -> Module {
        let mut module = Module::default();
        for (_, function) in self.functions.iter() {
            module.functions.alloc(function.fold());
        }
        module
    }
}

impl Function {
    fn fold(&self) -> Function {
        let params: Vec<_> = self.params().iter().map(|&v| self.values[v].ty).collect();
        let mut copy = Function::new(&self.name, &params, self.results.clone());
        let renamed = self.params().iter().copied().zip(copy.params().to_vec());
        let body = copy.body;
        let mut folder = Folder {
            from: self,
            to: &mut copy,
            values: renamed.collect(),
            constants: HashMap::new(),
        };
        let yields = folder.region(self.body, body);
        copy.regions[body].yields = yields;
        copy
    }
}

struct Folder<'a> {
    from: &'a Function,
    to: &'a mut Function,
    values: HashMap<ValueId, ValueId>,
    /// The copy's values known to be constants.
    constants: HashMap<ValueId, Literal>,
}

impl Folder<'_> {
    fn region(&mut self, region: RegionId, into: RegionId) -> Vec<ValueId> {
        for &id in &self.from.regions[region].insts {
            let inst = &self.from.insts[id];
            let args: Vec<ValueId> = inst.args.iter().map(|arg| self.values[arg]).collect();
            let known: Option<Vec<Literal>> = args
                .iter()
                .map(|arg| self.constants.get(arg).cloned())
                .collect();
            let types: Vec<_> = inst
                .results
                .iter()
                .map(|&v| self.from.values[v].ty)
                .collect();
            let results = match (&inst.kind, known) {
                (InstKind::If { then, otherwise }, Some(condition)) => match truth(&condition[0]) {
                    Some(taken) => self.region(if taken { *then } else { *otherwise }, into),
                    None => self.branch(id, args, into),
                },
                (InstKind::If { .. }, None) => self.branch(id, args, into),
                (InstKind::Op(opcode), Some(literals)) if self.holds(*opcode, &literals) => {
                    Vec::new()
                }
                (InstKind::Op(opcode), Some(literals)) if types.len() == 1 => {
                    match eval(*opcode, &literals) {
                        Some(literal) => {
                            let constant = InstKind::Const(literal.clone());
                            let copy = self.to.push(into, constant, Vec::new(), &types);
                            self.to.insts[copy].origin = inst.origin;
                            let result = self.to.insts[copy].results[0];
                            self.constants.insert(result, literal);
                            vec![result]
                        }
                        None => self.copy(id, args, into),
                    }
                }
                (InstKind::Cast, Some(literals)) => {
                    let results = self.copy(id, args, into);
                    self.constants.insert(results[0], literals[0].clone());
                    results
                }
                (InstKind::Const(literal), _) => {
                    let results = self.copy(id, args, into);
                    self.constants.insert(results[0], literal.clone());
                    results
                }
                _ => self.copy(id, args, into),
            };
            self.values
                .extend(inst.results.iter().copied().zip(results));
        }
        let yields = &self.from.regions[region].yields;
        yields.iter().map(|value| self.values[value]).collect()
    }

    /// Whether `opcode` is a check that passes on `literals`.
    fn holds(&self, opcode: Opcode, literals: &[Literal]) -> bool {
        let compared = match opcode {
            Opcode::Verify => return truth(&literals[0]) == Some(true),
            Opcode::EqualVerify => Opcode::Equal,
            _ => return false,
        };
        eval(compared, literals).and_then(|result| truth(&result)) == Some(true)
    }

    fn copy(&mut self, id: InstId, args: Vec<ValueId>, into: RegionId) -> Vec<ValueId> {
        let inst = &self.from.insts[id];
        let types: Vec<_> = inst
            .results
            .iter()
            .map(|&v| self.from.values[v].ty)
            .collect();
        let copy = self.to.push(into, inst.kind.clone(), args, &types);
        self.to.insts[copy].origin = inst.origin;
        self.to.insts[copy].results.clone()
    }

    fn branch(&mut self, id: InstId, args: Vec<ValueId>, into: RegionId) -> Vec<ValueId> {
        let inst = &self.from.insts[id];
        let InstKind::If { then, otherwise } = inst.kind else {
            unreachable!("only an if branches");
        };
        let types: Vec<_> = inst
            .results
            .iter()
            .map(|&v| self.from.values[v].ty)
            .collect();
        let (copy, then_copy, else_copy) = self.to.push_if(into, args[0], &types);
        self.to.insts[copy].origin = inst.origin;
        let yields = self.region(then, then_copy);
        self.to.regions[then_copy].yields = yields;
        let yields = self.region(otherwise, else_copy);
        self.to.regions[else_copy].yields = yields;
        self.to.insts[copy].results.clone()
    }
}
