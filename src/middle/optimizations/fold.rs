//! Sparse conditional constant propagation. Without loops the regions form a tree, so one pass
//! in order reaches the fixed point: an instruction on constants becomes a constant, a check of
//! a true constant goes, and an `if` on a constant becomes the arm it takes. A result that takes
//! more bytes to push than to compute stays computed, though later instructions still fold it.
//! Wegman and Zadeck, TOPLAS 1991: https://doi.org/10.1145/103135.103136

use std::collections::{HashMap, HashSet};

use crate::middle::ir::rebuild::{Rebuild, Rewrite};
use crate::middle::ir::{Check, Def, InstId, InstKind, Module, Origin, RegionId, ValueId};
use crate::vm::eval::{as_bool, eval, push_size};
use crate::vm::Literal;
use crate::vm::Opcode;

impl Module {
    pub(crate) fn fold(&self) -> Module {
        self.map(|function| function.rebuild(&mut Folder::default()))
    }

    /// The first source check that fails on constants in code that runs, with its value and the
    /// statement it is in.
    pub(crate) fn failed_check(&self) -> Option<(Check, Literal, Origin)> {
        self.functions.iter().find_map(|(_, function)| {
            let mut folder = Folder::default();
            function.rebuild(&mut folder);
            folder.failed
        })
    }
}

#[derive(Default)]
struct Folder {
    /// The copy's values known to be constants.
    constants: HashMap<ValueId, Literal>,
    failed: Option<(Check, Literal, Origin)>,
    /// The bytes producing each constant takes: its push, or its computation if it stays one.
    produce_bytes: HashMap<ValueId, usize>,
    /// The constants pushed so far; another push of one is about a one-byte copy.
    pushed: HashSet<Literal>,
    /// The values some instruction takes, which another takes as a copy.
    used: HashSet<ValueId>,
    /// The condition each arm being copied runs under, and whether it holds there.
    arms: HashMap<RegionId, (ValueId, bool)>,
    /// The conditions decided by the arms being copied.
    decided: HashMap<ValueId, bool>,
}

impl Rewrite for Folder {
    fn inst(&mut self, ir: &mut Rebuild, id: InstId, into: RegionId) -> Vec<ValueId> {
        let results = self.fold(ir, id, into);
        self.used.extend(ir.args(id));
        results
    }

    fn enter(&mut self, region: RegionId) {
        if let Some(&(condition, holds)) = self.arms.get(&region) {
            self.decided.insert(condition, holds);
        }
    }

    fn leave(&mut self, region: RegionId) {
        if let Some((condition, _)) = self.arms.remove(&region) {
            self.decided.remove(&condition);
        }
    }
}

impl Folder {
    fn fold(&mut self, ir: &mut Rebuild, id: InstId, into: RegionId) -> Vec<ValueId> {
        let inst = &ir.from.insts[id];
        let args = ir.args(id);
        if let Some(element) = self.fold_index(&inst.kind, &args, inst.results.len()) {
            return element;
        }
        if let Some(results) = self.identity(ir, id, &args, into) {
            return results;
        }
        let known: Option<Vec<Literal>> = args
            .iter()
            .map(|arg| self.constants.get(arg).cloned())
            .collect();
        match (&inst.kind, known) {
            (InstKind::If { .. }, known) => self.fold_if(ir, id, known, into),
            (InstKind::Op(opcode), Some(literals)) if holds(*opcode, &literals) => Vec::new(),
            (InstKind::Op(opcode), Some(literals)) if inst.results.len() == 1 => {
                match eval(*opcode, &literals) {
                    Some(literal) => {
                        if let (Some(check), Some(false)) = (&inst.check, as_bool(&literal)) {
                            let failed = (check.clone(), literals[0].clone(), inst.origin);
                            self.failed.get_or_insert(failed);
                        }
                        let cost =
                            |(at, (value, literal)): (usize, (&ValueId, &Literal))| match self
                                .produce_bytes
                                .get(value)
                            {
                                _ if self.used.contains(value) || args[..at].contains(value) => 1,
                                Some(&cost) => cost,
                                None => push_size(literal),
                            };
                        let operands = args.iter().zip(&literals).enumerate();
                        let computed = 1 + operands.map(cost).sum::<usize>();
                        let results = match self.push_cost(&literal) <= computed {
                            true => {
                                let constant = InstKind::Const(literal.clone());
                                let results = ir.push(id, constant, Vec::new(), into);
                                self.record_push(results[0], &literal);
                                results
                            }
                            false => {
                                let results = ir.copy(self, id, into);
                                self.produce_bytes.insert(results[0], computed);
                                results
                            }
                        };
                        self.constants.insert(results[0], literal);
                        results
                    }
                    None => ir.copy(self, id, into),
                }
            }
            (InstKind::Cast, Some(literals)) => {
                let results = ir.copy(self, id, into);
                if let Some(&cost) = self.produce_bytes.get(&args[0]) {
                    self.produce_bytes.insert(results[0], cost);
                }
                self.constants.insert(results[0], literals[0].clone());
                results
            }
            (InstKind::Const(literal), _) => {
                let literal = literal.clone();
                let results = ir.copy(self, id, into);
                self.record_push(results[0], &literal);
                self.constants.insert(results[0], literal);
                results
            }
            _ => ir.copy(self, id, into),
        }
    }

    fn push_cost(&self, literal: &Literal) -> usize {
        match self.pushed.contains(literal) {
            true => 1,
            false => push_size(literal),
        }
    }

    fn record_push(&mut self, value: ValueId, literal: &Literal) {
        self.produce_bytes.insert(value, self.push_cost(literal));
        self.pushed.insert(literal.clone());
    }

    /// The arm an `if` on a constant or decided condition takes, or the `if` copied with its arms,
    /// each knowing which way the condition went, and a result both arms yield as one constant
    /// being that constant.
    fn fold_if(
        &mut self,
        ir: &mut Rebuild,
        id: InstId,
        known: Option<Vec<Literal>>,
        into: RegionId,
    ) -> Vec<ValueId> {
        let InstKind::If { then, otherwise } = ir.from.insts[id].kind else {
            unreachable!("only an if is folded as one");
        };
        let condition = ir.args(id)[0];
        let constant = known.and_then(|literals| as_bool(&literals[0]));
        if let Some(taken) = constant.or_else(|| self.decided.get(&condition).copied()) {
            return ir.region(self, if taken { then } else { otherwise }, into);
        }
        self.arms.insert(then, (condition, true));
        self.arms.insert(otherwise, (condition, false));
        let mut results = ir.copy(self, id, into);
        let Some(Def::Result(copy, _)) = results.first().map(|&v| ir.to.values[v].def) else {
            return results;
        };
        let InstKind::If { then, otherwise } = ir.to.insts[copy].kind else {
            unreachable!("an if copies as an if");
        };
        for (at, result) in results.iter_mut().enumerate() {
            let arms = [then, otherwise].map(|arm| ir.to.regions[arm].yields[at]);
            let [Some(a), Some(b)] = arms.map(|value| self.constants.get(&value)) else {
                continue;
            };
            if a == b {
                let literal = a.clone();
                let ty = ir.to.values[*result].ty;
                let constant = InstKind::Const(literal.clone());
                *result = ir.push_typed(id, constant, Vec::new(), &[ty], into)[0];
                self.constants.insert(*result, literal);
            }
        }
        results
    }

    /// The operand an arithmetic identity leaves, or its zero. Only an operand that an opcode
    /// computed is certain to be a minimal number: dropping the opcode that takes a witness item
    /// would drop the check that the item is one.
    fn identity(
        &mut self,
        ir: &mut Rebuild,
        id: InstId,
        args: &[ValueId],
        into: RegionId,
    ) -> Option<Vec<ValueId>> {
        let InstKind::Op(opcode) = ir.from.insts[id].kind else {
            return None;
        };
        let int = |value: &ValueId| match self.constants.get(value) {
            Some(Literal::Int(number)) => number.parse::<i128>().ok(),
            _ => None,
        };
        let computed = |value: ValueId| match ir.to.values[value].def {
            Def::Result(inst, _) => match ir.to.insts[inst].kind {
                InstKind::Op(opcode) => opcode.pushes_number(),
                _ => false,
            },
            Def::Param(..) => false,
        };
        let (&a, &b) = (args.first()?, args.get(1)?);
        let same = a == b && computed(a);
        let left = match (opcode, int(&a), int(&b)) {
            (Opcode::Equal, _, _) if a == b => return Some(self.constant(ir, id, into, 1)),
            (Opcode::NumEqual, _, _) if same => return Some(self.constant(ir, id, into, 1)),
            (Opcode::NumNotEqual, _, _) if same => return Some(self.constant(ir, id, into, 0)),
            (Opcode::Add, _, Some(0)) | (Opcode::Sub, _, Some(0)) => Some(a),
            (Opcode::Mul | Opcode::Div, _, Some(1)) => Some(a),
            (Opcode::Add, Some(0), _) => Some(b),
            (Opcode::Mul, Some(1), _) => Some(b),
            (Opcode::Mul, _, Some(0)) if computed(a) => None,
            (Opcode::Mul, Some(0), _) if computed(b) => None,
            (Opcode::Sub, _, _) if same => None,
            _ => return None,
        };
        match left {
            Some(value) => computed(value).then(|| vec![value]),
            None => Some(self.constant(ir, id, into, 0)),
        }
    }

    fn constant(&mut self, ir: &mut Rebuild, id: InstId, into: RegionId, n: u8) -> Vec<ValueId> {
        let literal = Literal::Int(n.to_string());
        let results = ir.push(id, InstKind::Const(literal.clone()), Vec::new(), into);
        self.record_push(results[0], &literal);
        self.constants.insert(results[0], literal);
        results
    }

    /// What a select or insert at a constant index gives.
    fn fold_index(&self, kind: &InstKind, args: &[ValueId], width: usize) -> Option<Vec<ValueId>> {
        if !matches!(kind, InstKind::Select | InstKind::Insert) {
            return None;
        }
        let at = match self.constants.get(&args[0])? {
            Literal::Int(number) => number.parse::<usize>().ok()?,
            Literal::Bytes(_) => return None,
        };
        match kind {
            InstKind::Select => {
                let start = at.checked_mul(width)?.checked_add(1)?;
                Some(args.get(start..start.checked_add(width)?)?.to_vec())
            }
            _ => {
                let mut elements = args[2..].to_vec();
                *elements.get_mut(at)? = args[1];
                Some(elements)
            }
        }
    }
}

/// Whether `opcode` is a check that passes on `literals`.
fn holds(opcode: Opcode, literals: &[Literal]) -> bool {
    let compared = match opcode {
        Opcode::Verify => return as_bool(&literals[0]) == Some(true),
        Opcode::EqualVerify => Opcode::Equal,
        _ => return false,
    };
    eval(compared, literals).and_then(|result| as_bool(&result)) == Some(true)
}
