//! Drops instructions whose results nothing uses and that cannot fail, and the results of an `if`
//! nothing reads, with what each arm yields for them. An opcode may fail, as `OP_ADD` does on a
//! non-minimally encoded operand, so it stays: dropping it would let a spend through that the
//! source rejects, unless it computes from constants, which `eval` folds only when it cannot
//! fail. A select or insert cannot fail once lowering has checked its index.

use std::collections::{HashMap, HashSet};

use crate::middle::analysis::booleans::Booleans;
use crate::middle::ir::rebuild::{Rebuild, Rewrite};
use crate::middle::ir::{Function, InstId, InstKind, Module, RegionId, ValueId};
use crate::vm::eval::eval;
use crate::vm::{Literal, Opcode};

impl Module {
    pub(crate) fn dce(&self) -> Module {
        self.map(|function| {
            let mut uses = HashMap::new();
            let args = function.insts.iter().flat_map(|(_, inst)| &inst.args);
            let yields = function
                .regions
                .iter()
                .flat_map(|(_, region)| &region.yields);
            for &value in args.chain(yields) {
                *uses.entry(value).or_insert(0usize) += 1;
            }
            let mut constants = HashMap::new();
            evaluate(function, function.body, &mut constants);
            let mut dead = Dead::default();
            let known = Known {
                constants,
                booleans: Booleans::new(function),
            };
            mark_dead(function, function.body, &known, &mut uses, &mut dead);
            function.rebuild(&mut dead)
        })
    }
}

/// Marks `region`'s dead instructions, last first, so each is judged after all its uses.
/// What the function's values are known to be before anything is marked dead.
struct Known {
    constants: HashMap<ValueId, Literal>,
    booleans: Booleans,
}

fn mark_dead(
    function: &Function,
    region: RegionId,
    known: &Known,
    uses: &mut HashMap<ValueId, usize>,
    dead: &mut Dead,
) {
    for &id in function.regions[region].insts.iter().rev() {
        let inst = &function.insts[id];
        if let InstKind::If { then, otherwise } = inst.kind {
            let read = |value: &ValueId| uses.get(value).is_some_and(|&n| n > 0);
            let kept: Vec<bool> = inst.results.iter().map(read).collect();
            let unread = !kept.contains(&true);
            if kept.contains(&false) {
                for arm in [then, otherwise] {
                    let yields = function.regions[arm].yields.iter().zip(&kept);
                    for (value, _) in yields.filter(|(_, &kept)| !kept) {
                        *uses.get_mut(value).expect("a yield is a use") -= 1;
                    }
                }
                dead.live_results.insert(id, kept);
            }
            mark_dead(function, otherwise, known, uses, dead);
            mark_dead(function, then, known, uses, dead);
            let empty = |arm: RegionId| {
                function.regions[arm]
                    .insts
                    .iter()
                    .all(|i| dead.insts.contains(i))
            };
            // `OP_IF` fails on a condition other than 0 or 1, so only such a condition's branch goes.
            if unread && empty(then) && empty(otherwise) && known.booleans.holds(inst.args[0]) {
                dead.insts.insert(id);
                *uses.get_mut(&inst.args[0]).expect("a condition is a use") -= 1;
            }
            continue;
        }
        let unused = inst
            .results
            .iter()
            .all(|value| uses.get(value).is_none_or(|&n| n == 0));
        let constant =
            || matches!(&inst.results[..], [value] if known.constants.contains_key(value));
        let read = |value: &ValueId| uses.get(value).is_some_and(|&n| n > 0);
        if inst.kind == InstKind::Select && !unused && !inst.results.iter().all(read) {
            let kept: Vec<bool> = inst.results.iter().map(read).collect();
            let columns = inst.args[1..].iter().zip(kept.iter().cycle());
            for (element, _) in columns.filter(|(_, &kept)| !kept) {
                *uses.get_mut(element).expect("an argument is a use") -= 1;
            }
            dead.live_results.insert(id, kept);
        }
        if unused && (cannot_fail(known, &inst.kind, &inst.args) || constant()) {
            dead.insts.insert(id);
            for arg in &inst.args {
                *uses.get_mut(arg).expect("an argument is a use") -= 1;
            }
        }
    }
}

/// The values `region` computes from constants alone.
fn evaluate(function: &Function, region: RegionId, constants: &mut HashMap<ValueId, Literal>) {
    for &id in &function.regions[region].insts {
        let inst = &function.insts[id];
        let known: Option<Vec<Literal>> = inst
            .args
            .iter()
            .map(|arg| constants.get(arg).cloned())
            .collect();
        let value = match (&inst.kind, known, &inst.results[..]) {
            (InstKind::If { then, otherwise }, ..) => {
                evaluate(function, *then, constants);
                evaluate(function, *otherwise, constants);
                continue;
            }
            (InstKind::Const(literal), _, [result]) => (*result, literal.clone()),
            (InstKind::Op(opcode), Some(literals), [result]) => match eval(*opcode, &literals) {
                Some(literal) => (*result, literal),
                None => continue,
            },
            _ => continue,
        };
        constants.insert(value.0, value.1);
    }
}

/// Logic on values that are 0 or 1 cannot fail: each is a minimal number.
fn cannot_fail(known: &Known, kind: &InstKind, args: &[ValueId]) -> bool {
    let logic = matches!(
        kind,
        InstKind::Op(Opcode::Not | Opcode::NotEqual0 | Opcode::BoolAnd | Opcode::BoolOr)
    );
    (logic && args.iter().all(|&arg| known.booleans.holds(arg)))
        || matches!(
            kind,
            InstKind::Const(_)
                | InstKind::Constructor(_)
                | InstKind::Contract { .. }
                | InstKind::Cast
                | InstKind::Select
                | InstKind::Insert
        )
}

#[derive(Default)]
struct Dead {
    insts: HashSet<InstId>,
    /// Which results of each `if` or row select that loses some are read.
    live_results: HashMap<InstId, Vec<bool>>,
}

impl Rewrite for Dead {
    fn inst(&mut self, ir: &mut Rebuild, id: InstId, into: RegionId) -> Vec<ValueId> {
        if self.insts.contains(&id) {
            return Vec::new();
        }
        match self.live_results.get(&id).cloned() {
            Some(kept) if ir.from.insts[id].kind == InstKind::Select => {
                ir.copy_pruned_select(id, into, &kept)
            }
            Some(kept) => ir.copy_pruned_if(self, id, into, &kept),
            None => ir.copy(self, id, into),
        }
    }
}
