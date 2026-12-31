//! Turns an inlined IR function into a stack machine `Block`: each instruction's operands are
//! copied or moved to the top of the stack, and the arms of each `if` meet on one layout.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::result;

use super::{Block, Item, Push, OVERFLOW};
use crate::language::properties::GroupIoProperty;
use crate::middle::ir::{Function, InstId, InstKind, Origin, RegionId, ValueId};
use crate::vm::eval::push_size;
use crate::vm::limits::MAX_STACK_ITEMS;
use crate::vm::Literal;
use crate::vm::Opcode;

mod greedy;
mod joins;
mod ordering;
mod shuffling;

pub(crate) use greedy::applies as greedy_applies;
use ordering::{count_uses, dependencies, nestable, postorder};
pub(crate) use ordering::{slots_apply, strategies, Strategy};

pub(super) type Result<T = ()> = result::Result<T, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Join {
    /// Opposite an arm that only yields, the other keeps what that arm yields.
    keep: bool,
    /// A value that dies in the `if` stays until the join rather than moving out in one arm.
    hold: bool,
}

#[derive(Default)]
struct JoinMemo {
    exact: HashMap<(InstId, Vec<Slot>), Join>,
    last: HashMap<InstId, Join>,
}

type Joins = Rc<RefCell<JoinMemo>>;

/// What a schedule costs.
pub(crate) type SizeFn<'a> = &'a dyn Fn(&[Item]) -> usize;

/// How the scheduler takes one of the ways to do one thing, which it lists most preferred first.
#[derive(Clone, Copy)]
pub(crate) enum Choice<'a> {
    /// The first way that applies, so the script follows the source without weighing.
    First,
    /// The way that costs least, the earliest of those that tie.
    Cheapest(SizeFn<'a>),
}

impl Choice<'_> {
    fn pick<T>(
        self,
        ways: impl IntoIterator<Item = T>,
        measure: impl Fn(SizeFn, &T) -> usize,
    ) -> Option<T> {
        let mut ways = ways.into_iter();
        match self {
            Choice::First => ways.next(),
            Choice::Cheapest(cost) => ways.min_by_key(|way| measure(cost, way)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Slot {
    Value(ValueId),
    Junk,
}

/// Schedules `function` in `strategy`; [`Facts::schedule`] schedules one in several.
pub(crate) fn schedule(function: &Function, strategy: Strategy, choice: Choice) -> Result<Block> {
    Facts::new(function).schedule(strategy, choice)
}

/// What scheduling a function looks up, worked out once for every strategy rather than at each
/// `if` of each order weighed.
pub(crate) struct Facts<'a> {
    function: &'a Function,
    /// Each value's uses, by value index.
    uses: Vec<usize>,
    /// The values each `if`'s arms use, by instruction index, in value order.
    arm_uses: Vec<Vec<ArmUses>>,
    /// The instructions of its region each instruction needs computed first, by instruction
    /// index.
    needs: Vec<Vec<InstId>>,
    /// Each region's roots, by region index, as `dependencies` gives them.
    roots: Vec<Vec<InstId>>,
    /// Each region's instructions in DFS postorder, by region index: see [`Facts::order`].
    dfs_order: Vec<Vec<InstId>>,
    /// Whether each instruction, by index, can be computed when its user takes its operands.
    nestable: Vec<bool>,
}

/// A value an `if`'s arms use, with its uses in each.
pub(super) struct ArmUses {
    value: ValueId,
    then: usize,
    otherwise: usize,
}

impl<'a> Facts<'a> {
    pub(crate) fn new(function: &'a Function) -> Facts<'a> {
        let mut uses = HashMap::new();
        count_uses(function, function.body, &mut uses);
        let count =
            |uses: &HashMap<ValueId, usize>, value: ValueId| uses.get(&value).copied().unwrap_or(0);
        let arm_uses = function.insts.iter().map(|(_, inst)| {
            let InstKind::If { then, otherwise } = inst.kind else {
                return Vec::new();
            };
            let (mut in_then, mut in_else) = (HashMap::new(), HashMap::new());
            count_uses(function, then, &mut in_then);
            count_uses(function, otherwise, &mut in_else);
            let mut values: Vec<ValueId> = in_then.keys().chain(in_else.keys()).copied().collect();
            values.sort_by_key(|value| value.index());
            values.dedup();
            let arm_uses = values.into_iter().map(|value| ArmUses {
                value,
                then: count(&in_then, value),
                otherwise: count(&in_else, value),
            });
            arm_uses.collect()
        });
        let insts = function.insts.iter().count();
        let regions: Vec<RegionId> = function.regions.iter().map(|(region, _)| region).collect();
        let mut needs = vec![Vec::new(); insts];
        let roots: Vec<Vec<InstId>> = (regions.iter())
            .map(|&region| dependencies(function, region, &mut needs))
            .collect();
        let dfs_order = regions.iter().map(|&region| {
            let mut ordered = Vec::with_capacity(function.regions[region].insts.len());
            let mut visited = vec![false; insts];
            for &root in &roots[region.index()] {
                postorder(root, &needs, &mut visited, &mut ordered);
            }
            ordered
        });
        let nestable = nestable(function, &uses);
        Facts {
            function,
            uses: (function.values.iter())
                .map(|(value, _)| count(&uses, value))
                .collect(),
            arm_uses: arm_uses.collect(),
            dfs_order: dfs_order.collect(),
            needs,
            roots,
            nestable: (function.insts.iter())
                .map(|(inst, _)| nestable.contains(&inst))
                .collect(),
        }
    }

    /// `region`'s instructions in source order, or with `dfs` in DFS postorder from what nothing
    /// else in it uses, in source order, then from its yields, so each value is computed just
    /// before its first use.
    pub(crate) fn order(&self, region: RegionId, dfs: bool) -> &[InstId] {
        match dfs {
            true => &self.dfs_order[region.index()],
            false => &self.function.regions[region].insts,
        }
    }

    /// Schedules the function in `strategy`.
    pub(crate) fn schedule(&self, strategy: Strategy, choice: Choice) -> Result<Block> {
        let function = self.function;
        let params = function
            .params()
            .iter()
            .rev()
            .map(|&v| Slot::Value(v))
            .collect();
        let mut scheduler = Scheduler {
            function,
            facts: self,
            remaining: self.uses.clone(),
            stack: params,
            dfs: strategy.dfs,
            nest: strategy.nested,
            protected: 0,
            estimating: false,
            spent: Vec::new(),
            repush: strategy.repush,
            greedy: strategy.greedy,
            slots: strategy.slots,
            floor: 0,
            at: None,
            choice,
            joins: Rc::default(),
            trials: 0,
        };
        let mut out = Block::new();
        let insts = match strategy.greedy {
            true => scheduler.greedy_prefix(function.body, &mut out)?,
            false => self.order(function.body, strategy.dfs).to_vec(),
        };
        let (last, body) = match insts.split_last() {
            Some((&last, body)) => (Some(last), body),
            None => (None, &insts[..]),
        };
        scheduler.insts(body, &mut out)?;
        let mut endings = Vec::new();
        let endings_tried = match strategy.verify_last {
            true => &[false][..],
            false => &[true, false],
        };
        for &end_on_check in endings_tried {
            let mut ending = scheduler.clone();
            let mut block = Block::new();
            if ending.finish(last, end_on_check, &mut block)? {
                endings.push(block);
            }
        }
        let ending = choice.pick(endings, |cost, block| cost(block));
        out.extend(ending.expect("the ending that verifies always applies"));
        Ok(out)
    }
}

#[derive(Clone)]
pub(super) struct Scheduler<'a> {
    function: &'a Function,
    facts: &'a Facts<'a>,
    /// Uses of each value not yet scheduled on this path, by value index.
    remaining: Vec<usize>,
    stack: Vec<Slot>,
    dfs: bool,
    /// Whether what can be is computed when its user takes its operands.
    nest: bool,
    /// Operands on top that an instruction computed for them must not move.
    protected: usize,
    /// Pricing an operand order, so nested operands keep theirs: trying both at every level
    /// is exponential in the depth of the expression.
    estimating: bool,
    /// The uses spent while estimating, given back after.
    spent: Vec<ValueId>,
    repush: bool,
    greedy: bool,
    slots: bool,
    /// The items under which nothing is dropped: an arm leaves what it got for the join. Results
    /// are pushed above it.
    // ponytail: a height lowered only as results are pushed, so it can still cover a result pushed
    // before the arm takes an item from under it; an order that fails on that is skipped. Lowering
    // it at each take under it would make it exact.
    floor: usize,
    /// The statement of the instruction taking its operands, marked again after one computed
    /// for it.
    at: Origin,
    choice: Choice<'a>,
    /// How each `if` joins, by the stack it meets, shared by the trials of the `if`s around it.
    joins: Joins,
    trials: usize,
}

impl<'a> Scheduler<'a> {
    /// Schedules the function's last instruction and empties the stack but for one true item:
    /// the last check's result, or `OP_1` after it. False if `end_on_check` does not apply.
    fn finish(
        &mut self,
        last: Option<InstId>,
        end_on_check: bool,
        out: &mut Block,
    ) -> Result<bool> {
        if end_on_check {
            let Some(inst) = last.map(|last| &self.function.insts[last]) else {
                return Ok(false);
            };
            let unverified = match inst.kind {
                InstKind::Op(Opcode::Verify) => None,
                InstKind::Op(Opcode::EqualVerify) => Some(Opcode::Equal),
                InstKind::Op(Opcode::NumEqualVerify) => Some(Opcode::NumEqual),
                InstKind::Op(Opcode::CheckSigVerify) => Some(Opcode::CheckSig),
                _ => return Ok(false),
            };
            let InstKind::Op(fused) = inst.kind else {
                unreachable!("matched above");
            };
            let args = self.cheaper_order(fused, &inst.args)?;
            out.push(Item::Loc(inst.origin));
            self.at = inst.origin;
            self.operands(&args, out)?;
            if let Some(opcode) = unverified {
                out.push(Item::Op(opcode));
            }
            out.push(Item::Loc(None));
            for _ in inst.args.len()..self.stack.len() {
                out.push(Item::Op(Opcode::Nip));
            }
            return Ok(true);
        }
        if let Some(last) = last {
            self.inst(last, out)?;
        }
        out.push(Item::Loc(None));
        let mut left = self.stack.len();
        while left >= 2 {
            out.push(Item::Op(Opcode::Drop2));
            left -= 2;
        }
        if left == 1 {
            out.push(Item::Op(Opcode::Drop));
        }
        out.push(Item::Op(Opcode::Int1));
        Ok(true)
    }

    fn region(&mut self, region: RegionId, out: &mut Block) -> Result {
        if self.greedy {
            let order = self.greedy_prefix(region, out)?;
            return self.insts(&order, out);
        }
        let facts = self.facts;
        self.insts(facts.order(region, self.dfs), out)
    }

    /// Schedules `insts` in order but those computed where they are used.
    fn insts(&mut self, insts: &[InstId], out: &mut Block) -> Result {
        for &inst in insts {
            if !self.nested(inst) {
                self.inst(inst, out)?;
            }
        }
        Ok(())
    }

    /// Whether `inst` is computed when its user takes its operands.
    fn nested(&self, inst: InstId) -> bool {
        self.nest && self.facts.nestable[inst.index()]
    }

    /// Uses of `value` not yet scheduled on this path.
    fn left(&self, value: ValueId) -> usize {
        self.remaining.get(value.index()).copied().unwrap_or(0)
    }

    fn inst(&mut self, id: InstId, out: &mut Block) -> Result {
        // Past the limit the schedule is invalid, and each `if` costs time linear in the stack.
        if self.stack.len() > MAX_STACK_ITEMS {
            return Err(OVERFLOW.to_string());
        }
        let inst = &self.function.insts[id];
        out.push(Item::Loc(inst.origin));
        self.at = inst.origin;
        match &inst.kind {
            InstKind::Const(_) | InstKind::Constructor(_) | InstKind::Contract { .. } => Ok(()),
            InstKind::Cast => {
                self.operands(&inst.args, out)?;
                self.stack.pop();
                self.define(&inst.results, out);
                Ok(())
            }
            InstKind::Op(opcode) => {
                let args = self.cheaper_order(*opcode, &inst.args)?;
                if *opcode == Opcode::Size {
                    self.bring_for_size(args[0], out)?;
                } else {
                    self.operands(&args, out)?;
                }
                out.extend(inst.asserts.map(Item::Assert));
                out.push(Item::Op(*opcode));
                let operand = self.stack.len() - inst.args.len();
                let kept = match opcode {
                    // `OP_SIZE` leaves its operand under the size.
                    Opcode::Size => self.stack[operand..].to_vec(),
                    _ => Vec::new(),
                };
                self.stack.truncate(operand);
                for slot in kept {
                    self.stack.push(self.or_junk(slot));
                }
                self.define(&inst.results, out);
                Ok(())
            }
            InstKind::If { then, otherwise } => self.schedule_if(id, *then, *otherwise, out),
            InstKind::Select | InstKind::Insert => self.indexed(id, out),
            InstKind::GroupInput { field } => {
                self.operands(&inst.args, out)?;
                self.stack.truncate(self.stack.len() - inst.args.len());
                let used: Vec<usize> = (0..inst.results.len())
                    .filter(|&i| self.or_junk(Slot::Value(inst.results[i])) != Slot::Junk)
                    .collect();
                // One field read alone has a shorter sequence than the whole record.
                let (field, results) = match (field, &used[..]) {
                    (None, &[i]) => {
                        let fields = [
                            GroupIoProperty::Type,
                            GroupIoProperty::Index,
                            GroupIoProperty::Amount,
                        ];
                        (Some(fields[i]), vec![inst.results[i]])
                    }
                    _ => (*field, inst.results.clone()),
                };
                out.push(Item::GroupInput { field });
                self.define(&results, out);
                Ok(())
            }
            kind => Err(format!("scheduling {kind:?} is not supported yet")),
        }
    }

    /// Schedules `inst` for the instruction taking its operands, whose statement then goes on.
    fn nested_inst(&mut self, inst: InstId, out: &mut Block) -> Result {
        let at = self.at;
        self.inst(inst, out)?;
        self.at = at;
        out.push(Item::Loc(at));
        Ok(())
    }

    /// Pushes `results`, all at once as an opcode does, then drops any unused one on top.
    fn define(&mut self, results: &[ValueId], out: &mut Block) {
        self.floor = self.floor.min(self.stack.len());
        self.stack
            .extend(results.iter().map(|&value| Slot::Value(value)));
        self.drop_dead(out);
    }

    fn or_junk(&self, slot: Slot) -> Slot {
        match slot {
            Slot::Value(v) if self.left(v) > 0 => slot,
            _ => Slot::Junk,
        }
    }

    fn drop_dead(&mut self, out: &mut Block) {
        while let Some(&top) = self.stack.last() {
            if self.or_junk(top) != Slot::Junk || self.stack.len() <= self.floor {
                break;
            }
            self.stack.pop();
            out.push(Item::Op(Opcode::Drop));
        }
    }

    /// Each dead item right under the top, which an `if` that holds what dies in it leaves
    /// where a value it replaces died, so repeated `if`s do not pile them up.
    fn drop_dead_under(&mut self, out: &mut Block) {
        while self.stack.len() > 1 && self.or_junk(self.stack[self.stack.len() - 2]) == Slot::Junk {
            self.stack.remove(self.stack.len() - 2);
            out.push(Item::Op(Opcode::Nip));
        }
    }
}

pub(super) fn push_int(number: usize) -> Item {
    Item::Push(Push::Literal(Literal::Int(number.to_string())))
}

/// The bytes `push` takes in the script.
pub(super) fn push_bytes(push: &Push) -> usize {
    match push {
        Push::Literal(literal) => push_size(literal),
        Push::Constructor(_) | Push::Contract { .. } => 33,
    }
}

/// The bytes `block` takes in the script.
pub(crate) fn size(block: &[Item]) -> usize {
    block
        .iter()
        .map(|item| match item {
            Item::Push(push) => push_bytes(push),
            Item::Op(_) => 1,
            Item::Loc(_) | Item::Assert(_) => 0,
            Item::GroupInput { field } => size(&super::expand_group_input(*field)),
            Item::If { then, otherwise } => {
                let otherwise = match otherwise.is_empty() {
                    true => 0,
                    false => 1 + size(otherwise),
                };
                2 + size(then) + otherwise
            }
        })
        .sum()
}
