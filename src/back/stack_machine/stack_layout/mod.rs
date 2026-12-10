//! Turns an inlined IR function into Arkade Script: each instruction's operands are copied or
//! moved to the top of the stack, and the arms of each `if` meet on one layout.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::result;

use super::{Block, Item, Push, OVERFLOW};
use crate::language::properties::GroupIoProperty;
use crate::middle::ir::{Function, InstId, InstKind, RegionId, ValueId};
use crate::vm::limits::MAX_STACK_ITEMS;
use crate::vm::Literal;
use crate::vm::Opcode;

mod joins;
mod ordering;
mod shuffling;

use ordering::{count_uses, used_once};
pub(crate) use ordering::{order, orders, Order};

pub(super) type Result<T = ()> = result::Result<T, String>;

/// What a schedule costs; the scheduler keeps the cheapest.
pub(crate) type Cost<'a> = &'a dyn Fn(Block) -> usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Slot {
    Value(ValueId),
    Junk,
}

/// The cheapest schedule by `cost`, or [`OVERFLOW`] if every order overflows.
pub(crate) fn schedule(function: &Function, repush: bool, cost: Cost) -> Result<Block> {
    let mut best: Option<(usize, Block)> = None;
    for order in orders(repush) {
        let block = match schedule_in(function, order, cost) {
            Err(error) if error == OVERFLOW => continue,
            block => block?,
        };
        let size = cost(block.clone());
        if best.as_ref().is_none_or(|(least, _)| size < *least) {
            best = Some((size, block));
        }
    }
    best.map(|(_, block)| block)
        .ok_or_else(|| OVERFLOW.to_string())
}

pub(crate) fn schedule_in(function: &Function, order: Order, cost: Cost) -> Result<Block> {
    let mut uses = HashMap::new();
    count_uses(function, function.body, &mut uses);
    let nested = match order.nested {
        true => used_once(function, &uses),
        false => HashSet::new(),
    };
    let params = function
        .params()
        .iter()
        .rev()
        .map(|&v| Slot::Value(v))
        .collect();
    let mut scheduler = Scheduler {
        function,
        remaining: uses,
        stack: params,
        dfs: order.dfs,
        nested: Rc::new(nested),
        protected: 0,
        estimating: false,
        spent: Vec::new(),
        keep: order.keep,
        repush: order.repush,
        cost,
    };
    let mut out = Block::new();
    let insts = self::order(function, function.body, order.dfs);
    let (last, body) = match insts.split_last() {
        Some((&last, body)) => (Some(last), body),
        None => (None, &insts[..]),
    };
    for &inst in body {
        if !scheduler.nested.contains(&inst) {
            scheduler.inst(inst, &mut out)?;
        }
    }
    let mut endings = Vec::new();
    for keep_result in [true, false] {
        let mut ending = scheduler.clone();
        let mut block = Block::new();
        if ending.finish(last, keep_result, &mut block)? {
            endings.push(block);
        }
    }
    let ending = endings.into_iter().min_by_key(|block| cost(block.clone()));
    out.extend(ending.expect("the ending that verifies always applies"));
    Ok(out)
}

#[derive(Clone)]
pub(super) struct Scheduler<'a> {
    function: &'a Function,
    /// Uses of each value not yet scheduled on this path.
    remaining: HashMap<ValueId, usize>,
    stack: Vec<Slot>,
    dfs: bool,
    /// Instructions computed when their user takes its operands.
    nested: Rc<HashSet<InstId>>,
    /// Operands on top that an instruction computed for them must not move.
    protected: usize,
    /// Pricing an operand order, so nested operands keep theirs: trying both at every level
    /// is exponential in the depth of the expression.
    estimating: bool,
    /// The uses spent while estimating, given back after.
    spent: Vec<ValueId>,
    keep: bool,
    repush: bool,
    cost: Cost<'a>,
}

impl Scheduler<'_> {
    /// Schedules the function's last instruction and empties the stack but for one true item:
    /// the last check's result, or `OP_1` after it. False if `keep_result` does not apply.
    fn finish(&mut self, last: Option<InstId>, keep_result: bool, out: &mut Block) -> Result<bool> {
        if keep_result {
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
        for inst in order(self.function, region, self.dfs) {
            if !self.nested.contains(&inst) {
                self.inst(inst, out)?;
            }
        }
        Ok(())
    }

    fn inst(&mut self, id: InstId, out: &mut Block) -> Result {
        // Past the limit the schedule is invalid, and each `if` costs time linear in the stack.
        if self.stack.len() > MAX_STACK_ITEMS {
            return Err(OVERFLOW.to_string());
        }
        let inst = &self.function.insts[id];
        out.push(Item::Loc(inst.origin));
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
                    self.kept(args[0], out)?;
                } else {
                    self.operands(&args, out)?;
                }
                out.push(Item::Op(*opcode));
                let operand = self.stack.len() - inst.args.len();
                let kept = match opcode {
                    // `OP_SIZE` leaves its operand under the size.
                    Opcode::Size => self.stack[operand..].to_vec(),
                    _ => Vec::new(),
                };
                self.stack.truncate(operand);
                for slot in kept {
                    self.stack.push(self.alive(slot));
                }
                self.define(&inst.results, out);
                Ok(())
            }
            InstKind::If { then, otherwise } => self.branch(id, *then, *otherwise, out),
            InstKind::Select | InstKind::Insert => self.indexed(id, out),
            InstKind::GroupInput { field } => {
                self.operands(&inst.args, out)?;
                self.stack.truncate(self.stack.len() - inst.args.len());
                let used: Vec<usize> = (0..inst.results.len())
                    .filter(|&i| self.alive(Slot::Value(inst.results[i])) != Slot::Junk)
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

    /// Pushes `results`, all at once as an opcode does, then drops any unused one on top.
    fn define(&mut self, results: &[ValueId], out: &mut Block) {
        self.stack
            .extend(results.iter().map(|&value| Slot::Value(value)));
        self.drop_dead(out);
    }

    fn alive(&self, slot: Slot) -> Slot {
        match slot {
            Slot::Value(v) if self.remaining.get(&v).copied().unwrap_or(0) > 0 => slot,
            _ => Slot::Junk,
        }
    }

    fn drop_dead(&mut self, out: &mut Block) {
        while let Some(&top) = self.stack.last() {
            if self.alive(top) != Slot::Junk {
                break;
            }
            self.stack.pop();
            out.push(Item::Op(Opcode::Drop));
        }
    }

    /// [`Self::drop_dead`], and then each dead item right under the top, which an `if` that
    /// keeps what dies in it leaves where a value it replaces died, so repeated `if`s do not
    /// pile them up.
    fn drop_dead_under(&mut self, out: &mut Block) {
        self.drop_dead(out);
        while self.keep
            && self.stack.len() > 1
            && self.alive(self.stack[self.stack.len() - 2]) == Slot::Junk
        {
            self.stack.remove(self.stack.len() - 2);
            out.push(Item::Op(Opcode::Nip));
        }
    }
}

pub(super) fn int(number: usize) -> Item {
    Item::Push(Push::Literal(Literal::Int(number.to_string())))
}

/// The bytes `push` takes in the script.
pub(super) fn push_bytes(push: &Push) -> usize {
    match push {
        Push::Literal(Literal::Int(number)) => match number.parse::<i128>() {
            Ok(-1..=16) => 1,
            Ok(n) => {
                let bits = 128 - n.unsigned_abs().leading_zeros();
                1 + usize::try_from(bits / 8 + 1).expect("at most 17")
            }
            Err(_) => 9,
        },
        Push::Literal(Literal::Bytes(bytes)) => match bytes.len() {
            0 => 1,
            len @ 1..=75 => 1 + len,
            len => 2 + len,
        },
        Push::Constructor(_) | Push::Contract { .. } => 33,
    }
}

/// The bytes `block` takes in the script.
pub(crate) fn bytes(block: &[Item]) -> usize {
    block
        .iter()
        .map(|item| match item {
            Item::Push(push) => push_bytes(push),
            Item::Op(_) => 1,
            Item::Loc(_) => 0,
            Item::GroupInput { field } => bytes(&super::group_input(*field)),
            Item::If { then, otherwise } => {
                let otherwise = match otherwise.is_empty() {
                    true => 0,
                    false => 1 + bytes(otherwise),
                };
                2 + bytes(then) + otherwise
            }
        })
        .sum()
}
