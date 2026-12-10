//! Turns an inlined IR function into Arkade Script: each instruction's operands are copied or
//! moved to the top of the stack, and the arms of each `if` meet on one layout.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::{mem, result};

use super::{Block, Item, Push, OVERFLOW};
use crate::language::properties::GroupIoProperty;
use crate::middle::ir::{Def, Function, InstId, InstKind, RegionId, ValueId};
use crate::vm::limits::MAX_STACK_ITEMS;
use crate::vm::rewrites::COMMUTATIVE;
use crate::vm::Literal;
use crate::vm::Opcode;

type Result<T = ()> = result::Result<T, String>;

/// What a schedule costs; the scheduler keeps the cheapest.
pub(crate) type Cost<'a> = &'a dyn Fn(Block) -> usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Slot {
    Value(ValueId),
    Junk,
}

/// A slot of the layout both arms of an `if` end on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Joined {
    /// A value from before the `if` that is used after it.
    Keep(ValueId),
    /// The `if`'s result at this index.
    Result(usize),
    Junk,
}

/// One way to schedule a function; no way is shortest on every function.
#[derive(Clone, Copy, Default)]
pub(crate) struct Order {
    pub(crate) dfs: bool,
    /// A value one opcode uses once is computed when that opcode takes its operands.
    pub(crate) nested: bool,
    /// A value that dies in an `if` stays until the join rather than moving out in one arm, so
    /// the arms leave the stack below their results alike.
    pub(crate) keep: bool,
    /// Every constant is pushed at each use, which no copy of it then holds the stack for.
    pub(crate) repush: bool,
}

impl Order {
    /// Source order, keeping what dies in an `if` until the join, as the old emitter did.
    pub(crate) const SOURCE: Order = Order {
        dfs: false,
        nested: false,
        keep: true,
        repush: false,
    };
}

pub(crate) fn orders(repush: bool) -> impl Iterator<Item = Order> {
    (0..8).map(move |bits| Order {
        dfs: bits & 1 != 0,
        nested: bits & 2 != 0,
        keep: bits & 4 != 0,
        repush,
    })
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

/// Single-result opcodes whose result one opcode in the same region uses once.
fn used_once(function: &Function, uses: &HashMap<ValueId, usize>) -> HashSet<InstId> {
    let mut nested = HashSet::new();
    for (_, user) in function.insts.iter() {
        // `OP_SIZE` keeps its operand, which `kept` finds on the stack rather than computes.
        if !matches!(user.kind, InstKind::Op(op) if op != Opcode::Size) {
            continue;
        }
        for &arg in &user.args {
            let Def::Result(def, 0) = function.values[arg].def else {
                continue;
            };
            let inst = &function.insts[def];
            let single = inst.results.len() == 1 && uses.get(&arg) == Some(&1);
            let leaves_none = matches!(inst.kind, InstKind::Op(op) if op != Opcode::Size);
            if single && leaves_none && inst.region == user.region {
                nested.insert(def);
            }
        }
    }
    cut_deep_nests(function, &mut nested);
    nested
}

/// The deepest nest scheduled inside its user: scheduling recurses once per level, and pricing
/// an operand order reschedules the nest below, so an unbounded chain overflows the stack and
/// takes quadratic time.
const MAX_NEST_DEPTH: usize = 64;

/// Unnests every instruction at a multiple of `MAX_NEST_DEPTH` levels below its nest's root,
/// so it is scheduled in order before its user.
fn cut_deep_nests(function: &Function, nested: &mut HashSet<InstId>) {
    let nested_args = |id: InstId, nested: &HashSet<InstId>| -> Vec<InstId> {
        let args = function.insts[id].args.iter();
        let defs = args.filter_map(|&arg| match function.values[arg].def {
            Def::Result(def, 0) if nested.contains(&def) => Some(def),
            _ => None,
        });
        defs.collect()
    };
    let ids = function.insts.iter().map(|(id, _)| id);
    let roots: Vec<InstId> = ids.filter(|id| !nested.contains(id)).collect();
    let mut height: HashMap<InstId, usize> = HashMap::new();
    for root in roots {
        let mut stack = vec![(root, false)];
        while let Some((id, done)) = stack.pop() {
            let args = nested_args(id, nested);
            if !done {
                stack.push((id, true));
                stack.extend(args.into_iter().map(|arg| (arg, false)));
                continue;
            }
            let mut tallest = 0;
            for arg in args {
                match height[&arg] {
                    MAX_NEST_DEPTH => {
                        nested.remove(&arg);
                    }
                    below => tallest = tallest.max(below),
                }
            }
            height.insert(id, tallest + 1);
        }
    }
}

/// Counts each value's uses in `region`, its arms and its yields.
fn count_uses(function: &Function, region: RegionId, uses: &mut HashMap<ValueId, usize>) {
    for &inst in &function.regions[region].insts {
        let inst = &function.insts[inst];
        for &arg in &inst.args {
            *uses.entry(arg).or_default() += 1;
        }
        if let InstKind::If { then, otherwise } = inst.kind {
            count_uses(function, then, uses);
            count_uses(function, otherwise, uses);
        }
    }
    for &value in &function.regions[region].yields {
        *uses.entry(value).or_default() += 1;
    }
}

/// `region`'s instructions in DFS postorder from what nothing else in it uses, in source order,
/// then from its yields, so each value is computed just before its first use.
pub(crate) fn order(function: &Function, region: RegionId, dfs: bool) -> Vec<InstId> {
    if !dfs {
        return function.regions[region].insts.clone();
    }
    let insts = &function.regions[region].insts;
    let mut needs: HashMap<InstId, Vec<InstId>> = HashMap::new();
    let mut used = HashMap::new();
    for &id in insts {
        let inst = &function.insts[id];
        let mut args = inst.args.clone();
        if let InstKind::If { then, otherwise } = inst.kind {
            free_uses(function, then, &mut args);
            free_uses(function, otherwise, &mut args);
            // The condition is the `IF`'s operand, so it is computed last, on top.
            args.rotate_left(inst.args.len());
        }
        let local = args
            .iter()
            .filter_map(|&arg| match function.values[arg].def {
                Def::Result(def, _) if function.insts[def].region == region => Some(def),
                _ => None,
            });
        let local: Vec<InstId> = local.collect();
        for &def in &local {
            used.insert(def, true);
        }
        needs.insert(id, local);
    }
    let yields = function.regions[region].yields.iter();
    let yielded = yields.filter_map(|&value| match function.values[value].def {
        Def::Result(def, _) if function.insts[def].region == region => Some(def),
        _ => None,
    });
    let roots = insts.iter().copied().filter(|id| !used.contains_key(id));
    let roots: Vec<InstId> = roots.chain(yielded).collect();
    let mut ordered = Vec::with_capacity(insts.len());
    let mut visited = HashMap::new();
    for root in roots {
        let mut stack = vec![(root, 0)];
        while let Some((id, next)) = stack.pop() {
            if next == 0 && visited.insert(id, ()).is_some() {
                continue;
            }
            match needs[&id].get(next) {
                Some(&dep) => {
                    stack.push((id, next + 1));
                    if !visited.contains_key(&dep) {
                        stack.push((dep, 0));
                    }
                }
                None => ordered.push(id),
            }
        }
    }
    ordered
}

/// Appends the values `region` and its arms use but do not define.
fn free_uses(function: &Function, region: RegionId, uses: &mut Vec<ValueId>) {
    let mut inner = HashMap::new();
    count_uses(function, region, &mut inner);
    let mut free: Vec<ValueId> = inner
        .into_keys()
        .filter(|&value| !defined_within(function, value, region))
        .collect();
    free.sort_by_key(|value| value.index());
    uses.extend(free);
}

fn defined_within(function: &Function, value: ValueId, region: RegionId) -> bool {
    let mut at = match function.values[value].def {
        Def::Param(at, _) => at,
        Def::Result(inst, _) => function.insts[inst].region,
    };
    loop {
        if at == region {
            return true;
        }
        match function.regions[at].parent {
            Some(parent) => at = function.insts[parent].region,
            None => return false,
        }
    }
}

#[derive(Clone)]
struct Scheduler<'a> {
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

    /// A select or insert where its elements lie, if they lie in order, or on copies gathered on
    /// top, whichever is shorter.
    fn indexed(&mut self, id: InstId, out: &mut Block) -> Result {
        let mut gathered = (self.clone(), Block::new());
        gathered.0.gathered(id, &mut gathered.1)?;
        let mut placed = (self.clone(), Block::new());
        let cost = |block: &Block| (self.cost)(block.clone());
        if placed.0.in_place(id, &mut placed.1).is_ok() && cost(&placed.1) <= cost(&gathered.1) {
            gathered = placed;
        }
        *self = gathered.0;
        out.extend(gathered.1);
        Ok(())
    }

    /// Gathers the elements with the first nearest the top under the index, which is then the
    /// depth.
    fn gathered(&mut self, id: InstId, out: &mut Block) -> Result {
        let function = self.function;
        let inst = &function.insts[id];
        let select = inst.kind == InstKind::Select;
        let (taken, elements) = inst.args.split_at(if select { 1 } else { 2 });
        let mut args: Vec<ValueId> = elements.iter().rev().copied().collect();
        args.extend(taken.iter().rev());
        self.operands(&args, out)?;
        if !select {
            out.push(Item::Op(Opcode::Put));
            self.stack.truncate(self.stack.len() - args.len());
            let results: Vec<ValueId> = inst.results.iter().rev().copied().collect();
            self.define(&results, out);
            return Ok(());
        }
        out.push(Item::Op(Opcode::Pick));
        self.stack.pop();
        for depth in 0..elements.len() {
            let slot = self.stack.len() - 1 - depth;
            self.stack[slot] = self.alive(self.stack[slot]);
        }
        self.define(&inst.results, out);
        while self.stack.len() >= 2 && self.stack[self.stack.len() - 2] == Slot::Junk {
            self.remove(1, out);
        }
        Ok(())
    }

    /// Reads or writes the elements where they lie, at the index plus the first one's depth. An
    /// insert overwrites them, so only elements nothing uses later.
    fn in_place(&mut self, id: InstId, out: &mut Block) -> Result {
        let function = self.function;
        let inst = &function.insts[id];
        let select = inst.kind == InstKind::Select;
        let (taken, elements) = inst.args.split_at(if select { 1 } else { 2 });
        for element in elements {
            *self
                .remaining
                .get_mut(element)
                .ok_or("a use was not counted")? -= 1;
        }
        if !select && elements.iter().any(|element| self.remaining[element] > 0) {
            return Err("an element written in place is used later".to_string());
        }
        for (brought, &arg) in taken.iter().rev().enumerate() {
            self.bring(arg, brought, out)?;
        }
        let above = taken.len();
        let lies = |from: usize| {
            elements.iter().enumerate().all(|(k, &element)| {
                let slot = self.stack.len().checked_sub(above + from + k + 1);
                slot.is_some_and(|slot| self.stack[slot] == Slot::Value(element))
            })
        };
        let from = (0..self.stack.len()).find(|&from| lies(from));
        let from = from.ok_or("the elements do not lie in order")?;
        if from > 0 {
            out.extend([int(from), Item::Op(Opcode::Add)]);
        }
        out.push(Item::Op(if select { Opcode::Pick } else { Opcode::Put }));
        self.stack.truncate(self.stack.len() - above);
        for (k, _) in elements.iter().enumerate() {
            let slot = self.stack.len() - 1 - from - k;
            self.stack[slot] = match select {
                true => self.alive(self.stack[slot]),
                false => Slot::Value(inst.results[k]),
            };
        }
        if select {
            self.define(&inst.results, out);
        }
        Ok(())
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

    /// The push of a constant worth keeping on the stack for its later uses.
    fn shared(&self, value: ValueId) -> Option<Push> {
        let push = self.push_of(value)?;
        (!self.repush && push_bytes(&push) > 2).then_some(push)
    }

    /// The push that makes `value`, if a constant defines it.
    fn push_of(&self, value: ValueId) -> Option<Push> {
        let Def::Result(inst, _) = self.function.values[value].def else {
            return None;
        };
        match &self.function.insts[inst].kind {
            InstKind::Const(literal) => Some(Push::Literal(literal.clone())),
            InstKind::Constructor(name) => Some(Push::Constructor(name.clone())),
            InstKind::Contract { name, args } => Some(Push::Contract {
                name: name.clone(),
                args: args.clone(),
            }),
            _ => None,
        }
    }

    /// The depth of the shallowest copy of `value` among the top `within` items.
    fn depth(&self, value: ValueId, within: usize) -> Option<usize> {
        let mut slots = self.stack.iter().rev().take(within);
        slots.position(|&slot| slot == Slot::Value(value))
    }

    /// Puts `args` on top in order. A large constant used again later is pushed first, so its
    /// copies come from below the operands.
    fn operands(&mut self, args: &[ValueId], out: &mut Block) -> Result {
        let mut later: HashMap<ValueId, usize> = HashMap::new();
        for &arg in args {
            *later.entry(arg).or_default() += 1;
        }
        let mut seen = HashSet::new();
        for &arg in args {
            let later = later.get_mut(&arg).expect("counted");
            let uses = *later;
            *later -= 1;
            let first = !seen.insert(arg);
            let kept = self.remaining.get(&arg).copied().unwrap_or(0) > uses;
            let free = self.protected == 0;
            if free && !first && kept && self.depth(arg, self.stack.len()).is_none() {
                if let Some(push) = self.shared(arg) {
                    out.push(Item::Push(push));
                    self.stack.push(Slot::Value(arg));
                }
            }
        }
        for (taken, &arg) in args.iter().enumerate() {
            match self.function.values[arg].def {
                Def::Result(def, _) if self.nested.contains(&def) => {
                    self.protected += taken;
                    self.inst(def, out)?;
                    self.protected -= taken;
                    self.spend(arg)?;
                }
                _ => self.bring(arg, taken, out)?,
            }
        }
        let top = self.stack[self.stack.len() - args.len()..].iter().copied();
        if !top.eq(args.iter().map(|&arg| Slot::Value(arg))) {
            return Err(format!("the operands {args:?} are not on top"));
        }
        Ok(())
    }

    /// `args`, or for a commutative `opcode` the reverse if bringing it to the top is cheaper.
    fn cheaper_order(&mut self, opcode: Opcode, args: &[ValueId]) -> Result<Vec<ValueId>> {
        let reversed: Vec<ValueId> = args.iter().rev().copied().collect();
        if !COMMUTATIVE.contains(&opcode) || self.estimating {
            return Ok(args.to_vec());
        }
        Ok(match self.estimate(&reversed)? < self.estimate(args)? {
            true => reversed,
            false => args.to_vec(),
        })
    }

    /// The bytes that put `args` on top take, leaving the scheduler as it was. Undoing the
    /// trial rather than running it on a clone keeps a long chain of operands linear.
    fn estimate(&mut self, args: &[ValueId]) -> Result<usize> {
        let (stack, protected) = (self.stack.clone(), self.protected);
        self.estimating = true;
        let mut block = Block::new();
        let fetched = self.operands(args, &mut block);
        self.estimating = false;
        for value in mem::take(&mut self.spent) {
            *self.remaining.get_mut(&value).expect("spent") += 1;
        }
        (self.stack, self.protected) = (stack, protected);
        fetched.map(|()| (self.cost)(block))
    }

    /// Takes one use of `value`, returning the uses left.
    fn spend(&mut self, value: ValueId) -> Result<usize> {
        let remaining = self
            .remaining
            .get_mut(&value)
            .ok_or("a use was not counted")?;
        *remaining -= 1;
        if self.estimating {
            self.spent.push(value);
        }
        Ok(*remaining)
    }

    /// Moves `value` to the top for an opcode that leaves it there, so it is never copied.
    fn kept(&mut self, value: ValueId, out: &mut Block) -> Result {
        self.spend(value)?;
        let mut below = self.stack.iter().rev().skip(self.protected);
        let below = below.position(|&slot| slot == Slot::Value(value));
        match below.map(|depth| depth + self.protected) {
            Some(depth) => self.reach(depth, false, out),
            None if self.depth(value, self.protected).is_some() => {
                let depth = self.depth(value, self.protected).expect("found above");
                self.reach(depth, true, out);
            }
            None => {
                let push = self.push_of(value);
                out.push(Item::Push(
                    push.ok_or("a kept operand is not on the stack")?,
                ));
                self.stack.push(Slot::Value(value));
            }
        }
        Ok(())
    }

    /// Puts `value` on top for one use: a copy if it is used again, else the item itself.
    /// The top `taken` items are operands already brought, which stay where they are.
    fn bring(&mut self, value: ValueId, taken: usize, out: &mut Block) -> Result {
        let last = self.spend(value)? == 0;
        let push = self.push_of(value);
        let cheap = |push: &&Push| push_bytes(push) <= 2 || self.repush;
        if let Some(push) = push.as_ref().filter(cheap) {
            out.push(Item::Push(push.clone()));
            self.stack.push(Slot::Value(value));
            return Ok(());
        }
        let skipped = taken + self.protected;
        let mut below = self.stack.iter().rev().skip(skipped);
        match below.position(|&slot| slot == Slot::Value(value)) {
            Some(depth) => self.reach(depth + skipped, !last, out),
            None if self.depth(value, skipped).is_some() => {
                let depth = self.depth(value, skipped).expect("found above");
                self.reach(depth, true, out);
            }
            None => {
                let push = push.ok_or_else(|| format!("v{} is not on the stack", value.index()))?;
                out.push(Item::Push(push));
                self.stack.push(Slot::Value(value));
                // A copy kept for later uses would land among the operands already taken.
                if !last && self.protected == 0 && taken == 0 {
                    self.reach(0, true, out);
                }
            }
        }
        Ok(())
    }

    /// Copies or moves the item at `depth` to the top.
    fn reach(&mut self, depth: usize, copy: bool, out: &mut Block) {
        let slot = self.stack.len() - 1 - depth;
        let item = match copy {
            true => self.stack[slot],
            false => self.stack.remove(slot),
        };
        if copy || depth > 0 {
            out.push(int(depth));
            out.push(Item::Op(if copy { Opcode::Pick } else { Opcode::Roll }));
        }
        self.stack.push(item);
    }

    fn branch(
        &mut self,
        id: InstId,
        then: RegionId,
        otherwise: RegionId,
        out: &mut Block,
    ) -> Result {
        let inst = &self.function.insts[id];
        let mut then_uses = HashMap::new();
        count_uses(self.function, then, &mut then_uses);
        let mut else_uses = HashMap::new();
        count_uses(self.function, otherwise, &mut else_uses);
        // A constant used here and elsewhere is pushed once before the `if` rather than in each
        // place: one push plus a reach of at most 3 bytes per use.
        let elsewhere = |value: &ValueId| {
            let inside = then_uses.get(value).unwrap_or(&0) + else_uses.get(value).unwrap_or(&0);
            let both = then_uses.contains_key(value) && else_uses.contains_key(value);
            both || self.remaining.get(value).is_some_and(|&all| all > inside)
        };
        let mut shared: Vec<ValueId> = then_uses
            .keys()
            .chain(else_uses.keys())
            .filter(|value| elsewhere(value))
            .filter(|&&value| self.depth(value, self.stack.len()).is_none())
            .copied()
            .collect();
        shared.sort_by_key(|value| value.index());
        shared.dedup();
        for value in shared {
            if let Some(push) = self.shared(value).filter(|push| push_bytes(push) > 4) {
                out.push(Item::Push(push));
                self.stack.push(Slot::Value(value));
            }
        }
        self.operands(&inst.args, out)?;
        self.stack.pop();
        let without = |remaining: &HashMap<ValueId, usize>, uses: &HashMap<ValueId, usize>| {
            let mut remaining = remaining.clone();
            for (value, count) in uses {
                *remaining.get_mut(value).expect("counted") -= count;
            }
            remaining
        };
        // Only the values the arms use change in them; saving every count would cost each `if`
        // time linear in the function.
        let touched: HashSet<ValueId> = then_uses.keys().chain(else_uses.keys()).copied().collect();
        let before: HashMap<ValueId, usize> = touched
            .iter()
            .filter_map(|&v| Some((v, *self.remaining.get(&v)?)))
            .collect();
        let after = without(&without(&before, &then_uses), &else_uses);
        let restore = |remaining: &mut HashMap<ValueId, usize>, from: &HashMap<ValueId, usize>| {
            for value in &touched {
                match from.get(value) {
                    Some(&count) => remaining.insert(*value, count),
                    None => remaining.remove(value),
                };
            }
        };
        let entry = self.stack.clone();
        let on_entry: HashSet<Slot> = entry.iter().copied().collect();
        let mut arms = Vec::new();
        // Opposite an arm that only yields, the other keeps what dies in it and writes its
        // results in place, as a variable updated in one arm.
        let empty = |arm: RegionId| self.function.regions[arm].insts.is_empty();
        let keeps = empty(then) != empty(otherwise);
        for (arm, other) in [(then, &else_uses), (otherwise, &then_uses)] {
            self.stack = entry.clone();
            restore(&mut self.remaining, &without(&before, other));
            if self.keep {
                let count = |map: &HashMap<ValueId, usize>, v| map.get(&v).copied().unwrap_or(0);
                let dying = before
                    .keys()
                    .filter(|&&v| count(&before, v) > 0 && count(&after, v) == 0);
                for &v in dying.filter(|&&v| on_entry.contains(&Slot::Value(v))) {
                    *self.remaining.get_mut(&v).expect("counted") += 1;
                }
            }
            if keeps && !empty(arm) {
                let other = if arm == then { otherwise } else { then };
                for &value in &self.function.regions[other].yields {
                    if on_entry.contains(&Slot::Value(value)) {
                        *self.remaining.entry(value).or_default() += 1;
                    }
                }
            }
            let mut block = Block::new();
            self.region(arm, &mut block)?;
            let yields = self.function.regions[arm].yields.clone();
            arms.push((block, mem::take(&mut self.stack), yields));
        }
        restore(&mut self.remaining, &after);
        let live = |v: ValueId| self.remaining.get(&v).copied().unwrap_or(0) > 0;
        let mut candidates: Vec<Vec<Joined>> = Vec::new();
        for (_, stack, yields) in &arms {
            let mut natural = natural(stack, yields, &live);
            while natural.last() == Some(&Joined::Junk) {
                natural.pop();
            }
            let compact = natural
                .iter()
                .copied()
                .filter(|&slot| slot != Joined::Junk)
                .collect();
            for candidate in [natural, compact] {
                if !candidates.contains(&candidate) {
                    candidates.push(candidate);
                }
            }
        }
        let mut best: Option<(usize, Vec<Joined>, Vec<Block>)> = None;
        for target in candidates {
            let mut fits = Vec::new();
            for (_, stack, yields) in &arms {
                fits.push(self.fit(stack, yields, &target)?);
            }
            let cost = fits.iter().map(|fit| bytes(fit)).sum::<usize>();
            if best.as_ref().is_none_or(|(least, ..)| cost < *least) {
                best = Some((cost, target, fits));
            }
        }
        let (_, target, fits) = best.expect("two candidates");
        let mut blocks = arms.into_iter().zip(fits).map(|((mut block, ..), fit)| {
            block.push(Item::Loc(None));
            block.extend(fit);
            block
        });
        let (then_block, else_block) = (blocks.next().expect("then"), blocks.next().expect("else"));
        out.push(Item::If {
            then: then_block,
            otherwise: else_block,
        });
        self.stack = target
            .iter()
            .map(|slot| match *slot {
                Joined::Keep(v) => Slot::Value(v),
                Joined::Result(i) => Slot::Value(inst.results[i]),
                Joined::Junk => Slot::Junk,
            })
            .collect();
        self.drop_dead_under(out);
        Ok(())
    }

    /// The instructions that turn an arm's final `stack` into `target`, where the arm yields
    /// `yields`.
    fn fit(&self, stack: &[Slot], yields: &[ValueId], target: &[Joined]) -> Result<Block> {
        let rebuilt = self.rebuild(stack, yields, target)?;
        Ok(match self.put_in_place(stack, &wanted(yields, target)) {
            Some(put) if bytes(&put) < bytes(&rebuilt) => put,
            _ => rebuilt,
        })
    }

    fn rebuild(&self, stack: &[Slot], yields: &[ValueId], target: &[Joined]) -> Result<Block> {
        let wanted: Vec<Option<ValueId>> = target
            .iter()
            .map(|slot| match *slot {
                Joined::Keep(v) => Some(v),
                Joined::Result(i) => Some(yields[i]),
                Joined::Junk => None,
            })
            .collect();
        let wanted_values: HashSet<ValueId> = wanted.iter().flatten().copied().collect();
        let needed = |v: ValueId| wanted_values.contains(&v);
        let dead = |slot: Slot| match slot {
            Slot::Value(v) => !needed(v),
            Slot::Junk => true,
        };
        let mut prefix = 0;
        while prefix < stack.len().min(wanted.len()) {
            let fits = match wanted[prefix] {
                Some(v) => stack[prefix] == Slot::Value(v),
                None => dead(stack[prefix]),
            };
            if !fits {
                break;
            }
            prefix += 1;
        }
        let mut fitter = Scheduler {
            function: self.function,
            remaining: HashMap::new(),
            stack: stack.to_vec(),
            dfs: self.dfs,
            nested: Rc::default(),
            protected: 0,
            estimating: false,
            spent: Vec::new(),
            keep: false,
            repush: self.repush,
            cost: self.cost,
        };
        let mut out = Block::new();
        let rest = &wanted[prefix..];
        let kept: Vec<Slot> = stack[prefix..]
            .iter()
            .copied()
            .filter(|&s| !dead(s))
            .collect();
        let only_junk = rest.iter().all(Option::is_some)
            && kept
                == rest
                    .iter()
                    .map(|v| Slot::Value(v.expect("checked")))
                    .collect::<Vec<_>>();
        if only_junk {
            let mut depth = 0;
            for _ in prefix..stack.len() {
                let slot = fitter.stack.len() - 1 - depth;
                match dead(fitter.stack[slot]) {
                    true => fitter.remove(depth, &mut out),
                    false => depth += 1,
                }
            }
            return Ok(out);
        }
        let mut original = stack.len() - prefix;
        for (built, want) in rest.iter().enumerate() {
            let Some(v) = *want else {
                out.push(int(0));
                fitter.stack.push(Slot::Junk);
                continue;
            };
            if let Some(depth) = fitter.depth_below(v, built, original) {
                fitter.reach(depth, false, &mut out);
                original -= 1;
            } else if let Some(depth) = fitter.depth(v, fitter.stack.len()) {
                fitter.reach(depth, true, &mut out);
            } else {
                let push = self.push_of(v);
                let push =
                    push.ok_or_else(|| format!("v{} is missing at an `if`'s end", v.index()))?;
                out.push(Item::Push(push));
                fitter.stack.push(Slot::Value(v));
            }
        }
        for _ in 0..original {
            fitter.remove(rest.len(), &mut out);
        }
        Ok(out)
    }

    /// Turns `stack` into `wanted` by writing each top item into the slot that wants it with
    /// `OP_PUT` and dropping what no slot wants, as a value updated in place, or `None`.
    fn put_in_place(&self, stack: &[Slot], wanted: &[Option<ValueId>]) -> Option<Block> {
        let mut stack = stack.to_vec();
        let mut out = Block::new();
        let mut present: HashSet<Slot> = stack.iter().copied().collect();
        for &v in wanted.iter().flatten() {
            if present.insert(Slot::Value(v)) {
                out.push(Item::Push(self.push_of(v)?));
                stack.push(Slot::Value(v));
            }
        }
        let wanted_values: HashSet<ValueId> = wanted.iter().flatten().copied().collect();
        let fits = |stack: &[Slot], at: usize| match wanted[at] {
            Some(v) => stack[at] == Slot::Value(v),
            None => true,
        };
        let unwanted = |slot: Slot| match slot {
            Slot::Value(v) => !wanted_values.contains(&v),
            Slot::Junk => true,
        };
        while stack.len() > wanted.len() {
            let top = stack.pop().expect("longer than wanted");
            let free = (0..wanted.len())
                .find(|&at| wanted[at].map(Slot::Value) == Some(top) && unwanted(stack[at]));
            match free {
                Some(at) => {
                    out.extend([int(stack.len() - 1 - at), Item::Op(Opcode::Put)]);
                    stack[at] = top;
                }
                None => out.push(Item::Op(Opcode::Drop)),
            }
        }
        (stack.len() == wanted.len() && (0..wanted.len()).all(|at| fits(&stack, at))).then_some(out)
    }

    /// The depth of the shallowest `value` among the `original` items under the top `built`.
    fn depth_below(&self, value: ValueId, built: usize, original: usize) -> Option<usize> {
        let mut slots = self.stack.iter().rev().skip(built).take(original);
        slots
            .position(|&slot| slot == Slot::Value(value))
            .map(|i| i + built)
    }

    /// Removes the item at `depth`.
    fn remove(&mut self, depth: usize, out: &mut Block) {
        match depth {
            0 => out.push(Item::Op(Opcode::Drop)),
            1 => out.push(Item::Op(Opcode::Nip)),
            _ => {
                out.extend([int(depth), Item::Op(Opcode::Roll), Item::Op(Opcode::Drop)]);
            }
        }
        let slot = self.stack.len() - 1 - depth;
        self.stack.remove(slot);
    }
}

/// The value each slot of `target` holds, or `None` for junk.
fn wanted(yields: &[ValueId], target: &[Joined]) -> Vec<Option<ValueId>> {
    let value = |slot: &Joined| match *slot {
        Joined::Keep(v) => Some(v),
        Joined::Result(i) => Some(yields[i]),
        Joined::Junk => None,
    };
    target.iter().map(value).collect()
}

/// An arm's own end as a joined layout: each value used after the `if` once, each yield, and
/// junk elsewhere; yields not on the stack go on top.
fn natural(stack: &[Slot], yields: &[ValueId], live: &dyn Fn(ValueId) -> bool) -> Vec<Joined> {
    let mut layout = Vec::new();
    let mut kept = HashSet::new();
    let mut placed = vec![false; yields.len()];
    for &slot in stack {
        let joined = match slot {
            Slot::Value(v) if live(v) && !kept.contains(&v) => {
                kept.insert(v);
                Joined::Keep(v)
            }
            Slot::Value(v) => match (0..yields.len()).find(|&i| yields[i] == v && !placed[i]) {
                Some(i) => {
                    placed[i] = true;
                    Joined::Result(i)
                }
                None => Joined::Junk,
            },
            Slot::Junk => Joined::Junk,
        };
        layout.push(joined);
    }
    layout.extend(
        (0..yields.len())
            .filter(|&i| !placed[i])
            .map(Joined::Result),
    );
    layout
}

fn int(number: usize) -> Item {
    Item::Push(Push::Literal(Literal::Int(number.to_string())))
}

/// The bytes `push` takes in the script.
fn push_bytes(push: &Push) -> usize {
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
