//! The layout both arms of an `if` end on, and the instructions that bring each arm to it.
//! The candidates and their costs follow solc:
//! https://github.com/argotorg/solidity/blob/develop/libyul/backends/evm/StackLayoutGenerator.h

use std::mem;
use std::rc::Rc;

use super::{push_bytes, push_int, size, ArmUses, Join, Result, Scheduler, Slot};
use crate::back::stack_machine::{Block, Item};
use crate::middle::ir::{Def, InstId, InstKind, RegionId, ValueId};
use crate::vm::Opcode;

/// A slot of the layout both arms of an `if` end on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Joined {
    /// A value from before the `if` that is used after it.
    LiveThrough(ValueId),
    /// The `if`'s result at this index.
    Result(usize),
    Junk,
}

/// The value each slot of `target` holds, or `None` for junk.
pub(super) fn wanted(yields: &[ValueId], target: &[Joined]) -> Vec<Option<ValueId>> {
    let value = |slot: &Joined| match *slot {
        Joined::LiveThrough(v) => Some(v),
        Joined::Result(i) => Some(yields[i]),
        Joined::Junk => None,
    };
    target.iter().map(value).collect()
}

/// An arm's own end as a joined layout: each value used after the `if` once, each yield, and
/// junk elsewhere; yields not on the stack go on top.
pub(super) fn arm_layout(
    stack: &[Slot],
    yields: &[ValueId],
    live: &dyn Fn(ValueId) -> bool,
) -> Vec<Joined> {
    let mut layout = Vec::new();
    let mut placed = vec![false; yields.len()];
    for &slot in stack {
        let joined = match slot {
            Slot::Value(v) if live(v) && !layout.contains(&Joined::LiveThrough(v)) => {
                Joined::LiveThrough(v)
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

/// The `entry` stack with each result where a value an arm yields for it lies, as a variable
/// either arm assigns keeps its slot, and the other results on top.
pub(super) fn slotted_layout(
    entry: &[Slot],
    arms: [&[ValueId]; 2],
    live: &dyn Fn(ValueId) -> bool,
) -> Vec<Joined> {
    let results = arms[0].len();
    let mut layout = Vec::new();
    let mut placed = vec![false; results];
    for &slot in entry {
        let joined = match slot {
            Slot::Value(v) if live(v) && !layout.contains(&Joined::LiveThrough(v)) => {
                Joined::LiveThrough(v)
            }
            Slot::Value(v) => {
                let yielded = |i: usize| !placed[i] && arms.iter().any(|yields| yields[i] == v);
                match (0..results).find(|&i| yielded(i)) {
                    Some(i) => {
                        placed[i] = true;
                        Joined::Result(i)
                    }
                    None => Joined::Junk,
                }
            }
            Slot::Junk => Joined::Junk,
        };
        layout.push(joined);
    }
    layout.extend((0..results).filter(|&i| !placed[i]).map(Joined::Result));
    layout
}

/// Deeper in `if`s being tried, an `if` takes the join it chose last: each level multiplies the
/// trials by up to four, and on the corpus a fourth saves 2 bytes.
const FRESH_DEPTH: usize = 3;

impl Scheduler<'_> {
    pub(super) fn schedule_if(
        &mut self,
        id: InstId,
        then: RegionId,
        otherwise: RegionId,
        out: &mut Block,
    ) -> Result {
        let key = (id, self.stack.clone());
        let memo = self.joins.borrow();
        let reused = (self.trials >= FRESH_DEPTH)
            .then(|| memo.last.get(&id))
            .flatten();
        let chosen = memo.exact.get(&key).or(reused).copied();
        drop(memo);
        if let Some(join) = chosen {
            let mut tried = self.clone();
            let mut block = Block::new();
            if tried
                .schedule_if_as(id, then, otherwise, &mut block, join)
                .is_ok()
            {
                *self = tried;
                out.extend(block);
                return Ok(());
            }
        }
        let keeps = [false, self.keeping_may_pay(then, otherwise)];
        let holds = [false, self.holding_may_pay(id)];
        let joins = keeps
            .iter()
            .flat_map(|&keep| holds.iter().map(move |&hold| Join { keep, hold }));
        let mut best: Option<(usize, Join, Scheduler, Block)> = None;
        let mut failed = None;
        for join in joins
            .filter(|join| !join.keep || keeps[1])
            .filter(|join| !join.hold || holds[1])
        {
            let mut tried = self.clone();
            tried.trials += 1;
            let mut block = Block::new();
            match tried.schedule_if_as(id, then, otherwise, &mut block, join) {
                Ok(()) => {
                    let cost = (self.cost)(&block);
                    if best.as_ref().is_none_or(|(least, ..)| cost < *least) {
                        best = Some((cost, join, tried, block));
                    }
                }
                Err(error) => failed = failed.or(Some(error)),
            }
        }
        let (_, join, tried, block) = best.ok_or_else(|| failed.expect("one join was tried"))?;
        let mut memo = self.joins.borrow_mut();
        memo.exact.insert(key, join);
        memo.last.insert(id, join);
        drop(memo);
        let trials = self.trials;
        *self = tried;
        self.trials = trials;
        out.extend(block);
        Ok(())
    }

    /// Whether a value on the stack dies in the `if`, so holding it may differ.
    fn holding_may_pay(&self, id: InstId) -> bool {
        let touched = &self.facts.arm_uses[id.index()];
        touched.iter().any(|uses| {
            self.left(uses.value) == uses.then + uses.otherwise
                && self.stack.contains(&Slot::Value(uses.value))
        })
    }

    /// Whether keeping, opposite an arm that only yields, what that arm yields from the stack may
    /// save bytes: not when the only such value is on top, where it costs a copy and a `NIP`.
    fn keeping_may_pay(&self, then: RegionId, otherwise: RegionId) -> bool {
        let regions = &self.function.regions;
        let empty = |arm: RegionId| regions[arm].insts.is_empty();
        if empty(then) == empty(otherwise) {
            return false;
        }
        let only_yields = if empty(then) { then } else { otherwise };
        let top = self.stack.last().copied();
        (regions[only_yields].yields.iter()).any(|&value| {
            self.stack.contains(&Slot::Value(value)) && top != Some(Slot::Value(value))
        })
    }

    fn schedule_if_as(
        &mut self,
        id: InstId,
        then: RegionId,
        otherwise: RegionId,
        out: &mut Block,
        join: Join,
    ) -> Result {
        let inst = &self.function.insts[id];
        let touched = &self.facts.arm_uses[id.index()];
        // A constant used here and elsewhere is pushed once before the `if` rather than in each
        // place: one push plus a reach of at most 3 bytes per use.
        let elsewhere = |uses: &ArmUses| {
            let both = uses.then > 0 && uses.otherwise > 0;
            both || self.left(uses.value) > uses.then + uses.otherwise
        };
        let mut shared: Vec<ValueId> = (touched.iter())
            .filter(|uses| elsewhere(uses))
            .map(|uses| uses.value)
            .filter(|&value| self.depth(value, self.stack.len()).is_none())
            .collect();
        // A table an arm selects from goes first element nearest the top, to be read in place.
        for arm in [then, otherwise] {
            for &inst in &self.function.regions[arm].insts {
                let inst = &self.function.insts[inst];
                if inst.kind != InstKind::Select {
                    continue;
                }
                let at: Vec<usize> = (shared.iter().enumerate())
                    .filter(|(_, value)| inst.args[1..].contains(value))
                    .map(|(at, _)| at)
                    .collect();
                for k in 0..at.len() / 2 {
                    shared.swap(at[k], at[at.len() - 1 - k]);
                }
            }
        }
        for value in shared {
            if let Some(push) = self
                .reusable_push(value)
                .filter(|push| push_bytes(push) > 4)
            {
                out.push(Item::Push(push));
                self.stack.push(Slot::Value(value));
            }
        }
        self.operands(&inst.args, out)?;
        self.stack.pop();
        // Only the values the arms use change in them; saving every count would cost each `if`
        // time linear in the function.
        let before: Vec<usize> = touched.iter().map(|uses| self.left(uses.value)).collect();
        let after = |k: usize| before[k] - touched[k].then - touched[k].otherwise;
        let entry = self.stack.clone();
        let on_entry = |value: ValueId| entry.contains(&Slot::Value(value));
        let mut arms = Vec::new();
        // Opposite an arm that only yields, the other keeps what dies in it and writes its
        // results in place, as a variable updated in one arm.
        let empty = |arm: RegionId| self.function.regions[arm].insts.is_empty();
        let keeps = join.keep && empty(then) != empty(otherwise);
        for arm in [then, otherwise] {
            self.stack = entry.clone();
            for (k, uses) in touched.iter().enumerate() {
                let other = if arm == then {
                    uses.otherwise
                } else {
                    uses.then
                };
                self.remaining[uses.value.index()] = before[k] - other;
            }
            if join.hold {
                // With slots, an element an insert in the arm writes over is written in place.
                let function = self.function;
                let insts = function.regions[arm]
                    .insts
                    .iter()
                    .map(|&i| &function.insts[i]);
                let inserts = insts.filter(|inst| self.slots && inst.kind == InstKind::Insert);
                let overwritten: Vec<ValueId> = inserts
                    .flat_map(|inst| inst.args[2..].iter().copied())
                    .collect();
                for (k, uses) in touched.iter().enumerate() {
                    let dying = before[k] > 0 && after(k) == 0;
                    if dying && on_entry(uses.value) && !overwritten.contains(&uses.value) {
                        self.remaining[uses.value.index()] += 1;
                    }
                }
            }
            if keeps && !empty(arm) {
                let other = if arm == then { otherwise } else { then };
                let function = self.function;
                let yields = &function.regions[arm].yields;
                // An element an insert here overwrites with the value joined in its place.
                let replaced = |at: usize, value: ValueId| match function.values[yields[at]].def {
                    Def::Result(def, k) => {
                        let inst = &function.insts[def];
                        inst.kind == InstKind::Insert && inst.args[2 + k] == value
                    }
                    Def::Param(..) => false,
                };
                for (at, &value) in function.regions[other].yields.iter().enumerate() {
                    if on_entry(value) && !replaced(at, value) {
                        self.remaining[value.index()] += 1;
                    }
                }
            }
            let mut block = Block::new();
            let floor = match self.slots {
                true => mem::replace(&mut self.floor, entry.len()),
                false => self.floor,
            };
            self.region(arm, &mut block)?;
            self.floor = floor;
            let yields = self.function.regions[arm].yields.clone();
            arms.push((block, mem::take(&mut self.stack), yields));
        }
        for (k, uses) in touched.iter().enumerate() {
            self.remaining[uses.value.index()] = after(k);
        }
        let live = |v: ValueId| self.left(v) > 0;
        let mut candidates: Vec<Vec<Joined>> = Vec::new();
        let slotted = self.slots.then(|| {
            let regions = &self.function.regions;
            let yields = [&regions[then].yields[..], &regions[otherwise].yields[..]];
            slotted_layout(&entry, yields, &live)
        });
        let ends = arms
            .iter()
            .map(|(_, stack, yields)| arm_layout(stack, yields, &live));
        for mut natural in ends.chain(slotted) {
            // With slots, the arms may also meet on the junk they got, dropped once after.
            let whole = self.slots.then(|| natural.clone());
            while natural.last() == Some(&Joined::Junk) {
                natural.pop();
            }
            let compact = natural
                .iter()
                .copied()
                .filter(|&slot| slot != Joined::Junk)
                .collect();
            for candidate in [natural, compact].into_iter().chain(whole) {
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
            let cost = fits.iter().map(|fit| size(fit)).sum::<usize>();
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
                Joined::LiveThrough(v) => Slot::Value(v),
                Joined::Result(i) => Slot::Value(inst.results[i]),
                Joined::Junk => Slot::Junk,
            })
            .collect();
        self.drop_dead(out);
        if join.hold {
            self.drop_dead_under(out);
        }
        Ok(())
    }

    /// The instructions that turn an arm's final `stack` into `target`, where the arm yields
    /// `yields`.
    pub(super) fn fit(
        &self,
        stack: &[Slot],
        yields: &[ValueId],
        target: &[Joined],
    ) -> Result<Block> {
        let wanted = wanted(yields, target);
        let rebuilt = self.rebuild(stack, &wanted)?;
        Ok(match self.put_in_place(stack, &wanted) {
            Some(put) if size(&put) < size(&rebuilt) => put,
            _ => rebuilt,
        })
    }

    /// Builds `wanted` on top of `stack` from its items and pushes, then removes the rest.
    pub(super) fn rebuild(&self, stack: &[Slot], wanted: &[Option<ValueId>]) -> Result<Block> {
        // Stacks at a join are short: a scan beats hashing them.
        let needed = |v: ValueId| wanted.contains(&Some(v));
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
            facts: self.facts,
            remaining: Vec::new(),
            stack: stack.to_vec(),
            dfs: self.dfs,
            nest: false,
            protected: 0,
            estimating: false,
            spent: Vec::new(),
            repush: self.repush,
            greedy: false,
            slots: false,
            floor: 0,
            at: None,
            cost: self.cost,
            joins: Rc::default(),
            trials: 0,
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
                out.push(push_int(0));
                fitter.stack.push(Slot::Junk);
                continue;
            };
            if let Some(depth) = fitter.depth_below(v, built, original) {
                fitter.pick_or_roll(depth, false, &mut out);
                original -= 1;
            } else if let Some(depth) = fitter.depth(v, fitter.stack.len()) {
                fitter.pick_or_roll(depth, true, &mut out);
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
    pub(super) fn put_in_place(&self, stack: &[Slot], wanted: &[Option<ValueId>]) -> Option<Block> {
        let mut stack = stack.to_vec();
        let mut out = Block::new();
        for &v in wanted.iter().flatten() {
            if !stack.contains(&Slot::Value(v)) {
                out.push(Item::Push(self.push_of(v)?));
                stack.push(Slot::Value(v));
            }
        }
        let fits = |stack: &[Slot], at: usize| match wanted[at] {
            Some(v) => stack[at] == Slot::Value(v),
            None => true,
        };
        let unwanted = |slot: Slot| match slot {
            Slot::Value(v) => !wanted.contains(&Some(v)),
            Slot::Junk => true,
        };
        while stack.len() > wanted.len() {
            let top = stack.pop().expect("longer than wanted");
            let free = (0..wanted.len())
                .find(|&at| wanted[at].map(Slot::Value) == Some(top) && unwanted(stack[at]));
            match free {
                Some(at) => {
                    out.extend([push_int(stack.len() - 1 - at), Item::Op(Opcode::Put)]);
                    stack[at] = top;
                }
                None => out.push(Item::Op(Opcode::Drop)),
            }
        }
        (stack.len() == wanted.len() && (0..wanted.len()).all(|at| fits(&stack, at))).then_some(out)
    }

    /// The depth of the shallowest `value` among the `original` items under the top `built`.
    pub(super) fn depth_below(
        &self,
        value: ValueId,
        built: usize,
        original: usize,
    ) -> Option<usize> {
        let mut slots = self.stack.iter().rev().skip(built).take(original);
        slots
            .position(|&slot| slot == Slot::Value(value))
            .map(|i| i + built)
    }
}
