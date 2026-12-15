//! The layout both arms of an `if` end on, and the instructions that bring each arm to it.
//! The candidates and their costs follow solc:
//! https://github.com/argotorg/solidity/blob/develop/libyul/backends/evm/StackLayoutGenerator.h

use std::collections::{HashMap, HashSet};
use std::mem;
use std::rc::Rc;

use super::count_uses;
use super::{push_bytes, push_int, size, Result, Scheduler, Slot};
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
    let mut kept = HashSet::new();
    let mut placed = vec![false; yields.len()];
    for &slot in stack {
        let joined = match slot {
            Slot::Value(v) if live(v) && !kept.contains(&v) => {
                kept.insert(v);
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
    let mut kept = HashSet::new();
    let mut placed = vec![false; results];
    for &slot in entry {
        let joined = match slot {
            Slot::Value(v) if live(v) && !kept.contains(&v) => {
                kept.insert(v);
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

impl Scheduler<'_> {
    pub(super) fn schedule_if(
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
            if self.hold_dying {
                let count = |map: &HashMap<ValueId, usize>, v| map.get(&v).copied().unwrap_or(0);
                let dying = before
                    .keys()
                    .filter(|&&v| count(&before, v) > 0 && count(&after, v) == 0);
                // With slots, an element an insert in the arm writes over is written in place.
                let function = self.function;
                let insts = function.regions[arm]
                    .insts
                    .iter()
                    .map(|&i| &function.insts[i]);
                let inserts = insts.filter(|inst| self.slots && inst.kind == InstKind::Insert);
                let overwritten: HashSet<ValueId> = inserts
                    .flat_map(|inst| inst.args[2..].iter().copied())
                    .collect();
                let held = |v: &&ValueId| {
                    on_entry.contains(&Slot::Value(**v)) && !overwritten.contains(*v)
                };
                for &v in dying.filter(held) {
                    *self.remaining.get_mut(&v).expect("counted") += 1;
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
                    if on_entry.contains(&Slot::Value(value)) && !replaced(at, value) {
                        *self.remaining.entry(value).or_default() += 1;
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
        restore(&mut self.remaining, &after);
        let live = |v: ValueId| self.remaining.get(&v).copied().unwrap_or(0) > 0;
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
        self.drop_dead_under(out);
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
        let rebuilt = self.rebuild(stack, yields, target)?;
        Ok(match self.put_in_place(stack, &wanted(yields, target)) {
            Some(put) if size(&put) < size(&rebuilt) => put,
            _ => rebuilt,
        })
    }

    pub(super) fn rebuild(
        &self,
        stack: &[Slot],
        yields: &[ValueId],
        target: &[Joined],
    ) -> Result<Block> {
        let wanted: Vec<Option<ValueId>> = target
            .iter()
            .map(|slot| match *slot {
                Joined::LiveThrough(v) => Some(v),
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
            hold_dying: false,
            repush: self.repush,
            greedy: false,
            slots: false,
            floor: 0,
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
