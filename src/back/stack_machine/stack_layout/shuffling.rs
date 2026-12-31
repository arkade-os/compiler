//! Bringing operands to the top: copying, moving or repushing each, whichever is shorter.

use std::mem;

use super::{push_bytes, push_int, Result, Scheduler, Slot};
use crate::back::stack_machine::{Block, Item, Push};
use crate::middle::ir::{Def, InstId, InstKind, ValueId};
use crate::vm::Opcode;

/// The longest push made again at each use rather than copied: a copy costs up to 2 bytes, and
/// the slot it holds deepens every reach past it. On the corpus 2 is 0.37% longer and 4 no
/// shorter; trying both 2 and 3 saves 0.03% more at twice the strategies.
const REPUSHED_BYTES: usize = 3;

impl Scheduler<'_> {
    /// A select or insert where its elements lie, if they lie in order, or on copies gathered on
    /// top, whichever is shorter.
    pub(super) fn indexed(&mut self, id: InstId, out: &mut Block) -> Result {
        let mut gathered = (self.clone(), Block::new());
        gathered.0.gather(id, &mut gathered.1)?;
        let mut placed = (self.clone(), Block::new());
        let placed = placed
            .0
            .in_place(id, &mut placed.1)
            .is_ok()
            .then_some(placed);
        let ways = placed.into_iter().chain([gathered]);
        let (scheduler, block) = (self.choice)
            .pick(ways, |cost, (_, block)| cost(block))
            .expect("gathering applies");
        *self = scheduler;
        out.extend(block);
        Ok(())
    }

    /// Gathers the elements with the first nearest the top under the index, which is then the
    /// depth.
    pub(super) fn gather(&mut self, id: InstId, out: &mut Block) -> Result {
        let function = self.function;
        let inst = &function.insts[id];
        let select = inst.kind == InstKind::Select;
        let (taken, elements) = inst.args.split_at(if select { 1 } else { 2 });
        if select {
            return self.gather_rows(id, out);
        }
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
            self.stack[slot] = self.or_junk(self.stack[slot]);
        }
        self.define(&inst.results, out);
        while self.stack.len() >= 2 && self.stack[self.stack.len() - 2] == Slot::Junk {
            self.remove(1, out);
        }
        Ok(())
    }

    /// A row select one column at a time, each gathered or read where it lies, whichever is
    /// shorter, on a copy of the index but the last.
    fn gather_rows(&mut self, id: InstId, out: &mut Block) -> Result {
        let inst = &self.function.insts[id];
        let (index, elements) = inst.args.split_first().expect("an index");
        let width = inst.results.len();
        if let Def::Result(def, _) = self.function.values[*index].def {
            if self.nested(def) && self.depth(*index, self.stack.len()).is_none() {
                self.nested_inst(def, out)?;
            }
        }
        let live = self.live_columns(id);
        for (read, &at) in live.iter().enumerate() {
            let column: Vec<ValueId> = elements.iter().skip(at).step_by(width).copied().collect();
            let last = read + 1 == live.len();
            let mut gathered = (self.clone(), Block::new());
            gathered.0.column(
                *index,
                &column,
                inst.results[at],
                last,
                false,
                &mut gathered.1,
            )?;
            let mut placed = (self.clone(), Block::new());
            let lies =
                placed
                    .0
                    .column(*index, &column, inst.results[at], last, true, &mut placed.1);
            let ways = lies.is_ok().then_some(placed).into_iter().chain([gathered]);
            let (scheduler, block) = (self.choice)
                .pick(ways, |cost, (_, block)| cost(block))
                .expect("gathering applies");
            *self = scheduler;
            out.extend(block);
        }
        Ok(())
    }

    /// One column of a row select, gathered on top or read where it lies.
    fn column(
        &mut self,
        index: ValueId,
        column: &[ValueId],
        result: ValueId,
        last: bool,
        in_place: bool,
        out: &mut Block,
    ) -> Result {
        if !in_place {
            for &element in column.iter().rev() {
                self.operands(&[element], out)?;
                self.protected += 1;
            }
            self.protected -= column.len();
        } else {
            for &element in column {
                self.spend(element)?;
            }
        }
        let above = if in_place { 0 } else { column.len() };
        if last {
            self.bring(index, above, out)?;
        } else {
            match (self.depth(index, self.stack.len()), self.push_of(index)) {
                (Some(depth), _) => self.pick_or_roll(depth, true, out),
                (None, Some(push)) => {
                    out.push(Item::Push(push));
                    self.stack.push(Slot::Value(index));
                }
                (None, None) => return Err("a row's index is not on the stack".to_string()),
            }
        }
        let from = match in_place {
            false => 0,
            true => {
                let lies = |from: usize| {
                    column.iter().enumerate().all(|(k, &element)| {
                        let slot = self.stack.len().checked_sub(from + k + 2);
                        slot.is_some_and(|slot| self.stack[slot] == Slot::Value(element))
                    })
                };
                (0..self.stack.len())
                    .find(|&from| lies(from))
                    .ok_or("the column does not lie in order")?
            }
        };
        if from > 0 {
            out.extend([push_int(from), Item::Op(Opcode::Add)]);
        }
        out.push(Item::Op(Opcode::Pick));
        self.stack.pop();
        for k in 0..column.len() {
            let slot = self.stack.len() - 1 - from - k;
            self.stack[slot] = self.or_junk(self.stack[slot]);
        }
        self.define(&[result], out);
        while !in_place && self.stack.len() >= 2 && self.stack[self.stack.len() - 2] == Slot::Junk {
            self.remove(1, out);
        }
        Ok(())
    }

    /// The columns of row select `id` whose results are read, each element of the others spent
    /// unread; the first column if none is, so the index is still taken. Nested elements are
    /// never skipped, so whatever computing them checks still runs.
    fn live_columns(&mut self, id: InstId) -> Vec<usize> {
        let inst = &self.function.insts[id];
        let width = inst.results.len();
        let nested = |value: &ValueId| match self.function.values[*value].def {
            Def::Result(def, _) => self.nested(def),
            Def::Param(..) => false,
        };
        let skipped = |at: usize| {
            self.left(inst.results[at]) == 0
                && !inst.args[1..].iter().skip(at).step_by(width).any(nested)
        };
        let mut live: Vec<usize> = (0..width).filter(|&at| !skipped(at)).collect();
        if live.is_empty() {
            live.push(0);
        }
        for at in (0..width).filter(|at| !live.contains(at)) {
            for &element in inst.args[1..].iter().skip(at).step_by(width) {
                self.spend(element).expect("counted");
            }
        }
        live
    }

    /// Reads or writes the elements where they lie, at the index plus the first one's depth. An
    /// insert overwrites them, so only elements nothing uses later.
    pub(super) fn in_place(&mut self, id: InstId, out: &mut Block) -> Result {
        let function = self.function;
        let inst = &function.insts[id];
        let select = inst.kind == InstKind::Select;
        let (taken, elements) = inst.args.split_at(if select { 1 } else { 2 });
        for element in elements {
            *self
                .remaining
                .get_mut(element.index())
                .ok_or("a use was not counted")? -= 1;
        }
        if !select && elements.iter().any(|&element| self.left(element) > 0) {
            return Err("an element written in place is used later".to_string());
        }
        for (brought, &arg) in taken.iter().rev().enumerate() {
            self.bring(arg, brought, out)?;
        }
        let above = taken.len();
        let width = if select { inst.results.len() } else { 1 };
        // Each row lies `stride` items below the one before it; with slots, a column of an array
        // of structs lies further apart than its width.
        let depth = |from: usize, stride: usize, k: usize| from + k / width * stride + k % width;
        let holds = |at: usize, element: ValueId| {
            let slot = self.stack.len().checked_sub(above + at + 1);
            slot.is_some_and(|slot| self.stack[slot] == Slot::Value(element))
        };
        let lies = |from: usize, stride: usize| {
            let mut elements = elements.iter().enumerate();
            elements.all(|(k, &element)| holds(depth(from, stride, k), element))
        };
        let strides = |from: usize| -> Vec<usize> {
            match elements.get(width) {
                Some(&next) if self.slots => (from + width..self.stack.len())
                    .filter(|&at| holds(at, next))
                    .map(|at| at - from)
                    .collect(),
                _ => vec![width],
            }
        };
        let placed = (0..self.stack.len())
            .filter(|&from| holds(from, elements[0]))
            .find_map(|from| Some((from, strides(from).into_iter().find(|&s| lies(from, s))?)));
        let (from, stride) = placed.ok_or("the elements do not lie in order")?;
        if stride > 1 {
            out.extend([push_int(stride), Item::Op(Opcode::Mul)]);
        }
        let live: Vec<usize> = (0..width)
            .filter(|&at| width == 1 || self.left(inst.results[at]) > 0)
            .collect();
        let live = if live.is_empty() { vec![0] } else { live };
        for (read, &column) in live.iter().enumerate() {
            let last = read + 1 == live.len();
            match last {
                false => out.extend([push_int(read), Item::Op(Opcode::Pick)]),
                true if read > 0 => out.extend([push_int(read), Item::Op(Opcode::Roll)]),
                true => {}
            }
            // Above the elements: the scaled index unless taken, then the columns read so far.
            let offset = from + column + read + usize::from(!last);
            if offset > 0 {
                out.extend([push_int(offset), Item::Op(Opcode::Add)]);
            }
            out.push(Item::Op(if select { Opcode::Pick } else { Opcode::Put }));
        }
        self.stack.truncate(self.stack.len() - above);
        for (k, _) in elements.iter().enumerate() {
            let slot = self.stack.len() - 1 - depth(from, stride, k);
            self.stack[slot] = match select {
                true => self.or_junk(self.stack[slot]),
                false => Slot::Value(inst.results[k]),
            };
        }
        if select {
            let read: Vec<ValueId> = live.iter().map(|&at| inst.results[at]).collect();
            self.define(&read, out);
        }
        Ok(())
    }

    /// The push of a constant worth keeping on the stack for its later uses. A constructor value
    /// is kept even under `repush`: the script size check counts a variable-width one as its
    /// shortest push, so it could not see what a push at each use adds.
    pub(super) fn reusable_push(&self, value: ValueId) -> Option<Push> {
        let push = self.push_of(value)?;
        let repushed = self.repush && !matches!(push, Push::Constructor(_));
        (!repushed && push_bytes(&push) > REPUSHED_BYTES).then_some(push)
    }

    /// The push that makes `value`, if a constant defines it.
    pub(super) fn push_of(&self, value: ValueId) -> Option<Push> {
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
    pub(super) fn depth(&self, value: ValueId, within: usize) -> Option<usize> {
        let mut slots = self.stack.iter().rev().take(within);
        slots.position(|&slot| slot == Slot::Value(value))
    }

    /// Puts `args` on top in order. A large constant used again later is pushed first, so its
    /// copies come from below the operands.
    pub(super) fn operands(&mut self, args: &[ValueId], out: &mut Block) -> Result {
        if self.protected == 0 {
            let mut kept = Vec::new();
            self.nested_constructors(args, false, &mut kept);
            for (value, name) in kept {
                out.push(Item::Push(Push::Constructor(name)));
                self.stack.push(Slot::Value(value));
            }
        }
        for (at, &arg) in args.iter().enumerate() {
            // Kept past these operands, cheapest check first: each use here is not.
            let kept = |taken: usize| self.left(arg) > taken;
            if self.protected == 0
                && kept(1)
                && !args[..at].contains(&arg)
                && kept(args[at..].iter().filter(|&&other| other == arg).count())
                && self.depth(arg, self.stack.len()).is_none()
            {
                if let Some(push) = self.reusable_push(arg) {
                    out.push(Item::Push(push));
                    self.stack.push(Slot::Value(arg));
                }
            }
        }
        for (taken, &arg) in args.iter().enumerate() {
            match self.function.values[arg].def {
                Def::Result(def, 1..) if self.nested(def) => {}
                Def::Result(def, _) if self.nested(def) => {
                    self.protected += taken;
                    self.nested_inst(def, out)?;
                    self.protected -= taken;
                    let function = self.function;
                    for &result in &function.insts[def].results {
                        if self.left(result) > 0 {
                            self.spend(result)?;
                        }
                    }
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

    /// The constructor values read again later that the operands nested under `args` read: among
    /// operands already taken no copy of one can be kept, so each is pushed before the operands
    /// are taken.
    fn nested_constructors(
        &self,
        args: &[ValueId],
        nested: bool,
        kept: &mut Vec<(ValueId, String)>,
    ) {
        for &arg in args {
            let Def::Result(def, _) = self.function.values[arg].def else {
                continue;
            };
            match &self.function.insts[def].kind {
                InstKind::Constructor(name) => {
                    let absent = self.depth(arg, self.stack.len()).is_none();
                    let new = !kept.iter().any(|&(value, _)| value == arg);
                    if nested && self.left(arg) > 1 && absent && new {
                        kept.push((arg, name.clone()));
                    }
                }
                _ if self.nested(def) => {
                    self.nested_constructors(&self.function.insts[def].args, true, kept)
                }
                _ => {}
            }
        }
    }

    /// `opcode` on `args`, or the opcode that swaps them on the reverse if bringing it to the
    /// top is cheaper.
    pub(super) fn cheaper_order(
        &mut self,
        opcode: Opcode,
        args: &[ValueId],
    ) -> Result<(Opcode, Vec<ValueId>)> {
        let Some(swapped) = opcode.swapped().filter(|_| !self.estimating) else {
            return Ok((opcode, args.to_vec()));
        };
        let reversed: Vec<ValueId> = args.iter().rev().copied().collect();
        let trials = [self.estimate(args)?, self.estimate(&reversed)?];
        let ways = [(opcode, args.to_vec()), (swapped, reversed)]
            .into_iter()
            .zip(trials);
        let (order, _) = (self.choice)
            .pick(ways, |cost, (_, block)| cost(block))
            .expect("two orders");
        Ok(order)
    }

    /// What puts `args` on top, leaving the scheduler as it was. Undoing the trial rather than
    /// running it on a clone keeps a long chain of operands linear.
    pub(super) fn estimate(&mut self, args: &[ValueId]) -> Result<Block> {
        let (stack, protected) = (self.stack.clone(), self.protected);
        self.estimating = true;
        let mut block = Block::new();
        let fetched = self.operands(args, &mut block);
        self.estimating = false;
        for value in mem::take(&mut self.spent) {
            self.remaining[value.index()] += 1;
        }
        // Restored into its own buffer, which keeps the room it grew.
        self.stack.clone_from(&stack);
        self.protected = protected;
        fetched.map(|()| block)
    }

    /// Takes one use of `value`, returning the uses left.
    pub(super) fn spend(&mut self, value: ValueId) -> Result<usize> {
        let remaining = self
            .remaining
            .get_mut(value.index())
            .ok_or("a use was not counted")?;
        *remaining -= 1;
        if self.estimating {
            self.spent.push(value);
        }
        Ok(*remaining)
    }

    /// Moves `value` to the top for an opcode that leaves it there, so it is never copied.
    pub(super) fn bring_for_size(&mut self, value: ValueId, out: &mut Block) -> Result {
        self.spend(value)?;
        let mut below = self.stack.iter().rev().skip(self.protected);
        let below = below.position(|&slot| slot == Slot::Value(value));
        match below.map(|depth| depth + self.protected) {
            Some(depth) => self.pick_or_roll(depth, false, out),
            None if self.depth(value, self.protected).is_some() => {
                let depth = self.depth(value, self.protected).expect("found above");
                self.pick_or_roll(depth, true, out);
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
    pub(super) fn bring(&mut self, value: ValueId, taken: usize, out: &mut Block) -> Result {
        let last = self.spend(value)? == 0;
        let cheap = |push: &Push| {
            push_bytes(push) <= REPUSHED_BYTES
                || self.repush && !matches!(push, Push::Constructor(_))
        };
        let push = match self.push_of(value) {
            Some(push) if cheap(&push) => {
                out.push(Item::Push(push));
                self.stack.push(Slot::Value(value));
                return Ok(());
            }
            push => push,
        };
        let skipped = taken + self.protected;
        let mut below = self.stack.iter().rev().skip(skipped);
        match below.position(|&slot| slot == Slot::Value(value)) {
            Some(depth) if last => self.pick_or_roll(depth + skipped, false, out),
            // A copy moves nothing, so it may come from an operand already taken.
            Some(_) => {
                let nearest = self.depth(value, self.stack.len()).expect("found below");
                self.pick_or_roll(nearest, true, out);
            }
            None if self.depth(value, skipped).is_some() => {
                let depth = self.depth(value, skipped).expect("found above");
                self.pick_or_roll(depth, true, out);
            }
            None => {
                let push = push.ok_or_else(|| format!("v{} is not on the stack", value.index()))?;
                out.push(Item::Push(push));
                self.stack.push(Slot::Value(value));
                // A copy kept for later uses would land among the operands already taken.
                if !last && self.protected == 0 && taken == 0 {
                    self.pick_or_roll(0, true, out);
                }
            }
        }
        Ok(())
    }

    /// Copies or moves the item at `depth` to the top.
    pub(super) fn pick_or_roll(&mut self, depth: usize, copy: bool, out: &mut Block) {
        let slot = self.stack.len() - 1 - depth;
        let item = match copy {
            true => self.stack[slot],
            false => self.stack.remove(slot),
        };
        if copy || depth > 0 {
            out.push(push_int(depth));
            out.push(Item::Op(if copy { Opcode::Pick } else { Opcode::Roll }));
        }
        self.stack.push(item);
    }

    /// Removes the item at `depth`.
    pub(super) fn remove(&mut self, depth: usize, out: &mut Block) {
        match depth {
            0 => out.push(Item::Op(Opcode::Drop)),
            1 => out.push(Item::Op(Opcode::Nip)),
            _ => {
                out.extend([
                    push_int(depth),
                    Item::Op(Opcode::Roll),
                    Item::Op(Opcode::Drop),
                ]);
            }
        }
        let slot = self.stack.len() - 1 - depth;
        self.stack.remove(slot);
    }
}
