//! Arkade Script: the stack machine's program for a function, printed as the assembly the
//! artifact holds.

#[cfg(test)]
mod tests;

use crate::back::stack_machine::{group_input, peephole, stack_layout, validation};
use crate::back::stack_machine::{Block, Item, Push, OVERFLOW};
use crate::diagnostics::Span;
use crate::front::program::FileId;
use crate::middle::ir::{Function, Literal, Origin};
use crate::vm::assembly::Op;
use crate::vm::limits::MAX_STACK_ITEMS;
use crate::vm::Opcode;
use crate::CompileOptions;

#[cfg(test)]
pub(crate) use crate::back::stack_machine::validation::equivalent;

/// A block's size in Arkade Script: its bytes after peephole.
pub(crate) fn cost(block: Block) -> usize {
    stack_layout::bytes(&peephole::peephole(block))
}

/// The Arkade Script for `function`, checked against it: the shortest order after peephole, or
/// without `optimize` the one order that follows the source.
pub(crate) fn compile(function: &Function, options: CompileOptions) -> Result<Script, String> {
    let block = match options.optimize {
        true => match stack_layout::schedule(function, false, &cost) {
            Err(error) if error == OVERFLOW => stack_layout::schedule(function, true, &cost),
            block => block,
        }
        .map(peephole::peephole)?,
        false => stack_layout::schedule_in(function, stack_layout::Order::SOURCE, &cost)?,
    };
    let peak = validation::checked_peak(function, &block)?;
    if options.optimize && peak > MAX_STACK_ITEMS {
        let block = match stack_layout::schedule(function, true, &cost) {
            Err(error) if error == OVERFLOW => return Ok(Script { block, peak }),
            repushed => peephole::peephole(repushed?),
        };
        let repushed = validation::checked_peak(function, &block)?;
        if repushed < peak {
            return Ok(Script {
                block,
                peak: repushed,
            });
        }
    }
    Ok(Script { block, peak })
}

pub(crate) struct Script {
    pub(crate) block: Block,
    /// The most items on the main and alt stacks at once.
    pub(crate) peak: usize,
}

/// A run of asm tokens, `[first, past last]`, and the statement they come from.
pub(crate) type Run = ([usize; 2], (FileId, Span));

/// `block` as assembly tokens, spelled as the artifact holds them.
pub(crate) fn print(block: &[Item]) -> String {
    asm(block).0.join(" ")
}

/// `block`'s tokens and their runs.
pub(crate) fn asm(block: &[Item]) -> (Vec<String>, Vec<Run>) {
    let ops = ops(block);
    let mut runs: Vec<Run> = Vec::new();
    for (index, (_, origin)) in ops.iter().enumerate() {
        let Some(origin) = *origin else {
            continue;
        };
        match runs.last_mut() {
            Some((run, last)) if *last == origin && run[1] == index => run[1] += 1,
            _ => runs.push(([index, index + 1], origin)),
        }
    }
    (ops.iter().map(|(op, _)| op.spell()).collect(), runs)
}

/// `block` as the artifact's instructions, each with the statement it comes from.
pub(crate) fn ops(block: &[Item]) -> Vec<(Op, Origin)> {
    let mut asm = Asm::default();
    asm.block(block);
    asm.ops
}

#[derive(Default)]
struct Asm {
    ops: Vec<(Op, Origin)>,
    at: Origin,
}

impl Asm {
    fn op(&mut self, op: impl Into<Op>) {
        self.ops.push((op.into(), self.at));
    }

    fn block(&mut self, block: &[Item]) {
        for item in block {
            match item {
                Item::Push(Push::Literal(Literal::Int(number))) => {
                    match number.parse().ok().and_then(Opcode::small_int) {
                        Some(opcode) => self.op(opcode),
                        None => self.op(Op::Push(number.clone())),
                    }
                }
                Item::Push(Push::Literal(Literal::Bytes(bytes))) if bytes.is_empty() => {
                    self.op(Opcode::Int0);
                }
                Item::Push(Push::Literal(Literal::Bytes(bytes))) => {
                    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
                    self.op(Op::Push(format!("0x{hex}")));
                }
                Item::Push(Push::Constructor(name)) => self.op(Op::Param(name.clone())),
                Item::Push(Push::Contract { name, args }) => self.op(Op::Contract {
                    name: name.clone(),
                    args: args.iter().map(|arg| vec![Op::Push(arg.clone())]).collect(),
                }),
                Item::Op(opcode) => self.op(*opcode),
                Item::Loc(origin) => self.at = *origin,
                Item::GroupInput { field } => self.block(&group_input(*field)),
                Item::If { then, otherwise } => {
                    let at = self.at;
                    self.op(Opcode::If);
                    self.block(then);
                    self.at = at;
                    if !otherwise.is_empty() {
                        self.op(Opcode::Else);
                        self.block(otherwise);
                        self.at = at;
                    }
                    self.op(Opcode::EndIf);
                }
            }
        }
    }
}
