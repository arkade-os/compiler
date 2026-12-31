//! A block as the artifact's assembly: its tokens, and the statement each run of them comes from.

use super::stack_layout::size;
use super::{expand_group_input, Item, Push};
use crate::diagnostics::Span;
use crate::front::program::FileId;
use crate::middle::ir::Origin;
use crate::vm::assembly::Op;
use crate::vm::{Literal, Opcode};

/// A run of asm tokens, `[first, past last]`, and the statement they come from.
pub(crate) type SourceRun = ([usize; 2], (FileId, Span));

/// `block` as assembly tokens, spelled as the artifact holds them.
pub(crate) fn print(block: &[Item]) -> String {
    tokens_and_runs(block).0.join(" ")
}

/// `block`'s tokens and their runs.
pub(crate) fn tokens_and_runs(block: &[Item]) -> (Vec<String>, Vec<SourceRun>) {
    let ops = ops(block);
    let mut runs: Vec<SourceRun> = Vec::new();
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

/// The index in [`ops`] of each test assertion's check, with its `require`'s statement.
pub(crate) fn asserts(block: &[Item]) -> Vec<(usize, (FileId, Span))> {
    let mut asm = Asm::default();
    asm.block(block);
    asm.asserts
}

#[derive(Default)]
struct Asm {
    ops: Vec<(Op, Origin)>,
    at: Origin,
    asserts: Vec<(usize, (FileId, Span))>,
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
                Item::Assert(statement) => self.asserts.push((self.ops.len(), *statement)),
                Item::GroupInput { field } => self.block(&expand_group_input(*field)),
                Item::If { then, otherwise } if size(then) == 0 && !otherwise.is_empty() => {
                    let at = self.at;
                    self.op(Opcode::NotIf);
                    self.block(otherwise);
                    self.at = at;
                    self.op(Opcode::EndIf);
                }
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
