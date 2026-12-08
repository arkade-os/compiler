//! Arkade Script as a tree whose `if`s hold their arms. The scheduler builds it from the IR,
//! `simulate` checks it against the IR, and it prints as the assembly the artifact holds.

mod peephole;
mod schedule;
mod simulate;
#[cfg(test)]
mod tests;

use super::{Function, Literal};
use crate::diagnostics::Span;
use crate::hir::FileId;
use crate::opcodes::assembly::Op;
use crate::opcodes::limits::MAX_STACK_ITEMS;
use crate::opcodes::Opcode;
use crate::properties::GroupIoProperty;
use crate::CompileOptions;

#[cfg(test)]
pub(crate) use simulate::equivalent;

/// The Arkade Script for `function`, checked against it: the shortest order after peephole, or
/// without `optimize` the one order that follows the source.
/// The error of a function whose every schedule holds more than `MAX_STACK_ITEMS` at once.
pub(crate) const OVERFLOW: &str = "every schedule overflows the stack";

pub(crate) fn compile(function: &Function, options: CompileOptions) -> Result<Script, String> {
    let block = match options.optimize {
        true => match schedule::schedule(function, false) {
            Err(error) if error == OVERFLOW => schedule::schedule(function, true),
            block => block,
        }
        .map(peephole::peephole)?,
        false => schedule::schedule_in(function, schedule::Order::SOURCE)?,
    };
    let peak = simulate::checked_peak(function, &block)?;
    if options.optimize && peak > MAX_STACK_ITEMS {
        let block = match schedule::schedule(function, true) {
            Err(error) if error == OVERFLOW => return Ok(Script { block, peak }),
            repushed => peephole::peephole(repushed?),
        };
        let repushed = simulate::checked_peak(function, &block)?;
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

pub(crate) type Block = Vec<Item>;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Item {
    Push(Push),
    Op(Opcode),
    If {
        then: Block,
        otherwise: Block,
    },
    /// Group `[group, index]`'s input record, `[type, index, amount]`, or only `field`, spelled
    /// as `group_input` spells it.
    GroupInput {
        field: Option<GroupIoProperty>,
    },
    /// The statement the items after it come from, or none for those the compiler adds, as an
    /// assembler's `.loc`; it emits no bytes.
    Loc(Origin),
}

pub(crate) type Origin = Option<(FileId, Span)>;

/// A run of asm tokens, `[first, past last]`, and the statement they come from.
pub(crate) type Run = ([usize; 2], (FileId, Span));

/// What a push puts on the stack; constructor arguments and child contracts are filled in when
/// the contract is deployed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Push {
    Literal(Literal),
    Constructor(String),
    Contract { name: String, args: Vec<String> },
}

/// A proof input's record is `[type, txid, index, amount]` and a local one's `[type, index,
/// amount]`: the txid is told apart by its size, 32, as the type is 1 or 2.
pub(super) fn group_input(field: Option<GroupIoProperty>) -> Block {
    use GroupIoProperty::{Amount, Index, Txid, Type};
    use Opcode::{
        Drop, Drop2, EndIf, Equal, EqualVerify, FromAltStack, If, InspectAssetGroup, Int0, Nip,
        Size, ToAltStack,
    };
    let lead = [Int0, InspectAssetGroup];
    let ops: &[Opcode] = match field {
        None => &[ToAltStack, ToAltStack, Size],
        Some(Amount) => &[ToAltStack, Drop, Size],
        Some(Index) => &[Drop, ToAltStack, Size],
        Some(Type | Txid) => &[Drop2, Size],
    };
    let tail: &[Opcode] = match field {
        None => &[Equal, If, Drop, EndIf, FromAltStack, FromAltStack],
        Some(Amount | Index) => &[Equal, If, Drop, EndIf, Drop, FromAltStack],
        Some(Type) => &[Equal, If, Drop, EndIf],
        Some(Txid) => &[EqualVerify, Nip],
    };
    let ops = lead.iter().chain(ops).map(|&op| Item::Op(op));
    let size = Item::Push(Push::Literal(Literal::Int("32".to_string())));
    ops.chain([size])
        .chain(tail.iter().map(|&op| Item::Op(op)))
        .collect()
}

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
