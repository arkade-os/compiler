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
use crate::opcodes::Opcode;
use crate::properties::GroupIoProperty;
use crate::CompileOptions;

#[cfg(test)]
pub(crate) use simulate::equivalent;

/// The Arkade Script for `function`, checked against it: the shortest order after peephole, or
/// without `optimize` the one order that follows the source.
pub(crate) fn compile(function: &Function, options: CompileOptions) -> Result<Script, String> {
    let block = match options.optimize {
        true => peephole::peephole(schedule::schedule(function)?),
        false => schedule::schedule_in(function, schedule::Order::SOURCE)?,
    };
    let peak = simulate::checked_peak(function, &block)?;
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
    let mut asm = Asm::default();
    asm.block(block);
    (asm.tokens, asm.runs)
}

#[derive(Default)]
struct Asm {
    tokens: Vec<String>,
    runs: Vec<Run>,
    at: Origin,
}

impl Asm {
    fn token(&mut self, token: String) {
        let index = self.tokens.len();
        self.tokens.push(token);
        let Some(origin) = self.at else {
            return;
        };
        match self.runs.last_mut() {
            Some((run, last)) if *last == origin && run[1] == index => run[1] += 1,
            _ => self.runs.push(([index, index + 1], origin)),
        }
    }

    fn block(&mut self, block: &[Item]) {
        for item in block {
            match item {
                Item::Push(Push::Literal(Literal::Int(number))) => {
                    let small = number.parse().ok().and_then(Opcode::small_int);
                    self.token(small.map_or_else(|| number.clone(), |op| op.name().to_string()));
                }
                Item::Push(Push::Literal(Literal::Bytes(bytes))) => {
                    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
                    self.token(format!("0x{hex}"));
                }
                Item::Push(Push::Constructor(name)) => self.token(format!("<{name}>")),
                Item::Push(Push::Contract { name, args }) => {
                    self.token(format!("<CONTRACT:{name}({})>", args.join(",")));
                }
                Item::Op(opcode) => self.token(opcode.name().to_string()),
                Item::Loc(origin) => self.at = *origin,
                Item::GroupInput { field } => self.block(&group_input(*field)),
                Item::If { then, otherwise } => {
                    let at = self.at;
                    self.token(Opcode::If.name().to_string());
                    self.block(then);
                    self.at = at;
                    if !otherwise.is_empty() {
                        self.token(Opcode::Else.name().to_string());
                        self.block(otherwise);
                        self.at = at;
                    }
                    self.token(Opcode::EndIf.name().to_string());
                }
            }
        }
    }
}
