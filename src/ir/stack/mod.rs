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
use crate::CompileOptions;

#[cfg(test)]
pub(crate) use simulate::equivalent;

/// The Arkade Script for `function`, checked against it: the shortest order after peephole, or
/// without `optimize` the one order that follows the source.
pub(crate) fn compile(function: &Function, options: CompileOptions) -> Result<Block, String> {
    let script = match options.optimize {
        true => peephole::peephole(schedule::schedule(function)?),
        false => schedule::schedule_in(function, schedule::Order::SOURCE)?,
    };
    simulate::validate(function, &script)?;
    Ok(script)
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
