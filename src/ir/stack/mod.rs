//! Arkade Script as a tree whose `if`s hold their arms. The scheduler builds it from the IR,
//! `simulate` checks it against the IR, and it prints as the assembly the artifact holds.

mod peephole;
mod schedule;
mod simulate;
#[cfg(test)]
mod tests;

use super::{Function, Literal};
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
    If { then: Block, otherwise: Block },
}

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
    let mut tokens = Vec::new();
    tokenize(block, &mut tokens);
    tokens.join(" ")
}

fn tokenize(block: &[Item], tokens: &mut Vec<String>) {
    for item in block {
        match item {
            Item::Push(Push::Literal(Literal::Int(number))) => {
                let small = number.parse().ok().and_then(Opcode::small_int);
                tokens.push(small.map_or_else(|| number.clone(), |op| op.name().to_string()));
            }
            Item::Push(Push::Literal(Literal::Bytes(bytes))) => {
                let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
                tokens.push(format!("0x{hex}"));
            }
            Item::Push(Push::Constructor(name)) => tokens.push(format!("<{name}>")),
            Item::Push(Push::Contract { name, args }) => {
                tokens.push(format!("<CONTRACT:{name}({})>", args.join(",")));
            }
            Item::Op(opcode) => tokens.push(opcode.name().to_string()),
            Item::If { then, otherwise } => {
                tokens.push(Opcode::If.name().to_string());
                tokenize(then, tokens);
                if !otherwise.is_empty() {
                    tokens.push(Opcode::Else.name().to_string());
                    tokenize(otherwise, tokens);
                }
                tokens.push(Opcode::EndIf.name().to_string());
            }
        }
    }
}
