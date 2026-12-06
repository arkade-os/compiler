//! The opcode rewrite table, applied to each straight run of the tree. Its rules are proven
//! in `tools/superopt`, so their output is not validated again.

use super::{Block, Item, Push};
use crate::ir::Literal;
use crate::opcodes::rewrites::simplify_end;
use crate::opcodes::Opcode;

pub(crate) fn peephole(block: Block) -> Block {
    let mut optimized: Block = Vec::with_capacity(block.len());
    for item in block {
        let item = match item {
            Item::If { then, otherwise } => Item::If {
                then: peephole(then),
                otherwise: peephole(otherwise),
            },
            item => item,
        };
        optimized.push(item);
        simplify_end(&mut optimized, is, |_, _, to| {
            to.iter().map(|&opcode| emit(opcode)).collect()
        });
    }
    optimized
}

/// Whether `item` is `opcode`, a small number's push being its opcode.
fn is(item: &Item, opcode: Opcode) -> bool {
    match item {
        Item::Op(op) => *op == opcode,
        Item::Push(Push::Literal(Literal::Int(number))) => opcode
            .pushed()
            .is_some_and(|small| number.parse() == Ok(small)),
        _ => false,
    }
}

fn emit(opcode: Opcode) -> Item {
    match opcode.pushed() {
        Some(number) => Item::Push(Push::Literal(Literal::Int(number.to_string()))),
        None => Item::Op(opcode),
    }
}
