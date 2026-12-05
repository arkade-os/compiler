//! The emitter's rewrite table, applied to each straight run of the tree. Its rules are proven
//! in `tools/superopt`, so their output is not validated again.

use super::{simulate::small_int, Block, Item, Push};
use crate::compiler::{BOOLEAN_RESULTS, REWRITES};
use crate::ir::Literal;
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
        // Every rewrite shortens the window, so this terminates.
        loop {
            let len = optimized.len();
            if len >= 2
                && is(&optimized[len - 1], Opcode::NotEqual0)
                && BOOLEAN_RESULTS
                    .iter()
                    .any(|&op| is(&optimized[len - 2], op))
            {
                optimized.pop();
                continue;
            }
            let Some((from, to)) = REWRITES.iter().find(|(from, _)| {
                len >= from.len()
                    && optimized[len - from.len()..]
                        .iter()
                        .zip(*from)
                        .all(|(item, &opcode)| is(item, opcode))
            }) else {
                break;
            };
            optimized.truncate(len - from.len());
            optimized.extend(to.iter().map(|&opcode| emit(opcode)));
        }
    }
    optimized
}

/// Whether `item` is `opcode`, a small number's push being its opcode.
fn is(item: &Item, opcode: Opcode) -> bool {
    match item {
        Item::Op(op) => *op == opcode,
        Item::Push(Push::Literal(Literal::Int(number))) => {
            small_int(opcode).is_some_and(|small| number.parse() == Ok(small))
        }
        _ => false,
    }
}

fn emit(opcode: Opcode) -> Item {
    match small_int(opcode) {
        Some(number) => Item::Push(Push::Literal(Literal::Int(number.to_string()))),
        None => Item::Op(opcode),
    }
}
