//! The opcode rewrite table, applied to each straight run of the tree. `compile` validates the
//! rewritten script against the function, so a wrong rule fails compilation, not a spend.

use super::{Block, Item, Push};
use crate::ir::Literal;
use crate::opcodes::rewrites::simplify_end;
use crate::opcodes::Opcode;

/// Rewrites look through `Loc` markers, so the source map never changes the code; an opcode a
/// rule merges keeps the statement of the window's first.
pub(super) fn peephole(block: Block) -> Block {
    let mut optimized: Block = Vec::with_capacity(block.len());
    let mut marks: Vec<(usize, Item)> = Vec::new();
    for item in block {
        let item = match item {
            Item::If { then, otherwise } => Item::If {
                then: peephole(then),
                otherwise: peephole(otherwise),
            },
            Item::Loc(_) => {
                marks.push((optimized.len(), item));
                continue;
            }
            item => item,
        };
        optimized.push(item);
        simplify_end(&mut optimized, is, |_, _, to| {
            to.iter().map(|&opcode| emit(opcode)).collect()
        });
        // Marks are in order, so those past a shortened end are the last ones.
        while marks.last().is_some_and(|&(at, _)| at >= optimized.len()) {
            marks.pop();
        }
    }
    let mut marked = Vec::with_capacity(optimized.len() + marks.len());
    let mut marks = marks.into_iter().peekable();
    for (at, item) in optimized.into_iter().enumerate() {
        while let Some((_, mark)) = marks.next_if(|&(mark, _)| mark == at) {
            marked.push(mark);
        }
        marked.push(item);
    }
    marked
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
