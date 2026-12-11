//! The opcode rewrite table, applied to each straight run of the tree. `compile` validates the
//! rewritten script against the function, so a wrong rule fails compilation, not a spend.

use super::{Block, Item, Push};
use crate::vm::Literal;
use crate::vm::Opcode;

/// What a rule assumes of the items its window reads, the domain `tools/superopt` proves it in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Domain {
    /// Any items.
    Bytes,
    /// Minimally encoded numbers.
    Num,
    /// Numbers whose results stay under the element size.
    Int,
    /// 0 or 1.
    Bool,
}

/// A rewrite of a window of opcodes into a shorter one that leaves the same stack.
#[derive(Debug)]
pub struct Rule {
    pub domain: Domain,
    pub from: &'static [Opcode],
    pub to: &'static [Opcode],
}

/// Rules spelled as assembly: `bytes: OP_0 OP_PICK => OP_DUP;`.
macro_rules! rules {
    (@domain bytes) => { $crate::back::stack_machine::peephole::Domain::Bytes };
    (@domain num) => { $crate::back::stack_machine::peephole::Domain::Num };
    (@domain int) => { $crate::back::stack_machine::peephole::Domain::Int };
    (@domain bool) => { $crate::back::stack_machine::peephole::Domain::Bool };
    ($($domain:ident: $($from:ident)+ => $($to:ident)*;)*) => {
        &[$($crate::back::stack_machine::peephole::Rule {
            domain: rules!(@domain $domain),
            from: &[$($crate::vm::Opcode::$from),+],
            to: &[$($crate::vm::Opcode::$to),*],
        }),*]
    };
}
pub(crate) use rules;

/// Rewrites look through `Loc` markers, so the source map never changes the code; an opcode a
/// rule merges keeps the statement of the window's first.
pub(crate) fn peephole(block: Block, tables: &[&[Rule]]) -> Block {
    let mut optimized: Block = Vec::with_capacity(block.len());
    let mut marks: Vec<(usize, Item)> = Vec::new();
    for item in block {
        let item = match item {
            Item::If { then, otherwise } => Item::If {
                then: peephole(then, tables),
                otherwise: peephole(otherwise, tables),
            },
            Item::Loc(_) => {
                marks.push((optimized.len(), item));
                continue;
            }
            item => item,
        };
        optimized.push(item);
        simplify_end(&mut optimized, tables, is_opcode, |_, _, to| {
            to.iter().map(|&opcode| opcode_item(opcode)).collect()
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
fn is_opcode(item: &Item, opcode: Opcode) -> bool {
    match item {
        Item::Op(op) => *op == opcode,
        Item::Push(Push::Literal(Literal::Int(number))) => opcode
            .small_int_value()
            .is_some_and(|small| number.parse() == Ok(small)),
        _ => false,
    }
}

fn opcode_item(opcode: Opcode) -> Item {
    match opcode.small_int_value() {
        Some(number) => Item::Push(Push::Literal(Literal::Int(number.to_string()))),
        None => Item::Op(opcode),
    }
}

/// Rewrites the end of `items` until no rule matches, `replace` giving the items for a window
/// matched by `from` that the rule turns into `to`. `is` says whether an item is an opcode.
fn simplify_end<T>(
    items: &mut Vec<T>,
    tables: &[&[Rule]],
    is: impl Fn(&T, Opcode) -> bool,
    mut replace: impl FnMut(&[T], &[Opcode], &[Opcode]) -> Vec<T>,
) {
    // Every rewrite shortens the window, so this terminates.
    loop {
        let len = items.len();
        if len >= 2
            && is(&items[len - 1], Opcode::NotEqual0)
            && Opcode::ALL
                .iter()
                .any(|&op| op.pushes_bool() && is(&items[len - 2], op))
        {
            items.pop();
            continue;
        }
        let Some(Rule { from, to, .. }) = tables.iter().copied().flatten().find(|rule| {
            len >= rule.from.len()
                && items[len - rule.from.len()..]
                    .iter()
                    .zip(rule.from)
                    .all(|(item, &opcode)| is(item, opcode))
        }) else {
            return;
        };
        let replacement = replace(&items[len - from.len()..], from, to);
        items.truncate(len - from.len());
        items.extend(replacement);
    }
}
