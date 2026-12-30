//! The opcode rewrite table, applied to each straight run of the tree. `compile` validates the
//! rewritten script against the function, so a wrong rule fails compilation, not a spend.

use std::slice;

use super::stack_layout::size;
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

/// The rules of some tables by the opcode their window ends on, each in table order. A rule
/// rewrites only a window that ends the items, so only those ending on the last opcode can.
pub(crate) struct Index<'r>(Vec<(Opcode, Vec<&'r Rule>)>);

impl<'r> Index<'r> {
    pub(crate) fn new(tables: &[&'r [Rule]]) -> Index<'r> {
        let mut ends: Vec<(Opcode, Vec<&Rule>)> = Vec::new();
        for rule in tables.iter().copied().flatten() {
            let last = *rule.from.last().expect("a rule's window has an opcode");
            match ends.iter_mut().find(|(end, _)| *end == last) {
                Some((_, rules)) => rules.push(rule),
                None => ends.push((last, vec![rule])),
            }
        }
        Index(ends)
    }

    /// The rules whose window ends on `opcode`, in table order.
    fn ending_on(&self, opcode: Opcode) -> &[&'r Rule] {
        let rules = self.0.iter().find(|(end, _)| *end == opcode);
        rules.map_or(&[], |(_, rules)| rules)
    }
}

/// Rewrites look through `Loc` markers, so the source map never changes the code; an opcode a
/// rule merges keeps the statement of the window's first.
pub(crate) fn peephole(block: Block, tables: &[&[Rule]]) -> Block {
    rewrite(block, &Index::new(tables))
}

fn rewrite(block: Block, rules: &Index) -> Block {
    // Each item beside the opcode it is to the rules, worked out once.
    let mut optimized: Vec<(Option<Opcode>, Item)> = Vec::with_capacity(block.len());
    let mut marks: Vec<(usize, Item)> = Vec::new();
    for item in block {
        let item = match item {
            Item::If { then, otherwise } => Item::If {
                then: rewrite(then, rules),
                otherwise: rewrite(otherwise, rules),
            },
            Item::Loc(_) | Item::Assert(_) => {
                marks.push((optimized.len(), item));
                continue;
            }
            item => item,
        };
        optimized.push((opcode_of(&item), item));
        simplify_end(
            &mut optimized,
            rules,
            |&(op, _)| op,
            |_, _, to| {
                let pair = |&opcode| (Some(opcode), opcode_item(opcode));
                to.iter().map(pair).collect()
            },
        );
        // Marks are in order, so those past a shortened end are the last ones; they mark what
        // follows it.
        for (at, _) in marks.iter_mut().rev() {
            if *at <= optimized.len() {
                break;
            }
            *at = optimized.len();
        }
    }
    let mut marked = Vec::with_capacity(optimized.len() + marks.len());
    let mut marks = marks.into_iter().peekable();
    for (at, (_, item)) in optimized.into_iter().enumerate() {
        while let Some((_, mark)) = marks.next_if(|&(mark, _)| mark == at) {
            marked.push(mark);
        }
        marked.push(item);
    }
    marked
}

/// The bytes `peephole` with `rules` leaves of `block`, found by the same rewrites without
/// building it.
pub(crate) fn size_after(block: &[Item], rules: &Index) -> usize {
    rewritten(block, rules)
        .iter()
        .map(|token| token.bytes)
        .sum()
}

/// An item as the rules see it: the opcode it is, if any, and its bytes. An item that is an
/// opcode, as each one a rule writes, is a byte, a small number's push included.
#[derive(Clone, Copy)]
struct Token {
    opcode: Option<Opcode>,
    bytes: usize,
}

/// The items `peephole` leaves of `block`, as tokens.
fn rewritten(block: &[Item], rules: &Index) -> Vec<Token> {
    let mut tokens = Vec::with_capacity(block.len());
    for item in block {
        let opcode = opcode_of(item);
        let bytes = match item {
            Item::Loc(_) | Item::Assert(_) => continue,
            // `size` counts `OP_ELSE` only for an arm that keeps an item after a `then` with bytes.
            Item::If { then, otherwise } => {
                let then = size_after(then, rules);
                let otherwise = rewritten(otherwise, rules);
                let otherwise = match otherwise.is_empty() {
                    true => 0,
                    false => {
                        usize::from(then > 0)
                            + otherwise.iter().map(|token| token.bytes).sum::<usize>()
                    }
                };
                2 + then + otherwise
            }
            _ if opcode.is_some() => 1,
            item => size(slice::from_ref(item)),
        };
        tokens.push(Token { opcode, bytes });
        simplify_end(
            &mut tokens,
            rules,
            |token| token.opcode,
            |_, _, to| {
                let token = |&opcode| Token {
                    opcode: Some(opcode),
                    bytes: 1,
                };
                to.iter().map(token).collect()
            },
        );
    }
    tokens
}

/// The opcode `item` is to the rules, a small number's push being its opcode.
fn opcode_of(item: &Item) -> Option<Opcode> {
    match item {
        Item::Op(op) => Some(*op),
        Item::Push(Push::Literal(Literal::Int(number))) => Opcode::small_int(number.parse().ok()?),
        _ => None,
    }
}

fn opcode_item(opcode: Opcode) -> Item {
    match opcode.small_int_value() {
        Some(number) => Item::Push(Push::Literal(Literal::Int(number.to_string()))),
        None => Item::Op(opcode),
    }
}

/// Rewrites the end of `items` until no rule matches, `replace` giving the items for a window
/// matched by `from` that the rule turns into `to`. `opcode` says which opcode an item is.
fn simplify_end<T>(
    items: &mut Vec<T>,
    rules: &Index,
    opcode: impl Fn(&T) -> Option<Opcode>,
    mut replace: impl FnMut(&[T], &[Opcode], &[Opcode]) -> Vec<T>,
) {
    // Every rewrite shortens the window, so this terminates.
    loop {
        let len = items.len();
        // A window is all opcodes, so none ends on an item that is not one.
        let Some(last) = items.last().and_then(&opcode) else {
            return;
        };
        if last == Opcode::NotEqual0
            && len >= 2
            && opcode(&items[len - 2]).is_some_and(Opcode::pushes_bool)
        {
            items.pop();
            continue;
        }
        let Some(Rule { from, to, .. }) = rules.ending_on(last).iter().copied().find(|rule| {
            len >= rule.from.len()
                && items[len - rule.from.len()..]
                    .iter()
                    .zip(rule.from)
                    .all(|(item, &op)| opcode(item) == Some(op))
        }) else {
            return;
        };
        let replacement = replace(&items[len - from.len()..], from, to);
        items.truncate(len - from.len());
        items.extend(replacement);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::Opcode::{Drop, Dup, Nip, Over, Swap};

    #[test]
    fn of_the_rules_ending_on_an_opcode_the_first_in_table_order_rewrites() {
        let rule = |from, to| Rule {
            domain: Domain::Bytes,
            from,
            to,
        };
        let tables: &[&[Rule]] = &[
            &[rule(&[Swap, Drop], &[Nip])],
            &[rule(&[Over, Swap, Drop], &[Dup]), rule(&[Dup, Drop], &[])],
        ];
        let ops = |ops: &[Opcode]| -> Block { ops.iter().map(|&op| Item::Op(op)).collect() };
        for (block, left) in [
            (ops(&[Over, Swap, Drop]), ops(&[Over, Nip])),
            (ops(&[Over, Dup, Drop]), ops(&[Over])),
        ] {
            assert_eq!(size_after(&block, &Index::new(tables)), left.len());
            assert_eq!(peephole(block, tables), left);
        }
    }
}
