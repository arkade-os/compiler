//! Applies learned rewrites to runs of modelled opcodes in the Arkade Script the compiler emits.

use std::collections::{HashMap, VecDeque};

use arkade_compiler::opcodes::Opcode;

pub type Table = HashMap<Vec<Opcode>, Vec<Opcode>>;

/// The maximal runs of at least two opcodes that `parse` recognises. Any other token, such as a
/// push or `OP_IF`, ends a run: no rewrite may span it.
pub fn runs(asm: &[String], parse: impl Fn(&str) -> Option<Opcode>) -> Vec<Vec<Opcode>> {
    let ops: Vec<Option<Opcode>> = asm.iter().map(|token| parse(token)).collect();
    ops.split(Option::is_none)
        .filter(|run| run.len() >= 2)
        .map(|run| run.iter().flatten().copied().collect())
        .collect()
}

pub fn hits(run: &[Opcode], lhs: &[Opcode]) -> usize {
    run.windows(lhs.len().max(1))
        .filter(|window| window == &lhs)
        .count()
}

/// `run` with the rewrites applied until none matches. This terminates because every rewrite
/// shortens the script.
pub fn rewrite(run: &[Opcode], table: &Table) -> Vec<Opcode> {
    let longest = table.keys().map(Vec::len).max().unwrap_or(0);
    let mut pending: VecDeque<Opcode> = run.iter().copied().collect();
    let mut done: Vec<Opcode> = Vec::with_capacity(run.len());
    while let Some(op) = pending.pop_front() {
        done.push(op);
        let matched = (1..=longest.min(done.len()))
            .find_map(|len| table.get(&done[done.len() - len..]).map(|rhs| (len, rhs)));
        if let Some((len, rhs)) = matched {
            done.truncate(done.len() - len);
            // The replacement goes back through the loop: it can complete a window that
            // starts before it.
            for &op in rhs.iter().rev() {
                pending.push_front(op);
            }
        }
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;
    use Opcode::*;

    #[test]
    fn unmodelled_tokens_end_a_run() {
        let asm = [
            "OP_DUP", "OP_SWAP", "<pk>", "OP_ADD", "OP_IF", "OP_1", "OP_ADD",
        ];
        let asm: Vec<String> = asm.iter().map(ToString::to_string).collect();
        let parse = |token: &str| {
            [Dup, Swap, Add, Int1]
                .into_iter()
                .find(|op| op.name() == token)
        };
        assert_eq!(runs(&asm, parse), [vec![Dup, Swap], vec![Int1, Add]]);
    }

    #[test]
    fn a_replacement_can_complete_an_earlier_window() {
        let table = Table::from([
            (vec![Int1, Add], vec![Add1]),
            (vec![Add1, Sub1], vec![]),
            (vec![Swap, Swap], vec![]),
        ]);
        let run = [Swap, Int1, Add, Sub1, Swap, Dup];
        assert_eq!(rewrite(&run, &table), [Dup]);
        assert_eq!(hits(&run, &[Int1, Add]), 1);
    }
}
