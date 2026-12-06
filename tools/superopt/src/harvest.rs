//! Applies learned rewrites to runs of modelled opcodes in the Arkade Script the compiler emits.

use std::collections::{HashMap, VecDeque};

use crate::vm::Token;

pub type Table = HashMap<Vec<Token>, Vec<Token>>;

/// The maximal runs of at least two tokens that `parse` recognises. Any other token, such as a
/// placeholder or `OP_IF`, ends a run: no rewrite may span it.
pub fn runs(asm: &[String], mut parse: impl FnMut(&str) -> Option<Token>) -> Vec<Vec<Token>> {
    let ops: Vec<Option<Token>> = asm.iter().map(|token| parse(token)).collect();
    ops.split(Option::is_none)
        .filter(|run| run.len() >= 2)
        .map(|run| run.iter().flatten().cloned().collect())
        .collect()
}

/// `window` with its placeholders numbered in the order they first appear, as a learned
/// rewrite numbers them, and the numbers they had.
pub fn schematic(window: &[Token]) -> (Vec<Token>, Vec<usize>) {
    let mut numbers = Vec::new();
    let rename = |token: &Token| match token {
        Token::Param(number) => {
            let known = numbers.iter().position(|other| other == number);
            Token::Param(known.unwrap_or_else(|| {
                numbers.push(*number);
                numbers.len() - 1
            }))
        }
        other => other.clone(),
    };
    (window.iter().map(rename).collect(), numbers)
}

/// The windows of at most `longest` tokens that end `script`, numbered as a learned rewrite
/// numbers them.
pub fn ends(script: &[Token], longest: usize) -> impl Iterator<Item = Vec<Token>> + '_ {
    (1..=longest.min(script.len())).map(|len| schematic(&script[script.len() - len..]).0)
}

/// `run` with the rewrites of at most `longest` tokens applied until none matches, which
/// shows `met` the script so far each time a token joins it. This terminates because every
/// rewrite shortens the script.
pub fn rewrite(
    run: &[Token],
    table: &Table,
    longest: usize,
    mut met: impl FnMut(&[Token]),
) -> Vec<Token> {
    let mut pending: VecDeque<Token> = run.iter().cloned().collect();
    let mut done: Vec<Token> = Vec::with_capacity(run.len());
    while let Some(token) = pending.pop_front() {
        done.push(token);
        met(&done);
        let matched = (1..=longest.min(done.len())).find_map(|len| {
            let (window, numbers) = schematic(&done[done.len() - len..]);
            table.get(&window).map(|rhs| (len, rhs, numbers))
        });
        if let Some((len, rhs, numbers)) = matched {
            done.truncate(done.len() - len);
            // The replacement goes back through the loop: it can complete a window that
            // starts before it.
            for token in rhs.iter().rev() {
                pending.push_front(match token {
                    Token::Param(number) => Token::Param(numbers[*number]),
                    other => other.clone(),
                });
            }
        }
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::script;
    use arkade_compiler::opcodes::Opcode::*;

    #[test]
    fn unmodelled_tokens_end_a_run() {
        let asm = [
            "OP_DUP", "OP_SWAP", "<pk>", "OP_ADD", "OP_IF", "OP_1", "OP_ADD",
        ];
        let asm: Vec<String> = asm.iter().map(ToString::to_string).collect();
        let parse = |token: &str| {
            let op = [Dup, Swap, Add, Int1].into_iter();
            op.map(Token::from).find(|op| op.to_string() == token)
        };
        assert_eq!(
            runs(&asm, parse),
            [script(&[Dup, Swap]), script(&[Int1, Add])]
        );
    }

    #[test]
    fn a_rewrite_matches_placeholders_whatever_their_numbers() {
        let param = Token::Param;
        let swapped = vec![param(0), param(1), Swap.into()];
        let table = Table::from([(swapped.clone(), vec![param(1), param(0)])]);
        let run = vec![param(4), param(2), Swap.into(), Dup.into()];
        assert!(ends(&run[..3], 3).any(|window| window == swapped));
        assert_eq!(
            rewrite(&run, &table, 3, |_| ()),
            [param(2), param(4), Dup.into()]
        );
        let same = [param(3), param(3), Swap.into()];
        assert!(ends(&same, 3).all(|window| window != swapped));
    }

    #[test]
    fn a_replacement_can_complete_an_earlier_window() {
        let table = Table::from([
            (script(&[Int1, Add]), script(&[Add1])),
            (script(&[Add1, Sub1]), vec![]),
            (script(&[Swap, Swap]), vec![]),
        ]);
        let run = script(&[Swap, Int1, Add, Sub1, Swap, Dup]);
        assert_eq!(rewrite(&run, &table, 3, |_| ()), script(&[Dup]));
    }

    #[test]
    fn rewriting_shows_the_windows_it_passes_through() {
        let table = Table::from([(script(&[Int1, Add]), script(&[Add1]))]);
        let mut met = Vec::new();
        rewrite(&script(&[Dup, Int1, Add, Sub1]), &table, 2, |done| {
            met.extend(ends(done, 2).filter(|window| window.len() == 2));
        });
        let expected = [[Dup, Int1], [Int1, Add], [Dup, Add1], [Add1, Sub1]];
        assert_eq!(met, expected.map(|window| script(&window)));
    }
}
