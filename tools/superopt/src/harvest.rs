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

/// The different windows of `size` bytes in `runs`, with their placeholders numbered as a
/// learned rewrite numbers them.
pub fn windows<'a>(runs: impl IntoIterator<Item = &'a Vec<Token>>, size: usize) -> Vec<Vec<Token>> {
    let mut seen = std::collections::HashSet::new();
    let mut found = Vec::new();
    for run in runs {
        for start in 0..run.len() {
            let fits = |end: &usize| crate::vm::size(&run[start..*end]) == size;
            if let Some(end) = (start + 1..=run.len()).find(fits) {
                let (window, _) = schematic(&run[start..end]);
                if seen.insert(window.clone()) {
                    found.push(window);
                }
            }
        }
    }
    found
}

pub fn hits(run: &[Token], lhs: &[Token]) -> usize {
    run.windows(lhs.len().max(1))
        .filter(|window| schematic(window).0 == lhs)
        .count()
}

/// `run` with the rewrites applied until none matches. This terminates because every rewrite
/// shortens the script.
pub fn rewrite(run: &[Token], table: &Table) -> Vec<Token> {
    let longest = table.keys().map(Vec::len).max().unwrap_or(0);
    let mut pending: VecDeque<Token> = run.iter().cloned().collect();
    let mut done: Vec<Token> = Vec::with_capacity(run.len());
    while let Some(token) = pending.pop_front() {
        done.push(token);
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
        assert_eq!(hits(&run, &swapped), 1);
        assert_eq!(rewrite(&run, &table), [param(2), param(4), Dup.into()]);
        assert_eq!(hits(&[param(3), param(3), Swap.into()], &swapped), 0);
    }

    #[test]
    fn windows_are_counted_in_bytes_and_listed_once() {
        let wide = Token::push(&[17]);
        let run = vec![
            Dup.into(),
            wide.clone(),
            Token::Param(5),
            Dup.into(),
            wide.clone(),
            Token::Param(7),
        ];
        let found = windows([&run], 4);
        let (dup, param) = (Token::from(Dup), Token::Param(0));
        let expected = [
            vec![dup.clone(), wide.clone(), param.clone()],
            vec![wide.clone(), param.clone(), dup.clone()],
            vec![param, dup, wide],
        ];
        assert_eq!(found, expected);
    }

    #[test]
    fn a_replacement_can_complete_an_earlier_window() {
        let table = Table::from([
            (script(&[Int1, Add]), script(&[Add1])),
            (script(&[Add1, Sub1]), vec![]),
            (script(&[Swap, Swap]), vec![]),
        ]);
        let run = script(&[Swap, Int1, Add, Sub1, Swap, Dup]);
        assert_eq!(rewrite(&run, &table), script(&[Dup]));
        assert_eq!(hits(&run, &script(&[Int1, Add])), 1);
    }
}
