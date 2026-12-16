//! The peephole rules of Arkade Script, tried table by table and in order within each.

mod algebra;
mod shuffles;

use crate::back::stack_machine::peephole::Rule;

pub const TABLES: &[&[Rule]] = &[shuffles::RULES, algebra::RULES];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::Opcode;

    #[test]
    fn rules_shorten_and_keep_the_stack_height() {
        let height = |ops: &[Opcode]| -> isize {
            ops.iter()
                .map(|op| {
                    let (pops, pushes) = op
                        .stack_effect()
                        .unwrap_or_else(|| panic!("{op} has no effect"));
                    isize::try_from(pushes).unwrap() - isize::try_from(pops).unwrap()
                })
                .sum()
        };
        for rule in TABLES.iter().copied().flatten() {
            assert!(rule.to.len() < rule.from.len(), "{rule:?}");
            // These take their depth from an operand; the shuffle test covers them.
            if rule
                .from
                .iter()
                .any(|op| [Opcode::Pick, Opcode::Roll, Opcode::Put].contains(op))
            {
                continue;
            }
            assert_eq!(height(rule.from), height(rule.to), "{rule:?}");
        }
    }
}
