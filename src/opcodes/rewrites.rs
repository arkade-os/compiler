//! What the optimizers know about opcodes: which results are 0 or 1, which operands commute, and
//! the rewrite table, whose rules `tools/superopt` proves.

use super::Opcode;

/// Opcodes that leave a minimal 0 or 1, which `NotEqual0` returns unchanged.
pub(crate) const BOOLEAN_RESULTS: [Opcode; 13] = [
    Opcode::Equal,
    Opcode::NumEqual,
    Opcode::NumNotEqual,
    Opcode::LessThan,
    Opcode::LessThanOrEqual,
    Opcode::GreaterThan,
    Opcode::GreaterThanOrEqual,
    Opcode::Not,
    Opcode::NotEqual0,
    Opcode::BoolAnd,
    Opcode::BoolOr,
    Opcode::CheckSig,
    Opcode::CheckSigFromStack,
];

/// Rewrites of the output's last tokens, tried in order. A leading token that only guards a
/// rewrite reappears in its replacement.
pub(crate) const REWRITES: &[(&[Opcode], &[Opcode])] = {
    use Opcode::{
        Add, Add1, CheckSig, CheckSigVerify, Drop, Drop2, Dup, Dup2, Dup3, Equal, EqualVerify,
        InspectInputPacket, InspectPacket, Int0, Int1, Int2, Int3, Int4, Int5, Nip, Not, NotEqual0,
        NumEqual, NumEqualVerify, Over, Over2, Pick, Put, Roll, Rot, Rot2, Swap, Swap2, Verify,
    };
    &[
        (&[Int0, Pick], &[Dup]),
        (&[Dup, Swap], &[Dup]),
        (&[Int0, Put], &[Nip]),
        (&[Int1, Pick], &[Over]),
        (&[Int0, Roll], &[]),
        (&[Swap, Swap], &[]),
        (&[Int1, Roll], &[Swap]),
        (&[Int2, Roll], &[Rot]),
        (&[Swap, Drop], &[Nip]),
        (&[Drop, Drop], &[Drop2]),
        (&[Over, Over], &[Dup2]),
        (&[Dup, Int2, Pick], &[Dup2, Swap]),
        (&[Int2, Pick, Over], &[Dup3, Nip]),
        (&[Int2, Pick, Int4, Pick], &[Over2, Swap]),
        (&[Rot, Swap, Rot], &[Swap]),
        (&[Rot, Int3, Roll], &[Swap2, Swap]),
        (&[Int3, Roll, Int3, Roll], &[Swap2]),
        (&[Int4, Roll, Int5, Roll], &[Rot2, Swap]),
        (&[Int1, Add], &[Add1]),
        (&[Int1, Add1], &[Int2]),
        (&[Int1, Verify], &[]),
        (&[Equal, Verify], &[EqualVerify]),
        (&[NumEqual, Verify], &[NumEqualVerify]),
        (&[Dup, EqualVerify], &[Drop]),
        // Packet lookups push a 0 or 1 presence flag.
        (
            &[InspectPacket, Int1, EqualVerify],
            &[InspectPacket, Verify],
        ),
        (
            &[InspectInputPacket, Int1, EqualVerify],
            &[InspectInputPacket, Verify],
        ),
        (&[CheckSig, Verify], &[CheckSigVerify]),
        (&[Not, Not], &[NotEqual0]),
        (&[NotEqual0, Not], &[Not]),
    ]
};

/// Opcodes whose result does not depend on the order of their operands.
pub(crate) const COMMUTATIVE: [Opcode; 14] = [
    Opcode::Add,
    Opcode::Mul,
    Opcode::BoolAnd,
    Opcode::BoolOr,
    Opcode::Equal,
    Opcode::EqualVerify,
    Opcode::NumEqual,
    Opcode::NumEqualVerify,
    Opcode::NumNotEqual,
    Opcode::Min,
    Opcode::Max,
    Opcode::And,
    Opcode::Or,
    Opcode::Xor,
];

/// Rewrites the end of `items` until no rule matches, `replace` giving the items for a window
/// matched by `from` that the rule turns into `to`. `is` says whether an item is an opcode.
pub(crate) fn simplify_end<T>(
    items: &mut Vec<T>,
    is: impl Fn(&T, Opcode) -> bool,
    mut replace: impl FnMut(&[T], &[Opcode], &[Opcode]) -> Vec<T>,
) {
    // Every rewrite shortens the window, so this terminates.
    loop {
        let len = items.len();
        if len >= 2
            && is(&items[len - 1], Opcode::NotEqual0)
            && BOOLEAN_RESULTS.iter().any(|&op| is(&items[len - 2], op))
        {
            items.pop();
            continue;
        }
        let Some((from, to)) = REWRITES.iter().find(|(from, _)| {
            len >= from.len()
                && items[len - from.len()..]
                    .iter()
                    .zip(*from)
                    .all(|(item, &opcode)| is(item, opcode))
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

    #[test]
    fn rewrites_shorten_and_keep_the_stack_height() {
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
        for &(from, to) in REWRITES {
            assert!(to.len() < from.len(), "{from:?}");
            // These take their depth from an operand; the shuffle test covers them.
            if from
                .iter()
                .any(|op| [Opcode::Pick, Opcode::Roll, Opcode::Put].contains(op))
            {
                continue;
            }
            assert_eq!(height(from), height(to), "{from:?}");
        }
    }
}
