//! The shortest spelling of the moves that copy, move or drop stack items. The scheduler prices
//! each order it tries through these; `tools/superopt/check.sh` proves each.

use crate::back::stack_machine::peephole::{rules, Rule};

pub(crate) const RULES: &[Rule] = rules! {
    bytes: OP_0 OP_PICK => OP_DUP;
    bytes: OP_DUP OP_SWAP => OP_DUP;
    bytes: OP_0 OP_PUT => OP_NIP;
    bytes: OP_1 OP_PICK => OP_OVER;
    bytes: OP_0 OP_ROLL =>;
    bytes: OP_SWAP OP_SWAP =>;
    bytes: OP_1 OP_ROLL => OP_SWAP;
    bytes: OP_2 OP_ROLL => OP_ROT;
    bytes: OP_SWAP OP_DROP => OP_NIP;
    bytes: OP_DROP OP_DROP => OP_2DROP;
    bytes: OP_OVER OP_OVER => OP_2DUP;
    bytes: OP_DUP OP_2 OP_PICK => OP_2DUP OP_SWAP;
    bytes: OP_2 OP_PICK OP_OVER => OP_3DUP OP_NIP;
    bytes: OP_3 OP_PICK OP_3 OP_PICK => OP_2OVER;
    bytes: OP_2 OP_PICK OP_4 OP_PICK => OP_2OVER OP_SWAP;
    bytes: OP_ROT OP_SWAP OP_ROT => OP_SWAP;
    bytes: OP_ROT OP_3 OP_ROLL => OP_2SWAP OP_SWAP;
    bytes: OP_3 OP_ROLL OP_3 OP_ROLL => OP_2SWAP;
    bytes: OP_4 OP_ROLL OP_5 OP_ROLL => OP_2ROT OP_SWAP;
    bytes: OP_5 OP_ROLL OP_5 OP_ROLL => OP_2ROT;
    bytes: OP_2 OP_PICK OP_2 OP_PICK => OP_3DUP OP_DROP;
    // `OP_2 OP_ROLL` is `OP_ROT` by the time the pair's second removal ends.
    bytes: OP_ROT OP_DROP OP_ROT OP_DROP => OP_2SWAP OP_2DROP;
    bytes: OP_4 OP_ROLL OP_DROP OP_4 OP_ROLL OP_DROP => OP_2ROT OP_2DROP;
};
