//! Rewrites written by hand; `tools/superopt/check.sh` proves each in its domain.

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
    bytes: OP_2 OP_PICK OP_4 OP_PICK => OP_2OVER OP_SWAP;
    bytes: OP_ROT OP_SWAP OP_ROT => OP_SWAP;
    bytes: OP_ROT OP_3 OP_ROLL => OP_2SWAP OP_SWAP;
    bytes: OP_3 OP_ROLL OP_3 OP_ROLL => OP_2SWAP;
    bytes: OP_4 OP_ROLL OP_5 OP_ROLL => OP_2ROT OP_SWAP;
    bytes: OP_1 OP_ADD => OP_1ADD;
    bytes: OP_1 OP_1ADD => OP_2;
    bytes: OP_1 OP_VERIFY =>;
    bytes: OP_EQUAL OP_VERIFY => OP_EQUALVERIFY;
    bytes: OP_NUMEQUAL OP_VERIFY => OP_NUMEQUALVERIFY;
    bytes: OP_DUP OP_EQUALVERIFY => OP_DROP;
    // Packet lookups push a 0 or 1 presence flag.
    bytes: OP_INSPECTPACKET OP_1 OP_EQUALVERIFY => OP_INSPECTPACKET OP_VERIFY;
    bytes: OP_INSPECTINPUTPACKET OP_1 OP_EQUALVERIFY => OP_INSPECTINPUTPACKET OP_VERIFY;
    bytes: OP_CHECKSIG OP_VERIFY => OP_CHECKSIGVERIFY;
    bytes: OP_NOT OP_NOT => OP_0NOTEQUAL;
    bytes: OP_0NOTEQUAL OP_NOT => OP_NOT;
};
