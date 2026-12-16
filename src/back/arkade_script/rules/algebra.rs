//! Opcodes that merge into fewer, or cancel; `tools/superopt/check.sh` proves each.

use crate::back::stack_machine::peephole::{rules, Rule};

pub(crate) const RULES: &[Rule] = rules! {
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
