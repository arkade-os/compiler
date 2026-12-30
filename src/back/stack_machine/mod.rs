//! A program for a stack machine as a tree whose `if`s hold their arms: the stack layout builds
//! it from the IR, peephole shortens it, and validation checks it against the IR.

pub(crate) mod assembly;
pub(crate) mod peephole;
pub(crate) mod stack_layout;
pub(crate) mod validation;

use crate::diagnostics::Span;
use crate::front::program::FileId;
use crate::language::properties::GroupIoProperty;
use crate::middle::ir::Origin;
use crate::vm::Literal;
use crate::vm::Opcode;

/// Why the stack machine has no program for a function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Error {
    /// Every schedule holds more than `MAX_STACK_ITEMS` at once.
    Overflow,
    /// A compiler bug: a schedule the scheduler cannot build or the validator rejects.
    Internal(String),
}

impl From<String> for Error {
    fn from(message: String) -> Self {
        Error::Internal(message)
    }
}

impl From<&str> for Error {
    fn from(message: &str) -> Self {
        Error::Internal(message.to_string())
    }
}

pub(crate) type Block = Vec<Item>;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Item {
    Push(Push),
    Op(Opcode),
    If {
        then: Block,
        otherwise: Block,
    },
    /// Group `[group, index]`'s input record, `[type, index, amount]`, or only `field`, spelled
    /// as `expand_group_input` spells it.
    GroupInput {
        field: Option<GroupIoProperty>,
    },
    /// The statement the items after it come from, or none for those the compiler adds, as an
    /// assembler's `.loc`; it emits no bytes.
    Loc(Origin),
    /// In a test, the `require` at this statement whose own check the op after this is; it
    /// emits no bytes.
    Assert((FileId, Span)),
}

/// What a push puts on the stack; constructor arguments and child contracts are filled in when
/// the contract is deployed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Push {
    Literal(Literal),
    Constructor(String),
    Contract { name: String, args: Vec<String> },
}

/// A proof input's record is `[type, txid, index, amount]` and a local one's `[type, index,
/// amount]`: the txid is told apart by its size, 32, as the type is 1 or 2.
pub(crate) fn expand_group_input(field: Option<GroupIoProperty>) -> Block {
    use GroupIoProperty::{Amount, Index, Txid, Type};
    use Opcode::{
        Drop, Drop2, EndIf, Equal, EqualVerify, FromAltStack, If, InspectAssetGroup, Int0, Nip,
        Size, ToAltStack,
    };
    let lead = [Int0, InspectAssetGroup];
    let ops: &[Opcode] = match field {
        None => &[ToAltStack, ToAltStack, Size],
        Some(Amount) => &[ToAltStack, Drop, Size],
        Some(Index) => &[Drop, ToAltStack, Size],
        Some(Type | Txid) => &[Drop2, Size],
    };
    let tail: &[Opcode] = match field {
        None => &[Equal, If, Drop, EndIf, FromAltStack, FromAltStack],
        Some(Amount | Index) => &[Equal, If, Drop, EndIf, Drop, FromAltStack],
        Some(Type) => &[Equal, If, Drop, EndIf],
        Some(Txid) => &[EqualVerify, Nip],
    };
    let ops = lead.iter().chain(ops).map(|&op| Item::Op(op));
    let size = Item::Push(Push::Literal(Literal::Int("32".to_string())));
    ops.chain([size])
        .chain(tail.iter().map(|&op| Item::Op(op)))
        .collect()
}
