//! Script opcodes. Each one is listed once, with the items it pops and pushes; the
//! Arkade Script generator models the stack from these.

pub(crate) mod assembly;
pub(crate) mod eval;
pub(crate) mod limits;

/// A value a script pushes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Literal {
    /// A decimal number of any size; a `bool` is 0 or 1.
    Int(String),
    Bytes(Vec<u8>),
}

/// What an opcode does to the main stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Effect {
    Fixed {
        pops: usize,
        pushes: usize,
    },
    /// The count depends on an item the opcode reads, as `OP_PICK`'s depth.
    Operand,
    /// Branches, or moves items to or from the alt stack.
    Control,
}

const fn fixed(pops: usize, pushes: usize) -> Effect {
    Effect::Fixed { pops, pushes }
}

/// An entry's optional facts: `bool`, it leaves a minimal 0 or 1, which `OP_0NOTEQUAL` returns
/// unchanged; `number`, it leaves a minimal number; `commutative`, its result does not depend on
/// the order of its operands.
macro_rules! opcodes {
    (@known bool) => {};
    (@known number) => {};
    (@known commutative) => {};
    (@bool) => { false };
    (@bool bool $($rest:ident)*) => { true };
    (@bool $other:ident $($rest:ident)*) => { opcodes!(@bool $($rest)*) };
    (@number) => { false };
    (@number number $($rest:ident)*) => { true };
    (@number $other:ident $($rest:ident)*) => { opcodes!(@number $($rest)*) };
    (@commutative) => { false };
    (@commutative commutative $($rest:ident)*) => { true };
    (@commutative $other:ident $($rest:ident)*) => { opcodes!(@commutative $($rest)*) };
    ($($variant:ident = $name:ident $([$($fact:ident),+])? => $effect:expr),* $(,)?) => {
        $($($(opcodes!(@known $fact);)+)?)*

        $(pub const $name: &str = stringify!($name);)*

        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum Opcode {
            $($variant),*
        }

        impl Opcode {
            pub const ALL: &[Opcode] = &[$(Opcode::$variant),*];
        }

        /// Each opcode by its assembly spelling, as rewrite rules name them.
        impl Opcode {
            $(pub const $name: Opcode = Opcode::$variant;)*
        }

        impl Opcode {
            /// The assembly spelling, such as `OP_EQUAL`.
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name),*
                }
            }

            pub(crate) const fn effect(self) -> Effect {
                use Effect::{Control, Operand};
                match self {
                    $(Self::$variant => $effect),*
                }
            }

            pub const fn pushes_bool(self) -> bool {
                match self {
                    $(Self::$variant => opcodes!(@bool $($($fact)+)?)),*
                }
            }

            pub(crate) const fn pushes_number(self) -> bool {
                match self {
                    $(Self::$variant => self.pushes_bool() || opcodes!(@number $($($fact)+)?)),*
                }
            }

            pub(crate) const fn is_commutative(self) -> bool {
                match self {
                    $(Self::$variant => opcodes!(@commutative $($($fact)+)?)),*
                }
            }

            /// The opcode that gives the same result on the operands swapped.
            pub(crate) const fn swapped(self) -> Option<Opcode> {
                match self {
                    Self::LessThan => Some(Self::GreaterThan),
                    Self::GreaterThan => Some(Self::LessThan),
                    Self::LessThanOrEqual => Some(Self::GreaterThanOrEqual),
                    Self::GreaterThanOrEqual => Some(Self::LessThanOrEqual),
                    _ if self.is_commutative() => Some(self),
                    _ => None,
                }
            }
        }

        impl std::fmt::Display for Opcode {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.name())
            }
        }
    };
}

opcodes! {
    // Numeric pushes
    Int0 = OP_0 => fixed(0, 1),
    Int1 = OP_1 => fixed(0, 1),
    Int2 = OP_2 => fixed(0, 1),
    Int3 = OP_3 => fixed(0, 1),
    Int4 = OP_4 => fixed(0, 1),
    Int5 = OP_5 => fixed(0, 1),
    Int6 = OP_6 => fixed(0, 1),
    Int7 = OP_7 => fixed(0, 1),
    Int8 = OP_8 => fixed(0, 1),
    Int9 = OP_9 => fixed(0, 1),
    Int10 = OP_10 => fixed(0, 1),
    Int11 = OP_11 => fixed(0, 1),
    Int12 = OP_12 => fixed(0, 1),
    Int13 = OP_13 => fixed(0, 1),
    Int14 = OP_14 => fixed(0, 1),
    Int15 = OP_15 => fixed(0, 1),
    Int16 = OP_16 => fixed(0, 1),

    // Absolute and relative timelock verification
    CheckLockTimeVerify = OP_CHECKLOCKTIMEVERIFY => fixed(1, 1),
    CheckSequenceVerify = OP_CHECKSEQUENCEVERIFY => fixed(1, 1),

    // Signature verification
    CheckMultiSig = OP_CHECKMULTISIG => Operand,
    CheckSig = OP_CHECKSIG [bool] => fixed(2, 1),
    CheckSigVerify = OP_CHECKSIGVERIFY => fixed(2, 0),
    CheckSigFromStack = OP_CHECKSIGFROMSTACK [bool] => fixed(3, 1),
    CheckSigAdd = OP_CHECKSIGADD => fixed(3, 1),
    SigHash = OP_SIGHASH => fixed(1, 1),

    // Comparisons
    Equal = OP_EQUAL [bool, commutative] => fixed(2, 1),
    NumEqual = OP_NUMEQUAL [bool, commutative] => fixed(2, 1),
    NumNotEqual = OP_NUMNOTEQUAL [bool, commutative] => fixed(2, 1),
    GreaterThanOrEqual = OP_GREATERTHANOREQUAL [bool] => fixed(2, 1),
    LessThanOrEqual = OP_LESSTHANOREQUAL [bool] => fixed(2, 1),
    GreaterThan = OP_GREATERTHAN [bool] => fixed(2, 1),
    LessThan = OP_LESSTHAN [bool] => fixed(2, 1),

    // Cryptography
    Sha256 = OP_SHA256 => fixed(1, 1),
    Sha256Update = OP_SHA256UPDATE => fixed(2, 1),
    Sha256Initialize = OP_SHA256INITIALIZE => fixed(1, 1),
    Sha256Finalize = OP_SHA256FINALIZE => fixed(2, 1),
    Hash160 = OP_HASH160 => fixed(1, 1),
    Hash256 = OP_HASH256 => fixed(1, 1),
    Ripemd160 = OP_RIPEMD160 => fixed(1, 1),
    Digest = OP_DIGEST => fixed(2, 1),

    // Byte-string manipulation
    Cat = OP_CAT => fixed(2, 1),

    // Stack manipulation
    Drop = OP_DROP => fixed(1, 0),
    Nip = OP_NIP => fixed(2, 1),
    Swap = OP_SWAP => fixed(2, 2),
    ToAltStack = OP_TOALTSTACK => Control,
    FromAltStack = OP_FROMALTSTACK => Control,

    // Elliptic curve
    EcAdd = OP_ECADD => fixed(5, 2),
    EcMul = OP_ECMUL => fixed(4, 2),
    EcPairing = OP_ECPAIRING => Operand,
    EcMulScalarVerify = OP_ECMULSCALARVERIFY => fixed(3, 0),
    TweakVerify = OP_TWEAKVERIFY => fixed(3, 0),

    // Boolean logic and flow control
    BoolAnd = OP_BOOLAND [bool, commutative] => fixed(2, 1),
    Not = OP_NOT [bool] => fixed(1, 1),
    False = OP_FALSE => fixed(0, 1),
    // The only opcode that opens a branch: an `OP_NOTIF` added here must also open one in the
    // generator's stack model and in `most_executions`.
    If = OP_IF => Control,
    EndIf = OP_ENDIF => Control,
    Else = OP_ELSE => Control,

    // Condition verification
    Verify = OP_VERIFY => fixed(1, 0),

    // Arithmetic (BigNum)
    Add1 = OP_1ADD [number] => fixed(1, 1),
    Sub1 = OP_1SUB [number] => fixed(1, 1),
    Negate = OP_NEGATE [number] => fixed(1, 1),
    Abs = OP_ABS [number] => fixed(1, 1),
    NotEqual0 = OP_0NOTEQUAL [bool] => fixed(1, 1),
    Add = OP_ADD [number, commutative] => fixed(2, 1),
    Sub = OP_SUB [number] => fixed(2, 1),
    Mul = OP_MUL [number, commutative] => fixed(2, 1),
    Div = OP_DIV [number] => fixed(2, 1),
    Mod = OP_MOD [number] => fixed(2, 1),
    LShift = OP_LSHIFT => fixed(2, 1),
    RShift = OP_RSHIFT => fixed(2, 1),
    Mul2 = OP_2MUL => fixed(1, 1),
    Div2 = OP_2DIV => fixed(1, 1),
    Min = OP_MIN [number, commutative] => fixed(2, 1),
    Max = OP_MAX [number, commutative] => fixed(2, 1),
    Within = OP_WITHIN => fixed(3, 1),
    ModExp = OP_MODEXP => fixed(3, 1),

    // Verify variants
    EqualVerify = OP_EQUALVERIFY [commutative] => fixed(2, 0),
    NumEqualVerify = OP_NUMEQUALVERIFY [commutative] => fixed(2, 0),

    // Boolean logic
    BoolOr = OP_BOOLOR [bool, commutative] => fixed(2, 1),

    // Numeric push
    Negate1 = OP_1NEGATE => fixed(0, 1),

    // Stack manipulation (extended)
    Dup = OP_DUP => fixed(1, 2),
    Rot = OP_ROT => fixed(3, 3),
    Over = OP_OVER => fixed(2, 3),
    Pick = OP_PICK => Operand,
    Put = OP_PUT => Operand,
    Roll = OP_ROLL => Operand,
    Tuck = OP_TUCK => fixed(2, 3),
    IfDup = OP_IFDUP => Operand,
    Depth = OP_DEPTH => fixed(0, 1),
    Drop2 = OP_2DROP => fixed(2, 0),
    Dup2 = OP_2DUP => fixed(2, 4),
    Dup3 = OP_3DUP => fixed(3, 6),
    Over2 = OP_2OVER => fixed(4, 6),
    Rot2 = OP_2ROT => fixed(6, 6),
    Swap2 = OP_2SWAP => fixed(4, 4),

    // Byte-string manipulation (introspector extensions)
    Substr = OP_SUBSTR => fixed(3, 1),
    Left = OP_LEFT => fixed(2, 1),
    Right = OP_RIGHT => fixed(2, 1),
    Size = OP_SIZE => fixed(1, 2),

    // Bitwise (introspector extensions)
    Invert = OP_INVERT => fixed(1, 1),
    And = OP_AND [commutative] => fixed(2, 1),
    Or = OP_OR [commutative] => fixed(2, 1),
    Xor = OP_XOR [commutative] => fixed(2, 1),

    // Numeric conversion (introspector extensions)
    Bin2Num = OP_BIN2NUM => fixed(1, 1),
    Num2Bin = OP_NUM2BIN => fixed(2, 1),
    ReverseBytes = OP_REVERSEBYTES => fixed(1, 1),

    // Hashing (additional)
    Sha1 = OP_SHA1 => fixed(1, 1),

    // Merkle root (introspector extension)
    MerkleBranchRoot = OP_MERKLEBRANCHROOT => fixed(4, 1),

    // Introspection (transaction global)
    Txid = OP_TXID => fixed(0, 1),
    TxWeight = OP_TXWEIGHT => fixed(0, 1),
    InspectVersion = OP_INSPECTVERSION => fixed(0, 1),
    InspectLockTime = OP_INSPECTLOCKTIME => fixed(0, 1),
    InspectNumInputs = OP_INSPECTNUMINPUTS => fixed(0, 1),
    InspectNumOutputs = OP_INSPECTNUMOUTPUTS => fixed(0, 1),

    // Introspection (input metadata)
    PushCurrentInputIndex = OP_PUSHCURRENTINPUTINDEX => fixed(0, 1),
    PushExpiry = OP_PUSHEXPIRY => fixed(0, 1),
    CheckTime = OP_CHECKTIME => fixed(1, 1),
    Tunnel = OP_TUNNEL => Operand,
    InspectInputOutpoint = OP_INSPECTINPUTOUTPOINT => fixed(1, 2),
    InspectInputScriptPubKey = OP_INSPECTINPUTSCRIPTPUBKEY => fixed(1, 2),
    // The VM pushes an amount as a minimal number (`pushSatoshiValue` uses `PushBigNum`).
    InspectInputValue = OP_INSPECTINPUTVALUE [number] => fixed(1, 1),
    InspectInputSequence = OP_INSPECTINPUTSEQUENCE => fixed(1, 1),
    InspectInputArkadeScriptHash = OP_INSPECTINPUTARKADESCRIPTHASH => fixed(1, 1),
    InspectInputArkadeWitnessHash = OP_INSPECTINPUTARKADEWITNESSHASH => fixed(1, 1),

    // Introspection (output metadata)
    // Pushed as `OP_INSPECTINPUTVALUE` pushes it.
    InspectOutputValue = OP_INSPECTOUTPUTVALUE [number] => fixed(1, 1),
    InspectOutputScriptPubKey = OP_INSPECTOUTPUTSCRIPTPUBKEY => fixed(1, 2),

    // Introspection (packet)
    InspectPacket = OP_INSPECTPACKET => fixed(1, 2),
    InspectIntentMessage = OP_INSPECTINTENTMESSAGE => fixed(1, 2),
    InspectInputPacket = OP_INSPECTINPUTPACKET => fixed(2, 2),

    // Introspection (asset groups)
    InspectAssetGroup = OP_INSPECTASSETGROUP => fixed(3, 3),
    InspectAssetGroupNum = OP_INSPECTASSETGROUPNUM => fixed(2, 1),
    InspectAssetGroupSum = OP_INSPECTASSETGROUPSUM => fixed(2, 1),
    InspectNumAssetGroups = OP_INSPECTNUMASSETGROUPS => fixed(0, 1),
    FindAssetGroupByAssetId = OP_FINDASSETGROUPBYASSETID => fixed(2, 2),
    InspectAssetGroupCtrl = OP_INSPECTASSETGROUPCTRL => fixed(1, 3),
    InspectAssetGroupMetadataHash = OP_INSPECTASSETGROUPMETADATAHASH => fixed(1, 1),
    InspectAssetGroupAssetId = OP_INSPECTASSETGROUPASSETID => fixed(1, 2),

    // Introspection (asset cross-input/output)
    InspectInAssetLookup = OP_INSPECTINASSETLOOKUP => fixed(3, 2),
    InspectOutAssetLookup = OP_INSPECTOUTASSETLOOKUP => fixed(3, 2),
    InspectInAssetCount = OP_INSPECTINASSETCOUNT => fixed(1, 1),
    InspectOutAssetCount = OP_INSPECTOUTASSETCOUNT => fixed(1, 1),
    InspectInAssetAt = OP_INSPECTINASSETAT => fixed(2, 3),
    InspectOutAssetAt = OP_INSPECTOUTASSETAT => fixed(2, 3),
}

/// `OP_0` … `OP_16`, each at the index of the number it pushes.
const SMALL_INTS: [Opcode; 17] = {
    use Opcode::{
        Int0, Int1, Int10, Int11, Int12, Int13, Int14, Int15, Int16, Int2, Int3, Int4, Int5, Int6,
        Int7, Int8, Int9,
    };
    [
        Int0, Int1, Int2, Int3, Int4, Int5, Int6, Int7, Int8, Int9, Int10, Int11, Int12, Int13,
        Int14, Int15, Int16,
    ]
};

impl Opcode {
    /// Items the opcode pops and pushes, when that is fixed.
    pub(crate) fn stack_effect(self) -> Option<(usize, usize)> {
        match self.effect() {
            Effect::Fixed { pops, pushes } => Some((pops, pushes)),
            Effect::Operand | Effect::Control => None,
        }
    }

    /// The opcode that pushes `number`, if one does.
    pub(crate) fn small_int(number: i64) -> Option<Opcode> {
        match number {
            -1 => Some(Opcode::Negate1),
            number => SMALL_INTS.get(usize::try_from(number).ok()?).copied(),
        }
    }

    /// The number this opcode pushes, if it is `OP_1NEGATE` or `OP_0` … `OP_16`.
    pub(crate) fn small_int_value(self) -> Option<i64> {
        match self {
            Opcode::Negate1 => Some(-1),
            opcode => {
                let index = SMALL_INTS.iter().position(|&small| small == opcode)?;
                i64::try_from(index).ok()
            }
        }
    }

    /// The comparison a fused check verifies, such as `OP_EQUAL` for `OP_EQUALVERIFY`.
    pub(crate) fn without_verify(self) -> Option<Opcode> {
        match self {
            Opcode::EqualVerify => Some(Opcode::Equal),
            Opcode::NumEqualVerify => Some(Opcode::NumEqual),
            Opcode::CheckSigVerify => Some(Opcode::CheckSig),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::language::builtins::{Lowering, BUILTINS};
    use crate::language::operators::{BinaryOperator, UnaryOperator};

    #[test]
    fn every_table_opcode_has_a_stack_effect() {
        let builtins = BUILTINS
            .iter()
            .filter_map(|builtin| match builtin.lowering {
                Lowering::Opcodes(opcodes) | Lowering::Check(opcodes) => Some(opcodes),
                _ => None,
            });
        let binary = BinaryOperator::ALL
            .iter()
            .flat_map(|op| [op.opcodes(false), op.opcodes(true)]);
        let unary = UnaryOperator::ALL.iter().map(|op| op.opcode());
        for opcode in builtins.chain(binary).flatten().copied().chain(unary) {
            assert!(opcode.stack_effect().is_some(), "{opcode}");
        }
    }
}
