//! Builtin functions and the calls and members the parser resolves itself. Each entry is the
//! one description of a builtin, read by the parser, type checks, code generation and the docs.

use serde_json::{json, Map, Value};

use crate::language::properties::{
    AssetProperty, GroupIoProperty, GroupProperty, InputProperty, OutputProperty, ThisProperty,
    TxProperty,
};
use crate::vm::Opcode;

#[derive(Debug)]
pub struct Builtin {
    pub id: BuiltinId,
    pub name: &'static str,
    /// Parameter names and source types, in call order.
    pub params: &'static [(&'static str, &'static str)],
    pub result: &'static str,
    pub lowering: Lowering,
    pub doc: &'static str,
}

#[derive(Debug)]
pub enum Lowering {
    /// Push the arguments in call order, struct arguments field by field,
    /// then emit these opcodes.
    Opcodes(&'static [Opcode]),
    /// As Opcodes, for opcodes that fail the spend unless the check holds and
    /// leave nothing; a use as a value then pushes the `true` the call returns.
    Check(&'static [Opcode]),
    /// Push each (G1, G2) array element field by field, then the pair count
    /// and the curve.
    Pairing,
    /// Count valid signatures with CHECKSIGADD and require at least the optional threshold.
    Multisig,
}

/// Declares `BuiltinId`, the `BUILTINS` source code calls, and the builtins only the parser
/// builds, each as its own static.
macro_rules! builtins {
    (
        internal { $($(#[$meta:meta])* $internal:ident = $internal_name:literal
            => $internal_make:ident($($internal_arg:expr),+ $(,)?) as $static:ident,)+ }
        $($id:ident = $name:literal => $make:ident($($arg:expr),+ $(,)?),)+
    ) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum BuiltinId {
            $($id,)+
            $($internal,)+
        }

        pub(crate) const BUILTINS: &[Builtin] = &[$($make(BuiltinId::$id, $name, $($arg),+),)+];

        $($(#[$meta])* pub(crate) static $static: Builtin =
            $internal_make(BuiltinId::$internal, $internal_name, $($internal_arg),+);)+

        impl BuiltinId {
            pub(crate) fn builtin(self) -> &'static Builtin {
                match self {
                    $(Self::$internal => &$static,)+
                    id => BUILTINS.iter().find(|builtin| builtin.id == id).unwrap(),
                }
            }
        }
    };
}

const fn lowered(
    id: BuiltinId,
    name: &'static str,
    params: &'static [(&'static str, &'static str)],
    result: &'static str,
    lowering: Lowering,
    doc: &'static str,
) -> Builtin {
    Builtin {
        id,
        name,
        params,
        result,
        lowering,
        doc,
    }
}

const fn builtin(
    id: BuiltinId,
    name: &'static str,
    params: &'static [(&'static str, &'static str)],
    result: &'static str,
    opcodes: &'static [Opcode],
    doc: &'static str,
) -> Builtin {
    lowered(id, name, params, result, Lowering::Opcodes(opcodes), doc)
}

const fn verify(
    id: BuiltinId,
    name: &'static str,
    params: &'static [(&'static str, &'static str)],
    opcodes: &'static [Opcode],
    doc: &'static str,
) -> Builtin {
    lowered(id, name, params, "bool", Lowering::Check(opcodes), doc)
}

builtins! {
    internal {
        /// The window of a `requireRenewal`, which it pushes as it is. The statement checks
        /// `checkTime(this.expiry - requireRenewal(window))`, so the window's domain is checked
        /// wherever its value becomes known.
        RequireRenewal = "requireRenewal" => builtin(&[("window", "int")], "int", &[], "")
            as REQUIRE_RENEWAL,
    }

    Substr = "substr" => builtin(
        &[("data", "bytes"), ("offset", "int"), ("size", "int")],
        "bytes",
        &[Opcode::Substr],
        "size bytes of data starting at offset. An offset or size below 0, or offset + size above \
         data's length, fails the spend.",
    ),
    Left = "left" => builtin(
        &[("data", "bytes"), ("count", "int")],
        "bytes",
        &[Opcode::Left],
        "The first count bytes of data. A count below 0 or above data's length fails the spend.",
    ),
    Right = "right" => builtin(
        &[("data", "bytes"), ("count", "int")],
        "bytes",
        &[Opcode::Right],
        "The last count bytes of data. A count below 0 or above data's length fails the spend.",
    ),
    Cat = "cat" => builtin(
        &[("a", "bytes"), ("b", "bytes")],
        "bytes",
        &[Opcode::Cat],
        "a followed by b. A result over 520 bytes fails the spend.",
    ),
    Bytes2Int = "bytes2int" => builtin(
        &[("data", "bytes")],
        "int",
        &[Opcode::Bin2Num],
        "Script-number bytes as an int: little-endian, with the top bit of the last byte as the \
         sign.",
    ),
    // Code generation pushes the 0x00 byte before CAT: table lowerings carry no data pushes.
    Bytes2Uint = "bytes2uint" => builtin(
        &[("data", "bytes")],
        "int",
        &[Opcode::Cat, Opcode::Bin2Num],
        "Unsigned little-endian bytes as a non-negative int, the same as bytes2int(data + 0x00). \
         Data over 519 bytes fails the spend.",
    ),
    Int2Bytes = "int2bytes" => builtin(
        &[("value", "int"), ("size", "int")],
        "bytes",
        &[Opcode::Num2Bin],
        "value as little-endian Script-number bytes padded to size bytes. Fails the spend when \
         value does not fit or size is negative or above 520.",
    ),
    ReverseBytes = "reverseBytes" => builtin(
        &[("data", "bytes")],
        "bytes",
        &[Opcode::ReverseBytes],
        "data in reverse byte order.",
    ),
    Size = "size" => builtin(
        &[("data", "bytes")],
        "int",
        &[Opcode::Size, Opcode::Nip],
        "Length of data in bytes, also written data.length.",
    ),
    Digest = "digest" => builtin(
        &[("data", "bytes"), ("hashType", "int")],
        "bytes",
        &[Opcode::Digest],
        "Hash of data by hashType: 1 SHA-256, 2 SHA-1, 3 RIPEMD-160, 4 Keccak-256, 5 SHA3-256. \
         Any other hashType fails the spend.",
    ),
    Sha1 = "sha1" => builtin(
        &[("data", "bytes")],
        "bytes20",
        &[Opcode::Sha1],
        "SHA-1 of data. Its collision resistance is broken; use it only for legacy \
         interoperability.",
    ),
    Sha256 = "sha256" => builtin(
        &[("data", "bytes")],
        "bytes32",
        &[Opcode::Sha256],
        "SHA-256 of data.",
    ),
    Hash256 = "hash256" => builtin(
        &[("data", "bytes")],
        "bytes32",
        &[Opcode::Hash256],
        "Double SHA-256 of data.",
    ),
    Hash160 = "hash160" => builtin(
        &[("data", "bytes")],
        "bytes20",
        &[Opcode::Hash160],
        "RIPEMD-160 of the SHA-256 of data.",
    ),
    Ripemd160 = "ripemd160" => builtin(
        &[("data", "bytes")],
        "bytes20",
        &[Opcode::Ripemd160],
        "RIPEMD-160 of data.",
    ),
    CheckSig = "checkSig" => builtin(
        &[("signature", "signature"), ("pubkey", "bytes")],
        "bool",
        &[Opcode::CheckSig],
        "Whether signature by pubkey is valid for the spending transaction. An empty pubkey fails \
         the spend; otherwise an empty signature is false and an invalid non-empty one fails the \
         spend.",
    ),
    CheckSigFromStack = "checkSigFromStack" => builtin(
        &[
            ("signature", "signature"),
            ("pubkey", "bytes"),
            ("message", "bytes"),
        ],
        "bool",
        &[Opcode::Swap, Opcode::CheckSigFromStack],
        "Whether signature is valid by pubkey over message. An empty signature is false; a \
         non-empty one fails the spend unless it is valid and message is 32 bytes.",
    ),
    CheckSigFromStackVerify = "checkSigFromStackVerify" => verify(
        &[
            ("signature", "signature"),
            ("pubkey", "bytes"),
            ("message", "bytes"),
        ],
        &[Opcode::Swap, Opcode::CheckSigFromStack, Opcode::Verify],
        "True when signature is valid by pubkey over message, which must be 32 bytes; otherwise \
         fails the spend.",
    ),
    CheckMultisig = "checkMultisig" => lowered(
        &[
            ("pubkeys", "bytes[]"),
            ("sigs", "signature[]"),
            ("threshold", "int"),
        ],
        "bool",
        Lowering::Multisig,
        "Whether at least threshold signatures are non-empty, each valid for the key at its \
              index; an invalid non-empty one, or an empty pubkey, fails the spend. Without a \
              threshold, all must be valid; a runtime threshold outside 1 to the key count fails \
              the spend.",
    ),
    // A streaming context is opaque VM state with no language-defined width.
    Sha256Initialize = "sha256Initialize" => builtin(
        &[("data", "bytes")],
        "bytes",
        &[Opcode::Sha256Initialize],
        "Starts a streaming SHA-256 with data and returns its context.",
    ),
    Sha256Update = "sha256Update" => builtin(
        &[("ctx", "bytes"), ("chunk", "bytes")],
        "bytes",
        &[Opcode::Sha256Update],
        "Adds chunk to a streaming SHA-256 context. Fails the spend when ctx is not a context \
         from sha256Initialize or sha256Update.",
    ),
    Sha256Finalize = "sha256Finalize" => builtin(
        &[("ctx", "bytes"), ("lastChunk", "bytes")],
        "bytes32",
        &[Opcode::Sha256Finalize],
        "Adds lastChunk and returns the streaming SHA-256 digest. Fails the spend when ctx is not \
         a context from sha256Initialize or sha256Update.",
    ),
    Sighash = "sighash" => builtin(
        &[("hashType", "int")],
        "bytes32",
        &[Opcode::SigHash],
        "The Arkade signature hash of the input being spent for hashType, the message checkSig \
         verifies; not the BIP-342 digest. An invalid hashType fails the spend.",
    ),
    MerkleRoot = "merkleRoot" => builtin(
        &[
            ("leafTag", "bytes"),
            ("branchTag", "bytes"),
            ("proof", "bytes"),
            ("leaf", "bytes"),
        ],
        "bytes32",
        &[Opcode::MerkleBranchRoot],
        "Root of a BIP-341 tagged-hash Merkle proof. Siblings in proof are 32 bytes each and \
         combined in sorted order. An empty leafTag takes a 32-byte leaf as already hashed. Fails \
         the spend when proof is not a multiple of 32 bytes, branchTag is empty, or an already \
         hashed leaf has another length.",
    ),
    CheckTime = "checkTime" => builtin(
        &[("timestamp", "int")],
        "bool",
        &[Opcode::CheckTime],
        "Whether the operator's clock has reached timestamp, a Unix time in seconds. Independent \
         of the transaction locktime and sequence. A negative timestamp fails the spend.",
    ),
    ModExp = "modExp" => builtin(
        &[("base", "int"), ("exponent", "int"), ("modulus", "int")],
        "int",
        &[Opcode::ModExp],
        "base raised to exponent, modulo modulus, in 0 to modulus - 1. Fails the spend when \
         modulus <= 0, exponent < 0 or an operand exceeds 64 bytes.",
    ),
    Abs = "abs" => builtin(
        &[("value", "int")],
        "int",
        &[Opcode::Abs],
        "Absolute value.",
    ),
    Min = "min" => builtin(
        &[("a", "int"), ("b", "int")],
        "int",
        &[Opcode::Min],
        "The smaller of a and b.",
    ),
    Max = "max" => builtin(
        &[("a", "int"), ("b", "int")],
        "int",
        &[Opcode::Max],
        "The larger of a and b.",
    ),
    Within = "within" => builtin(
        &[("value", "int"), ("lower", "int"), ("upper", "int")],
        "bool",
        &[Opcode::Within],
        "Whether lower <= value < upper. Empty or reversed ranges are false.",
    ),
    EcAdd = "ecAdd" => builtin(
        &[("P", "ECPoint"), ("Q", "ECPoint"), ("curveId", "int")],
        "ECPoint",
        &[Opcode::EcAdd],
        "P + Q on curveId: 0 secp256k1, 1 secp256r1, 2 alt_bn128; (0, 0) is the point at \
         infinity. An unknown curve or an off-curve point fails the spend.",
    ),
    EcMul = "ecMul" => builtin(
        &[("P", "ECPoint"), ("scalar", "int"), ("curveId", "int")],
        "ECPoint",
        &[Opcode::EcMul],
        "scalar·P on curveId, numbered as for ecAdd. A scalar below 0 or not below the group \
         order, or an off-curve P, fails the spend.",
    ),
    EcPairing = "ecPairing" => lowered(
        &[
            ("g1Points", "ECPoint[]"),
            ("g2Points", "G2Point[]"),
            ("curveId", "int"),
        ],
        "bool",
        Lowering::Pairing,
        "Whether the product of the pairings of aligned G1 and G2 points is the identity, \
              for 1 to 16 pairs. Only alt_bn128 (curveId 2) pairs; another curve, or an off-curve \
              or out-of-subgroup point, fails the spend.",
    ),
    EcMulScalarVerify = "ecMulScalarVerify" => verify(
        &[("k", "bytes32"), ("P", "bytes"), ("Q", "bytes")],
        &[Opcode::EcMulScalarVerify],
        "True when Q = k·P, with k 32-byte big-endian and P and Q compressed points; otherwise \
         fails the spend.",
    ),
    TweakVerify = "tweakVerify" => verify(
        &[("P", "bytes32"), ("k", "bytes32"), ("Q", "bytes")],
        &[Opcode::TweakVerify],
        "True when Q = P + k·G, with P a 32-byte x-only key, k 32-byte big-endian and Q a 33-byte \
         compressed point; otherwise fails the spend.",
    ),
}

impl Builtin {
    /// Whether a call with `count` arguments matches; multisig's threshold is optional.
    pub(crate) fn accepts_arity(&self, count: usize) -> bool {
        count == self.params.len() || matches!(self.lowering, Lowering::Multisig) && count == 2
    }

    /// Source form for diagnostics, such as `substr(data, offset, size)`.
    pub(crate) fn signature(&self) -> String {
        if matches!(self.lowering, Lowering::Multisig) {
            return "checkMultisig([pubkeys], [sigs], threshold?)".to_string();
        }
        let params: Vec<&str> = self.params.iter().map(|(name, _)| *name).collect();
        format!("{}({})", self.name, params.join(", "))
    }
}

pub(crate) fn find(name: &str) -> Option<&'static Builtin> {
    BUILTINS.iter().find(|builtin| builtin.name == name)
}

/// Parameter names of the tapscript-only call `name`, such as `older`.
pub(crate) fn tapscript_params(name: &str) -> Option<Vec<&'static str>> {
    let spelled = SPECIAL_FORMS
        .iter()
        .find(|s| s.tapscript && s.name == name)?;
    let name = |param: &&'static str| param.split_once(' ').map_or(*param, |(_, name)| name);
    Some(spelled.params?.iter().map(name).collect())
}

/// Parameters, as `type name`, of the `tx` or `this` method documented as `key`, such as
/// `tx.assetGroups.has`.
pub(crate) fn method_params(key: &str) -> &'static [&'static str] {
    SPECIAL_FORMS
        .iter()
        .find_map(|form| form.params.filter(|_| form.name == key))
        .expect("a parsed method is documented")
}

/// A call or member the parser resolves by its own rule, so neither BUILTINS nor
/// the properties describe it.
struct SpecialForm {
    name: &'static str,
    /// `type name`, with a trailing `?` when optional; None for a property.
    params: Option<&'static [&'static str]>,
    /// A call's result or a property's type.
    ty: Option<&'static str>,
    /// The index name an array property suggests.
    index: Option<&'static str>,
    tapscript: bool,
    doc: &'static str,
}

const fn property(name: &'static str, ty: &'static str, doc: &'static str) -> SpecialForm {
    SpecialForm {
        name,
        params: None,
        ty: Some(ty),
        index: None,
        tapscript: false,
        doc,
    }
}

const fn method(
    name: &'static str,
    params: &'static [&'static str],
    result: &'static str,
    doc: &'static str,
) -> SpecialForm {
    SpecialForm {
        name,
        params: Some(params),
        ty: Some(result),
        index: None,
        tapscript: false,
        doc,
    }
}

const SPECIAL_FORMS: &[SpecialForm] = &[
    SpecialForm {
        tapscript: true,
        ..method(
            "tweak",
            &["pubkey base", "function name"],
            "pubkey",
            "base (operator or a constructor pubkey) tweaked by the named function's Arkade Script hash. The \
             function may be private, but not static, and returns no value. A tapscript-only key \
             expression inside checkSig or checkMultisig.",
        )
    },
    SpecialForm {
        name: "older",
        params: Some(&["int sequence"]),
        ty: None,
        index: None,
        tapscript: true,
        doc: "Relative timelock (CSV). Wrap a literal in blocks(n) or seconds(n) to state its \
              unit; a bare value is a raw BIP-68 sequence. Tapscript only.",
    },
    SpecialForm {
        name: "after",
        params: Some(&["int locktime"]),
        ty: None,
        index: None,
        tapscript: true,
        doc: "Absolute timelock (CLTV): a block height with blocks(n), or a Unix timestamp with \
              seconds(n). Tapscript only.",
    },
    SpecialForm {
        name: "blocks",
        params: Some(&["int count"]),
        ty: Some("int"),
        index: None,
        tapscript: true,
        doc: "A timelock in blocks, for older or after.",
    },
    SpecialForm {
        name: "seconds",
        params: Some(&["int count"]),
        ty: Some("int"),
        index: None,
        tapscript: true,
        doc: "A timelock in seconds, for older or after. Relative delays are multiples of 512 \
              seconds.",
    },
    SpecialForm {
        name: "tx.inputs",
        params: None,
        ty: Some("Input[]"),
        index: Some("i"),
        tapscript: false,
        doc: "Transaction inputs.",
    },
    SpecialForm {
        name: "tx.outputs",
        params: None,
        ty: Some("Output[]"),
        index: Some("o"),
        tapscript: false,
        doc: "Transaction outputs.",
    },
    property(
        "tx.inputs.length",
        "int",
        "Number of transaction inputs, the same as tx.numInputs.",
    ),
    property(
        "tx.outputs.length",
        "int",
        "Number of transaction outputs, the same as tx.numOutputs.",
    ),
    SpecialForm {
        name: "tx.input",
        params: None,
        ty: None,
        index: None,
        tapscript: false,
        doc: "The input being spent, as tx.input.current.",
    },
    property("tx.input.current", "Input", "The input being spent."),
    property(
        "tx.assetGroups",
        "AssetGroup[]",
        "Asset groups of the transaction's asset packet. Asset group and asset members fail the \
         spend when the transaction has no asset packet.",
    ),
    SpecialForm {
        name: "tx.proof",
        params: None,
        ty: None,
        index: None,
        tapscript: false,
        doc: "Fields and message type constants of the proof message; the fields are set only \
              while the operator checks a proof, such as one that registers for a batch.",
    },
    method(
        "tx.packet",
        &["int packetType"],
        "bytes",
        "Bytes of this transaction's extension packet of packetType. Fails the spend when \
         packetType is outside 0 to 255 or the packet is absent or over 520 bytes.",
    ),
    method(
        "tx.packet.has",
        &["int packetType"],
        "bool",
        "Whether this transaction carries an extension packet of packetType. A packetType outside \
         0 to 255 or a packet over 520 bytes fails the spend.",
    ),
    property(
        "tx.proof.present",
        "bool",
        "Whether the operator is checking a proof, the same as tx.proof.has(\"type\"). False \
         outside a proof.",
    ),
    property(
        "tx.proof.type",
        "bytes",
        "The proof message type, the same as tx.proof.field(\"type\"). Fails the spend outside a \
         proof.",
    ),
    property(
        "tx.proof.hasOnchainOutputs",
        "bool",
        "Whether the proof message lists any onchain output, the same as \
         tx.proof.has(\"onchain_output_indexes.0\"). False outside a proof, on message types \
         without onchain_output_indexes, or when the list is empty or null.",
    ),
    property(
        "tx.proof.expireAt",
        "int",
        "Expiry timestamp of the proof message in seconds, the same as \
         bytes2int(tx.proof.field(\"expire_at\")). 0 means no expiry, so expireAt <= limit \
         accepts a proof that never expires. Present on all six message types; fails the spend \
         outside a proof or when absent.",
    ),
    property(
        "tx.proof.validAt",
        "int",
        "Start timestamp of the proof message in seconds, the same as \
         bytes2int(tx.proof.field(\"valid_at\")). 0 means no lower bound. Present on register and \
         estimate-intent-fee messages; fails the spend outside a proof or when absent.",
    ),
    property(
        "tx.proof.REGISTER",
        "bytes",
        "Proof message type \"register\"; a constant bytes value.",
    ),
    property(
        "tx.proof.DELETE",
        "bytes",
        "Proof message type \"delete\"; a constant bytes value.",
    ),
    property(
        "tx.proof.GET_PENDING_TX",
        "bytes",
        "Proof message type \"get-pending-tx\"; a constant bytes value.",
    ),
    property(
        "tx.proof.ESTIMATE_INTENT_FEE",
        "bytes",
        "Proof message type \"estimate-intent-fee\"; a constant bytes value.",
    ),
    property(
        "tx.proof.GET_INTENT",
        "bytes",
        "Proof message type \"get-intent\"; a constant bytes value.",
    ),
    property(
        "tx.proof.GET_DATA",
        "bytes",
        "Proof message type \"get-data\"; a constant bytes value.",
    ),
    method(
        "tx.proof.field",
        &["bytes path"],
        "bytes",
        "The proof message field at a dot-separated path of lowercase keys and indexes such as \
         \"cosigners_public_keys.0\": a string's bytes, an integer as a Script number, true as \
         0x01, false as empty, an object or array as JSON. Fails the spend outside a proof, and \
         inside one when the path is malformed or the field is missing, null, fractional or over \
         520 bytes.",
    ),
    method(
        "tx.proof.has",
        &["bytes path"],
        "bool",
        "Whether tx.proof.field(path) has a value; false outside a proof or when the field is \
         missing or null. Inside a proof, a malformed path or a value over 520 bytes fails the \
         spend.",
    ),
    property(
        "tx.inputs[].assets",
        "AssetEntry[]",
        "Assets held by the input.",
    ),
    method(
        "tx.inputs[].packet",
        &["int packetType"],
        "bytes",
        "Extension packet of packetType of the Arkade transaction that created this input. Fails \
         the spend when the input index is out of range, that transaction is unavailable, \
         packetType is outside 0 to 255, or the packet is absent or over 520 bytes.",
    ),
    method(
        "tx.inputs[].packet.has",
        &["int packetType"],
        "bool",
        "Whether the Arkade transaction that created this input carries an extension packet of \
         packetType. Fails the spend when the input index is out of range, that transaction is \
         unavailable, packetType is outside 0 to 255, or the packet is over 520 bytes.",
    ),
    property(
        "tx.outputs[].assets",
        "AssetEntry[]",
        "Assets held by the output.",
    ),
    property(
        "tx.inputs[].assets.length",
        "int",
        "Number of assets. Fails the spend without an asset packet.",
    ),
    method(
        "tx.inputs[].assets.lookup",
        &["AssetId assetId"],
        "int",
        "Amount of the asset. Fails the spend when it or the asset packet is absent.",
    ),
    method(
        "tx.inputs[].assets.tryLookup",
        &["AssetId assetId"],
        "AssetLookup",
        "The asset's {amount, found} from one inspection; amount is 0 when it is absent. Fails \
         the spend only without an asset packet.",
    ),
    method(
        "tx.inputs[].assets.has",
        &["AssetId assetId"],
        "bool",
        "Whether the asset is present. Fails the spend without an asset packet.",
    ),
    method(
        "tx.assetGroups.lookup",
        &["AssetId assetId"],
        "AssetGroup",
        "The asset group of the asset. Fails the spend when it or the asset packet is absent.",
    ),
    method(
        "tx.assetGroups.has",
        &["AssetId assetId"],
        "bool",
        "Whether the packet has a group for the asset. Fails the spend without an asset packet.",
    ),
    property(
        "tx.assetGroups.length",
        "int",
        "Number of asset groups. Fails the spend without an asset packet.",
    ),
    SpecialForm {
        name: "tx.assetGroups[].inputs",
        params: None,
        ty: Some("AssetGroupInput[]"),
        index: Some("j"),
        tapscript: false,
        doc: "The group's input records.",
    },
    SpecialForm {
        name: "tx.assetGroups[].outputs",
        params: None,
        ty: Some("AssetGroupOutput[]"),
        index: Some("j"),
        tapscript: false,
        doc: "The group's output records.",
    },
    property(
        "tx.assetGroups[].inputs.length",
        "int",
        "Number of the group's input records, the same as numInputs.",
    ),
    property(
        "tx.assetGroups[].outputs.length",
        "int",
        "Number of the group's output records, the same as numOutputs.",
    ),
    method(
        "tx.assetGroups[].controlIs",
        &["AssetId assetId"],
        "bool",
        "Whether the group's control asset is the given asset.",
    ),
    method(
        "this.tunnel",
        &[
            "int outputIndex",
            "TunnelPolicy policy?",
            "AssetId[] except?",
        ],
        "bool",
        "True when the output keeps this input's scriptPubKey, value and exact assets, or those \
         the policy selects, apart from the excepted assets; otherwise fails the spend. Only in \
         Arkade Script functions.",
    ),
    SpecialForm {
        name: "requireRenewal",
        params: Some(&["int window?", "TunnelPolicy policy?", "AssetId[] except?"]),
        ty: None,
        index: None,
        tapscript: false,
        doc: "A statement that fails the spend unless the virtual output being spent can be \
              renewed: checkTime(this.expiry - window) holds, for a window of 86400 seconds when \
              none is given; the proof registers for a batch with no onchain output; and \
              tx.outputs[this.activeInputIndex - 1], the output the proof pairs with this input, \
              keeps it as this.tunnel requires under the policy and excepted assets. Only in \
              Arkade Script functions.",
    },
];

/// Every builtin function and `tx`/`this` member as pretty JSON: calls under
/// `functions`, dotted names under `members`.
pub(crate) fn docs() -> String {
    serde_json::to_string_pretty(&docs_json()).expect("a JSON value serializes")
}

/// The names documented directly under `owner`, a member path with indexes written `[]`.
pub(crate) fn members_of(owner: &str) -> Vec<String> {
    // LIMITATION: output assets reuse the members documented on input assets; document them
    // separately if the two ever differ.
    let owner = owner.replace("tx.outputs[].assets", "tx.inputs[].assets");
    let documented = docs_json();
    let members = documented["members"]
        .as_object()
        .expect("members are a map");
    members
        .keys()
        .filter_map(|key| key.strip_prefix(owner.as_str())?.strip_prefix('.'))
        .filter(|name| !name.contains('.'))
        .map(str::to_string)
        .collect()
}

fn docs_json() -> Value {
    let mut functions = Map::new();
    for builtin in BUILTINS {
        let mut params: Vec<String> = builtin
            .params
            .iter()
            .map(|(name, ty)| format!("{ty} {name}"))
            .collect();
        if matches!(builtin.lowering, Lowering::Multisig) {
            params
                .last_mut()
                .expect("multisig takes a threshold")
                .push('?');
        }
        let entry = json!({ "params": params, "result": builtin.result, "doc": builtin.doc });
        functions.insert(builtin.name.into(), entry);
    }
    let mut members = Map::new();
    let mut property = |path: &str, (name, ty, doc): (&str, &str, &str)| {
        members.insert(format!("{path}.{name}"), json!({ "type": ty, "doc": doc }));
    };
    for &p in TxProperty::ALL {
        property("tx", p.describe());
    }
    for &p in InputProperty::ALL {
        property("tx.inputs[]", p.describe());
    }
    for &p in OutputProperty::ALL {
        property("tx.outputs[]", p.describe());
    }
    for &p in ThisProperty::ALL {
        property("this", p.describe());
    }
    for &p in GroupProperty::ALL {
        property("tx.assetGroups[]", p.describe());
    }
    for &p in GroupIoProperty::ALL {
        property("tx.assetGroups[].inputs[]", p.describe());
        if p != GroupIoProperty::Txid {
            property("tx.assetGroups[].outputs[]", p.describe());
        }
    }
    for &p in AssetProperty::ALL {
        property("tx.inputs[].assets[]", p.describe());
    }
    for spelled in SPECIAL_FORMS {
        let (result, ty) = match spelled.params {
            Some(_) => (spelled.ty, None),
            None => (None, spelled.ty),
        };
        let entry = json!({
            "params": spelled.params,
            "result": result,
            "type": ty,
            "index": spelled.index,
            "tapscript": spelled.tapscript.then_some(true),
            "doc": spelled.doc,
        });
        let table = if spelled.name.contains('.') {
            &mut members
        } else {
            &mut functions
        };
        table.insert(spelled.name.into(), entry);
    }
    for entry in functions.values_mut().chain(members.values_mut()) {
        entry
            .as_object_mut()
            .expect("every entry is a JSON object")
            .retain(|_, value| !value.is_null());
    }
    json!({ "functions": functions, "members": members })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::language::types;
    use crate::language::types::ArkType;

    fn known(ty: &str) -> bool {
        match ArkType::parse(ty) {
            ArkType::Struct(name) => types::builtin_struct_fields(&name).is_some(),
            parsed => parsed != ArkType::Unknown,
        }
    }

    #[test]
    fn every_builtin_is_unique_with_known_types() {
        for (index, builtin) in BUILTINS.iter().enumerate() {
            assert!(
                BUILTINS[..index].iter().all(|b| b.name != builtin.name),
                "duplicate builtin '{}'",
                builtin.name
            );
            assert_eq!(builtin.id.builtin().name, builtin.name);
            let types = builtin.params.iter().map(|(_, ty)| *ty);
            for ty in types.chain([builtin.result]) {
                let element = ty.strip_suffix("[]").unwrap_or(ty);
                assert!(known(element), "{}: unknown type '{ty}'", builtin.name);
            }
            if let Lowering::Opcodes(opcodes) | Lowering::Check(opcodes) = builtin.lowering {
                assert!(!opcodes.is_empty(), "{} emits nothing", builtin.name);
            }
            // `require` emits a check's arguments one stack item each.
            if let Lowering::Check(_) = builtin.lowering {
                for (_, ty) in builtin.params {
                    assert!(
                        !matches!(ArkType::from_name(ty), ArkType::Struct(_)),
                        "{}: check parameter '{ty}' is not one item",
                        builtin.name
                    );
                }
            }
        }
        assert_eq!(
            BuiltinId::RequireRenewal.builtin().name,
            REQUIRE_RENEWAL.name
        );
    }

    /// Members the parser resolves by their own rules are described only in SPECIAL_FORMS, so each
    /// documented one is compiled as declared: called with its parameters, returning its type.
    #[test]
    fn every_documented_member_compiles_as_declared() {
        let docs: serde_json::Value = serde_json::from_str(&crate::builtin_docs()).unwrap();
        let mut failures = Vec::new();
        for (key, entry) in docs["members"].as_object().unwrap() {
            let Some(result) = entry["result"].as_str().or(entry["type"].as_str()) else {
                continue;
            };
            if !known(result) {
                continue;
            }
            let params: Vec<&str> = entry["params"].as_array().map_or(vec![], |params| {
                let params = params.iter().map(|param| param.as_str().unwrap());
                params.filter(|param| !param.ends_with('?')).collect()
            });
            let names: Vec<&str> = params
                .iter()
                .map(|p| p.split_once(' ').unwrap().1)
                .collect();
            let call = if entry["params"].is_array() {
                format!("({})", names.join(", "))
            } else {
                String::new()
            };
            let expression = format!("{}{call}", key.replace("[]", "[0]"));
            let source = format!(
                "contract Probe(pubkey owner) {{\n  private function probe({}) {result} {{ return {expression}; }}\n  function spend(signature sig) {{ require(checkSig(sig, owner)); }}\n}}",
                params.join(", ")
            );
            if let Err(error) = crate::compile(&source) {
                failures.push(format!("{key}: {error}\n{source}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n\n"));
    }
}
