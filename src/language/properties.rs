//! Transaction, input, output and asset properties readable through `tx` and `this`. Each is
//! described once here; parsing, type inference and code generation read these instead of names.

macro_rules! properties {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => ($text:literal, $ty:literal, $doc:literal)),* $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $($variant),*
        }

        impl $name {
            pub(crate) const ALL: &'static [Self] = &[$(Self::$variant),*];

            /// Source name, value type and documentation.
            pub(crate) fn describe(self) -> (&'static str, &'static str, &'static str) {
                match self {
                    $(Self::$variant => ($text, $ty, $doc)),*
                }
            }

            pub fn name(self) -> &'static str {
                self.describe().0
            }

            pub(crate) fn value_type(self) -> &'static str {
                self.describe().1
            }

            pub(crate) fn from_name(name: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|property| property.name() == name)
            }
        }
    };
}

properties!(
    /// `tx.<property>`
    TxProperty {
        Version => ("version", "int", "Transaction version."),
        Locktime => ("locktime", "int", "Transaction nLockTime. Not a clock; use checkTime for time."),
        NumInputs => ("numInputs", "int", "Number of transaction inputs."),
        NumOutputs => ("numOutputs", "int", "Number of transaction outputs."),
        Weight => ("weight", "int", "Transaction weight without witness data: 4 × the stripped size."),
        Id => ("id", "bytes32", "Transaction id, in internal byte order (the reverse of its hex display)."),
    }
);

properties!(
    /// `tx.inputs[i].<property>`
    InputProperty {
        Value => ("value", "int", "Input value in satoshis."),
        WitnessVersion => ("witnessVersion", "int", "Witness version (0-16) of the input's script, past any checkpoint, or -1 for a non-witness script."),
        Sequence => ("sequence", "int", "Input nSequence."),
        Outpoint => ("outpoint", "Outpoint", "Outpoint the input spends: {txid, vout}, txid in internal byte order. In an Arkade transaction it is the checkpoint output, not the virtual output."),
        ArkadeScriptHash => ("arkadeScriptHash", "bytes32", "ArkScriptHash tagged hash of the input's Arkade Script. Fails the spend when the input has none."),
        ArkadeWitnessHash => ("arkadeWitnessHash", "bytes32", "ArkWitnessHash tagged hash of the input's Arkade witness; 32 zero bytes when it is empty. Fails the spend when the input has no Arkade Script."),
        Script => ("script", "ScriptPubKey", "The input's witness program and version, {program, version}, from one inspection, past any checkpoint. A non-witness script gives its SHA-256 and -1."),
    }
);

properties!(
    /// `tx.outputs[o].<property>`
    OutputProperty {
        Value => ("value", "int", "Output value in satoshis."),
        WitnessVersion => ("witnessVersion", "int", "Witness version (0-16) of the output's script, or -1 for a non-witness script such as OP_RETURN."),
        Script => ("script", "ScriptPubKey", "The output's witness program and version, {program, version}, from one inspection. A non-witness script gives its SHA-256 and -1."),
    }
);

properties!(
    /// `this.<property>`
    ThisProperty {
        ActiveInputIndex => ("activeInputIndex", "int", "Index of the input being spent."),
        Expiry => ("expiry", "int", "Unix expiry of the virtual output being spent, in seconds. Fails the spend when unavailable."),
    }
);

properties!(
    /// `group.<property>` on an `AssetGroup`
    GroupProperty {
        NumInputs => ("numInputs", "int", "Number of the group's input records."),
        NumOutputs => ("numOutputs", "int", "Number of the group's output records."),
        SumInputs => ("sumInputs", "int", "Total amount of the group's inputs."),
        SumOutputs => ("sumOutputs", "int", "Total amount of the group's outputs."),
        Delta => ("delta", "int", "sumOutputs minus sumInputs: positive when minting, negative when burning."),
        HasControl => ("hasControl", "bool", "Whether the group has a control asset."),
        ControlAssetId => ("controlAssetId", "AssetId", "Id of the group's control asset. Fails the spend when there is none."),
        MetadataHash => ("metadataHash", "bytes32", "Merkle root of the group's metadata; 32 zero bytes when it has none."),
        AssetId => ("assetId", "AssetId", "Id of the group's asset; a fresh issuance's is {tx.id, the group's index}."),
        IsFresh => ("isFresh", "bool", "Whether the group issues a new asset."),
    }
);

properties!(
    /// `group.inputs[j].<property>`, `group.outputs[j].<property>`
    GroupIoProperty {
        Amount => ("amount", "int", "Record amount."),
        Type => ("type", "int", "1 for a local input, 2 for a proof input; always 1 for an output."),
        Index => ("index", "int", "An output's vout, a local input's vin, or the output a proof input references."),
        Txid => ("txid", "bytes32", "A proof input's source transaction. Fails the spend on a local input."),
    }
);

properties!(
    /// `tx.inputs[i].assets[j].<property>`, `tx.outputs[o].assets[j].<property>`
    AssetProperty {
        AssetId => ("assetId", "AssetId", "Asset id: {txid, gidx}."),
        Amount => ("amount", "int", "Asset amount."),
    }
);

properties!(
    /// `tx.proof.<property>`, a field of the message a proof signs
    ProofProperty {
        Present => ("present", "bool", "Whether the operator is checking a proof, the same as tx.proof.has(\"type\"). False outside a proof."),
        Type => ("type", "bytes", "The proof message type, the same as tx.proof.field(\"type\"). Fails the spend outside a proof."),
        HasOnchainOutputs => ("hasOnchainOutputs", "bool", "Whether the proof message lists any onchain output, the same as tx.proof.has(\"onchain_output_indexes.0\"). False outside a proof, on message types without onchain_output_indexes, or when the list is empty or null."),
        ExpireAt => ("expireAt", "int", "Expiry timestamp of the proof message in seconds, the same as bytes2int(tx.proof.field(\"expire_at\")). 0 means no expiry, so expireAt <= limit accepts a proof that never expires. Present on all six message types; fails the spend outside a proof or when absent."),
        ValidAt => ("validAt", "int", "Start timestamp of the proof message in seconds, the same as bytes2int(tx.proof.field(\"valid_at\")). 0 means no lower bound. Present on register and estimate-intent-fee messages; fails the spend outside a proof or when absent."),
    }
);

impl ProofProperty {
    /// The message path the property reads, and whether it reads only the path's presence.
    pub(crate) fn field(self) -> (&'static str, bool) {
        match self {
            Self::Present => ("type", true),
            Self::Type => ("type", false),
            Self::HasOnchainOutputs => ("onchain_output_indexes.0", true),
            Self::ExpireAt => ("expire_at", false),
            Self::ValidAt => ("valid_at", false),
        }
    }
}

/// `tx.proof.<TYPE>`: each proof message type and the bytes it spells.
pub(crate) const PROOF_MESSAGE_TYPES: &[(&str, &str)] = &[
    ("REGISTER", "register"),
    ("DELETE", "delete"),
    ("GET_PENDING_TX", "get-pending-tx"),
    ("ESTIMATE_INTENT_FEE", "estimate-intent-fee"),
    ("GET_INTENT", "get-intent"),
    ("GET_DATA", "get-data"),
];

/// The bytes the proof message type constant `name` spells.
pub(crate) fn proof_message_type(name: &str) -> Option<&'static str> {
    PROOF_MESSAGE_TYPES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, value)| *value)
}
