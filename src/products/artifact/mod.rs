//! The compiled contract as it is serialized to JSON: the public artifact format.

pub(crate) mod abi;
pub(crate) mod cost;
mod error;
pub(crate) mod hash;
pub(crate) mod invariants;
pub(crate) mod source_map;
pub(crate) mod spend_groups;

pub(crate) use error::Error;

use std::collections::BTreeMap;

use serde::{de, Deserialize, Deserializer, Serialize};

use crate::front::syntax::ast::{Parameter, StructDefinition};

fn is_false(value: &bool) -> bool {
    !*value
}

pub const ARTIFACT_FORMAT_VERSION: u32 = 1;

/// Function input parameter
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct FunctionInput {
    /// Parameter name
    pub name: String,
    /// Parameter type
    #[serde(rename = "type")]
    pub param_type: String,
}

/// A single element in a tapleaf's [`AbiLeaf::witness`] array.
///
/// The `encoding` field is a stable identifier that code generators
/// (TypeScript, Go, …) can switch on to pick the correct serializer:
///
/// | encoding        | description                                   |
/// |-----------------|-----------------------------------------------|
/// | `schnorr-64`    | 64-byte Schnorr signature (BIP-340)           |
/// | `raw`           | arbitrary byte array (caller decides length)  |
/// | `raw-20`        | 20-byte array (e.g., HASH160)                 |
/// | `raw-32`        | 32-byte array (e.g., SHA256, txid)            |
/// | `scriptnum`     | Bitcoin CScriptNum (variable-length LE)       |
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct WitnessElement {
    /// Input name
    pub name: String,
    /// Arkade Language type string (e.g., `"pubkey"`, `"signature"`, `"bytes32"`)
    #[serde(rename = "type")]
    pub elem_type: String,
    /// Wire-encoding descriptor for client stub generators
    pub encoding: String,
    /// True when Arkade infrastructure supplies this witness field.
    #[serde(default, skip_serializing_if = "is_false")]
    pub injected: bool,
}

/// The Arkade Script that the operator runs for a function's spend group.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ArkadeScript {
    /// Function inputs, one per declared function parameter. No operator sigs.
    pub inputs: Vec<FunctionInput>,
    /// Arkade Script assembly.
    pub asm: Vec<String>,
    /// The entry-file statement each run of `asm` tokens was compiled from; tokens the
    /// compiler adds itself, such as the final cleanup, are not covered. Written to the
    /// debug file (`ContractJson::debug_info`), not the artifact.
    #[serde(skip_serializing, default)]
    pub source_map: Vec<SourceRange>,
    /// Resource usage for reports; not part of the artifact.
    #[serde(skip)]
    pub costs: Vec<Cost>,
}

/// A run of Arkade Script tokens and the source statement they come from.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct SourceRange {
    /// Half-open range of indexes into `asm`.
    pub asm: [usize; 2],
    /// 1-based `[line, column]` of the statement's start and end, with columns in UTF-16
    /// code units.
    pub start: [usize; 2],
    pub end: [usize; 2],
    /// The statement's `require` message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Resource usage: script bytes (a lower bound, since variable-width arguments can add
/// more), stack peak, or an upper bound on executions of a named opcode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cost {
    pub name: String,
    pub used: usize,
}

/// One L1 tapleaf within a spend group.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AbiLeaf {
    /// Leaf name (source tapscript name, or the Arkade Script function's name for a synthesized
    /// default).
    pub name: String,
    /// The inputs supplied at spend time, in the source tapscript's declaration order, or the
    /// single `operatorSig` for a synthesized default, with `injected` on the operator's
    /// signatures. Not the stack order: the leaf script consumes the preimage, if any, then a
    /// signature per key in the order the keys are written, so a client builds the stack from
    /// the closure, signatures by key with the preimage on top.
    pub witness: Vec<WitnessElement>,
    /// Tapleaf assembly (pubkeys + ops; signatures live in `witness`).
    pub asm: Vec<String>,
}

/// A spend group: an optional Arkade Script plus its L1 leaves.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AbiFunctionGroup {
    /// Group name (function name, or a standalone leaf's own name).
    pub name: String,
    /// Absent for groups containing only standalone leaves.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arkade: Option<ArkadeScript>,
    /// L1 tapleaves grouped under this entry.
    pub leaves: Vec<AbiLeaf>,
}

/// JSON output for a contract
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ContractJson {
    #[serde(rename = "formatVersion")]
    pub format_version: u32,
    #[serde(rename = "contractName")]
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub structs: Vec<StructDefinition>,
    #[serde(rename = "constructorInputs")]
    pub parameters: Vec<Parameter>,
    pub functions: Vec<AbiFunctionGroup>,
    /// The `codeHash` of each contract a `<CONTRACT:Name(...)>` placeholder names, by name.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub contracts: BTreeMap<String, String>,
    /// `sha256:` and the SHA-256 of the compact JSON of the fields above in a canonical copy that
    /// renames every identifier by position, so it covers what the scripts do and not the names.
    #[serde(rename = "codeHash", skip_serializing_if = "Option::is_none")]
    pub code_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceBundle>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compiler: Option<CompilerInfo>,
    #[serde(rename = "updatedAt", skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(skip_serializing, flatten, deserialize_with = "contract_metadata")]
    pub warnings: Vec<String>,
}

/// Read warnings and reject the test artifact's `tests` key, even when empty.
/// Other metadata outside the contract schema is ignored.
fn contract_metadata<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    struct Metadata {
        #[serde(default)]
        warnings: Vec<String>,
        #[serde(default, rename = "tests", deserialize_with = "reject_tests")]
        _tests: (),
    }

    fn reject_tests<'de, D: Deserializer<'de>>(_: D) -> Result<(), D::Error> {
        Err(de::Error::custom("unexpected tests in a contract artifact"))
    }

    Ok(Metadata::deserialize(d)?.warnings)
}

impl ContractJson {
    /// The debug file: each Arkade Script's source map keyed by spend group name, linked to this
    /// artifact by its fingerprint. Positions point into the artifact's `source` bundle.
    pub fn debug_info(&self) -> serde_json::Value {
        let functions: serde_json::Map<_, _> = self
            .functions
            .iter()
            .filter_map(|group| {
                let arkade = group.arkade.as_ref()?;
                Some((
                    group.name.clone(),
                    serde_json::json!({ "sourceMap": arkade.source_map }),
                ))
            })
            .collect();
        serde_json::json!({
            "formatVersion": 1,
            "artifactFingerprint": self.fingerprint,
            "functions": functions,
        })
    }
}

/// The test artifact `--tests` writes. It always has `tests` and omits the deployable
/// artifact's `codeHash` and `fingerprint`.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TestArtifact {
    #[serde(rename = "formatVersion")]
    pub format_version: u32,
    #[serde(rename = "contractName")]
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub structs: Vec<StructDefinition>,
    /// The parameters whose placeholders the runner fills, as for a contract.
    #[serde(rename = "constructorInputs")]
    pub parameters: Vec<Parameter>,
    /// The entry contract's spend groups with their source maps. Only concrete contracts have them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<TestFunctionGroup>,
    /// The entry file's own tests, in declaration order.
    pub tests: Vec<TestCase>,
    /// The `codeHash` of each contract a `<CONTRACT:Name(...)>` placeholder names, by name.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub contracts: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceBundle>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compiler: Option<CompilerInfo>,
    #[serde(rename = "updatedAt", skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(skip_serializing, default)]
    pub warnings: Vec<String>,
}

/// A spend group in a test artifact.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TestFunctionGroup {
    #[serde(flatten)]
    pub group: AbiFunctionGroup,
    /// The Arkade Script's entry-file ranges from [`ContractJson::debug_info`], absent for
    /// tapscript-only groups.
    #[serde(rename = "sourceMap", skip_serializing_if = "Option::is_none")]
    pub source_map: Option<Vec<SourceRange>>,
}

/// A test function: it passes when its Arkade Script succeeds with its inputs as the witness, or
/// with `fails`, when the VM fails the `OP_VERIFY` of a check with that message.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TestCase {
    pub name: String,
    /// The message of the `require` the test expects to fail.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fails: Option<String>,
    /// Each `@case`: the push token of every input leaf, in the order of `arkade.inputs`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cases: Vec<Vec<String>>,
    /// The test's inputs and assembly, compiled unoptimized.
    pub arkade: ArkadeScript,
    /// The `OP_VERIFY` of each `require` with a message, in assembly order.
    pub checks: Vec<TestCheck>,
    /// The `OP_VERIFY` of each `assume`, by its index in `asm`: a run that fails there is
    /// discarded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumes: Vec<usize>,
    /// The statement, in any file of `source`, each run of `asm` tokens comes from.
    #[serde(rename = "sourceMap")]
    pub source_map: Vec<TestSourceRange>,
}

/// The `OP_VERIFY` that checks a `require`'s condition, by its index in `asm`, and its message.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct TestCheck {
    pub at: usize,
    pub message: String,
}

/// A [`SourceRange`] in a test, with the path in `source` of the file its statement is in.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct TestSourceRange {
    /// Half-open range of indexes into `asm`.
    pub asm: [usize; 2],
    pub file: String,
    /// 1-based `[line, column]` of the statement's start and end, with columns in UTF-16
    /// code units.
    pub start: [usize; 2],
    pub end: [usize; 2],
    /// The statement's `require` message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Original files needed to reproduce a compilation without filesystem access.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SourceBundle {
    pub entry: String,
    pub files: BTreeMap<String, String>,
}

/// Compiler information
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CompilerInfo {
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub options: Option<crate::CompileOptions>,
}
