//! L1 tapscript leaves: spells the assembly of a leaf `crate::front::tapscript` checked.

use crate::front::tapscript::{CheckedLeaf, LeafScript, Pushed, TimelockKind};
use crate::vm::{
    OP_CHECKLOCKTIMEVERIFY, OP_CHECKSEQUENCEVERIFY, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_DROP,
    OP_EQUAL, OP_EQUALVERIFY, OP_SIZE, OP_VERIFY,
};

impl Pushed {
    pub(crate) fn asm(&self) -> String {
        match self {
            Pushed::Literal(token) => token.clone(),
            Pushed::Constructor(name) => format!("<{name}>"),
            Pushed::TweakedConstructor { base, func } => format!("<TWEAK:{base}:{func}>"),
            Pushed::TweakedOperator(func) => format!("<OPERATOR_KEY:{func}>"),
            Pushed::Operator(placeholder) => format!("<{placeholder}>"),
        }
    }
}

fn emit_multisig(keys: &[Pushed], asm: &mut Vec<String>) {
    for (i, k) in keys.iter().enumerate() {
        asm.push(k.asm());
        if i == keys.len() - 1 {
            asm.push(OP_CHECKSIG.to_string());
        } else {
            asm.push(OP_CHECKSIGVERIFY.to_string());
        }
    }
}

/// The operator's closure byte order: condition? · timelock? · multisig.
pub fn emit_leaf_asm(script: &LeafScript) -> Vec<String> {
    let mut asm = Vec::new();

    if let Some((hash_fn, preimage_width, hash)) = script.condition() {
        if let Some(width) = preimage_width {
            asm.extend([
                OP_SIZE.to_string(),
                width.to_string(),
                OP_EQUALVERIFY.to_string(),
            ]);
        }
        asm.push(hash_fn.opcode().to_string());
        asm.push(hash.asm());
        asm.push(OP_EQUAL.to_string());
        asm.push(OP_VERIFY.to_string());
    }

    if let Some((bound, kind)) = script.timelock() {
        asm.push(bound.asm());
        let op = match kind {
            TimelockKind::Csv => OP_CHECKSEQUENCEVERIFY,
            TimelockKind::Cltv => OP_CHECKLOCKTIMEVERIFY,
        };
        asm.push(op.to_string());
        asm.push(OP_DROP.to_string());
    }

    emit_multisig(script.keys(), &mut asm);
    asm
}

pub(crate) fn leaf_asm(leaf: &CheckedLeaf) -> Vec<String> {
    emit_leaf_asm(leaf.script())
}

/// The asm of `checkSig(operatorSig, tweak(operatorKey, function))`.
pub(crate) fn default_leaf_asm(function: &str) -> Vec<String> {
    emit_leaf_asm(&LeafScript::default_for(function))
}
