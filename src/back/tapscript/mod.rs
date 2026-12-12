//! L1 tapscript leaves: spells the assembly of a leaf `crate::front::tapscript` checked.

use crate::front::program::body::Operator;
use crate::front::syntax::ast::TimeUnit;
use crate::front::tapscript::{CheckedLeaf, LeafScript, LockValue, Pushed, Timelock, TimelockKind};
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
            Pushed::Operator(value) => operator_asm(*value).to_string(),
        }
    }
}

fn operator_asm(value: Operator) -> &'static str {
    match value {
        Operator::Key => "<OPERATOR_KEY>",
        Operator::ExitDelay => "<OPERATOR_EXIT_DELAY>",
    }
}

/// The sequence or locktime the leaf pushes. BIP68 counts a relative time in units of 512 seconds
/// and marks it with bit 22.
fn lock_asm(timelock: &Timelock) -> String {
    match (&timelock.value, timelock.kind, timelock.unit) {
        (LockValue::Number(n), TimelockKind::Csv, Some(TimeUnit::Seconds)) => {
            ((n / 512) | (1 << 22)).to_string()
        }
        (LockValue::Number(n), ..) => n.to_string(),
        (LockValue::Constructor(name), ..) => format!("<{name}>"),
        (LockValue::Operator(value), ..) => operator_asm(*value).to_string(),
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

    if let Some(timelock) = script.timelock() {
        asm.push(lock_asm(timelock));
        let op = match timelock.kind {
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

/// The asm of `checkSig(operatorSig, tweak(operator, function))`.
pub(crate) fn default_leaf_asm(function: &str) -> Vec<String> {
    emit_leaf_asm(&LeafScript::default_for(function))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_csv_seconds_are_encoded() {
        use TimeUnit::{Blocks, Seconds};
        let asm = |value, unit, kind| lock_asm(&Timelock { kind, unit, value });
        let number = LockValue::Number;
        assert_eq!(
            asm(number(1024), Some(Seconds), TimelockKind::Csv),
            "4194306"
        );
        assert_eq!(asm(number(144), Some(Blocks), TimelockKind::Csv), "144");
        assert_eq!(asm(number(144), None, TimelockKind::Csv), "144");
        let parameter = LockValue::Constructor("exitDelay".into());
        assert_eq!(asm(parameter, None, TimelockKind::Csv), "<exitDelay>");
        let delay = LockValue::Operator(Operator::ExitDelay);
        assert_eq!(asm(delay, None, TimelockKind::Csv), "<OPERATOR_EXIT_DELAY>");
        assert_eq!(
            asm(number(1_700_000_000), Some(Seconds), TimelockKind::Cltv),
            "1700000000"
        );
    }
}
