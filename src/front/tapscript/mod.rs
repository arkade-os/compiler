//! Tapscript leaves as the operator recognizes them: [`leaf`] checks each tapscript against the
//! closure shapes the operator accepts and resolves what its leaf pushes, and
//! `crate::back::tapscript` spells the leaf.

pub(crate) mod leaf;

use std::{error, fmt};

use crate::front::program::body::Operator;
use crate::front::program::DefId;
use crate::front::syntax::ast::{Function, HashFn, TimeUnit};
use crate::language::types::TypeName;
use crate::vm::limits::MAX_STACK_ITEMS;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TapscriptError {
    ConditionAfterMultisig {
        tapscript: String,
    },
    ConditionAfterTimelock {
        tapscript: String,
    },
    SecondCondition {
        tapscript: String,
    },
    TimelockAfterMultisig {
        tapscript: String,
    },
    SecondTimelock {
        tapscript: String,
    },
    SecondSignatureCheck {
        tapscript: String,
    },
    MissingSignatureCheck {
        tapscript: String,
    },
    ConditionWithCltv {
        tapscript: String,
    },
    HelperBinding {
        tapscript: String,
        func: String,
        is_static: bool,
    },
    TweakToOtherFunction {
        tapscript: String,
        func: String,
    },
    CsvDelayOnFunctionLeaf {
        tapscript: String,
    },
    MissingFunctionTweak {
        tapscript: String,
    },
    TweakTargetsDiffer {
        tapscript: String,
    },
    InputInLeafScript {
        tapscript: String,
        name: String,
        role: &'static str,
    },
    UnknownKey {
        tapscript: String,
        key: String,
    },
    InvalidTweakBase {
        tapscript: String,
        base: String,
        func: String,
    },
    UnknownTweakFunction {
        tapscript: String,
        base: String,
        func: String,
    },
    AmbiguousTweakTargets {
        tapscript: String,
        base: String,
    },
    SignatureCountMismatch {
        tapscript: String,
        keys: usize,
        signatures: usize,
    },
    UndeclaredSignature {
        tapscript: String,
        signature: String,
    },
    PreimageNotInput {
        tapscript: String,
        preimage: String,
        constructor: bool,
    },
    HashValueNotParameter {
        tapscript: String,
        hash: String,
    },
    HashValueType {
        tapscript: String,
        hash_fn: &'static str,
        hash: String,
        found: String,
        expected: &'static str,
    },
    ExitDelayWithUnit {
        tapscript: String,
    },
    /// `raw` is the constructor parameter that could be pushed without the unit.
    TimelockNotInteger {
        tapscript: String,
        call: &'static str,
        operand: String,
        raw: Option<String>,
    },
    TimelockNotOperand {
        tapscript: String,
        value: String,
    },
    TimelockType {
        tapscript: String,
        value: String,
        found: String,
    },
    TimelockOutOfRange {
        tapscript: String,
        call: &'static str,
        operand: String,
        expected: &'static str,
    },
    ForfeitWithoutOperator {
        tapscript: String,
    },
    StackLimit {
        tapscript: String,
        items: usize,
    },
    KeyWidth {
        tapscript: String,
        key: String,
        bytes: usize,
    },
    WitnessInputReused {
        tapscript: String,
        input: String,
    },
    IndexNotConstant {
        tapscript: String,
        binding: String,
    },
}

impl fmt::Display for TapscriptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TapscriptError::ConditionAfterMultisig { tapscript } => write!(
                f,
                "tapscript `{tapscript}`: condition must come before the multisig (out of order)"
            ),
            TapscriptError::ConditionAfterTimelock { tapscript } => write!(
                f,
                "tapscript `{tapscript}`: condition must come before the timelock (out of order)"
            ),
            TapscriptError::SecondCondition { tapscript } => write!(
                f,
                "tapscript `{tapscript}`: at most one condition (single hashlock) is allowed"
            ),
            TapscriptError::TimelockAfterMultisig { tapscript } => write!(
                f,
                "tapscript `{tapscript}`: timelock must come before the multisig (out of order)"
            ),
            TapscriptError::SecondTimelock { tapscript } => write!(
                f,
                "tapscript `{tapscript}`: only one timelock (CSV or CLTV) per leaf"
            ),
            TapscriptError::SecondSignatureCheck { tapscript } => write!(
                f,
                "tapscript `{tapscript}`: only one checkSig/checkMultisig suffix per leaf"
            ),
            TapscriptError::MissingSignatureCheck { tapscript } => write!(
                f,
                "tapscript `{tapscript}`: missing checkSig/checkMultisig suffix (no multisig)"
            ),
            TapscriptError::ConditionWithCltv { tapscript } => write!(
                f,
                "tapscript `{tapscript}`: condition + CLTV is not a recognized closure shape; \
                 split into two tapscripts (one ConditionMultisig forfeit, one CLTV forfeit)"
            ),
            TapscriptError::HelperBinding {
                tapscript,
                func,
                is_static,
            } => write!(
                f,
                "tapscript `{tapscript}` cannot bind to `{func}`, which {} and so has no Arkade \
                 Script of its own",
                if *is_static {
                    "is static"
                } else {
                    "returns a value"
                }
            ),
            TapscriptError::TweakToOtherFunction { tapscript, func } => write!(
                f,
                "function-bound tapscript `{tapscript}` may tweak keys only to `{tapscript}`, not \
                 `{func}`"
            ),
            TapscriptError::CsvDelayOnFunctionLeaf { tapscript } => write!(
                f,
                "tapscript `{tapscript}` has a CSV delay, so it sits beside `{tapscript}`'s default \
                 leaf, which is named `{tapscript}`; give the tapscript another name, and it still \
                 joins `{tapscript}`'s spend group through its tweak"
            ),
            TapscriptError::MissingFunctionTweak { tapscript } => write!(
                f,
                "function-bound tapscript `{tapscript}` must tweak a key to `{tapscript}`, e.g. \
                 tweak(operator, {tapscript})"
            ),
            TapscriptError::TweakTargetsDiffer { tapscript } => write!(
                f,
                "tapscript `{tapscript}`: keys may be tweaked to only one function"
            ),
            TapscriptError::InputInLeafScript {
                tapscript,
                name,
                role,
            } => write!(
                f,
                "tapscript `{tapscript}`: `{name}` is a tapscript input, but a {role} is part of \
                 the leaf script, which is fixed when the address is made; take it from a \
                 constructor parameter"
            ),
            TapscriptError::UnknownKey { tapscript, key } => {
                write!(f, "unknown key `{key}` in tapscript `{tapscript}`")
            }
            TapscriptError::InvalidTweakBase {
                tapscript,
                base,
                func,
            } => write!(
                f,
                "tweak({base}, {func}) in tapscript `{tapscript}`: `{base}` is not `operator` or a \
                 constructor pubkey"
            ),
            TapscriptError::UnknownTweakFunction {
                tapscript,
                base,
                func,
            } => write!(
                f,
                "tweak({base}, {func}) in tapscript `{tapscript}`: no function named `{func}`"
            ),
            TapscriptError::AmbiguousTweakTargets { tapscript, base } => write!(
                f,
                "ambiguous constructor tweak targets for `{base}` in tapscript `{tapscript}`"
            ),
            TapscriptError::SignatureCountMismatch {
                tapscript,
                keys,
                signatures,
            } => write!(
                f,
                "tapscript `{tapscript}`: checkSig/checkMultisig has {keys} key(s) but \
                 {signatures} signature(s); signatures must align 1:1 with keys"
            ),
            TapscriptError::UndeclaredSignature {
                tapscript,
                signature,
            } => write!(
                f,
                "tapscript `{tapscript}`: signature operand `{signature}` is not a declared \
                 `signature` input"
            ),
            TapscriptError::PreimageNotInput {
                tapscript,
                preimage,
                constructor,
            } => {
                write!(f, "tapscript `{tapscript}`: hash preimage `{preimage}` is ")?;
                f.write_str(if *constructor {
                    "a constructor parameter, but the leaf consumes its preimage from the \
                     witness; declare it as a tapscript input"
                } else {
                    "not a tapscript input"
                })
            }
            TapscriptError::HashValueNotParameter { tapscript, hash } => write!(
                f,
                "tapscript `{tapscript}`: hash value `{hash}` is not a scalar constructor parameter"
            ),
            TapscriptError::HashValueType {
                tapscript,
                hash_fn,
                hash,
                found,
                expected,
            } => write!(
                f,
                "tapscript `{tapscript}`: {hash_fn} value `{hash}` has type '{found}', expected \
                 {expected}"
            ),
            TapscriptError::ExitDelayWithUnit { tapscript } => write!(
                f,
                "tapscript `{tapscript}`: operatorExitDelay has its own unit; write \
                 older(operatorExitDelay)"
            ),
            TapscriptError::TimelockNotInteger {
                tapscript,
                call,
                operand,
                raw,
            } => {
                write!(
                    f,
                    "tapscript `{tapscript}`: {call}({operand}) takes an integer literal or \
                     constant"
                )?;
                match raw {
                    Some(value) => write!(f, "; pass `{value}` without a unit to push it raw"),
                    None => Ok(()),
                }
            }
            TapscriptError::TimelockNotOperand { tapscript, value } => write!(
                f,
                "tapscript `{tapscript}`: timelock `{value}` is not a literal or scalar \
                 constructor parameter"
            ),
            TapscriptError::TimelockType {
                tapscript,
                value,
                found,
            } => write!(
                f,
                "tapscript `{tapscript}`: timelock `{value}` has type '{found}', expected 'int'"
            ),
            TapscriptError::TimelockOutOfRange {
                tapscript,
                call,
                operand,
                expected,
            } => write!(
                f,
                "tapscript `{tapscript}`: {call}({operand}) must be {expected}"
            ),
            TapscriptError::StackLimit { tapscript, items } => write!(
                f,
                "tapscript `{tapscript}` holds {items} stack items, above the VM limit of \
                 {MAX_STACK_ITEMS}"
            ),
            TapscriptError::ForfeitWithoutOperator { tapscript } => write!(
                f,
                "forfeit tapscript `{tapscript}` must include `operator` or `tweak(operator, fn)` \
                 (the operator co-signs every offchain spend)"
            ),
            TapscriptError::KeyWidth {
                tapscript,
                key,
                bytes,
            } => write!(
                f,
                "tapscript `{tapscript}`: key {key} is {bytes} bytes; tapscript keys are 32-byte \
                 x-only public keys"
            ),
            TapscriptError::WitnessInputReused { tapscript, input } => write!(
                f,
                "tapscript `{tapscript}`: input `{input}` is used more than once, but the witness \
                 carries each input once; declare a separate input for each use"
            ),
            TapscriptError::IndexNotConstant { tapscript, binding } => write!(
                f,
                "tapscript `{tapscript}`: `{binding}` must be indexed by an integer literal or \
                 constant"
            ),
        }
    }
}

impl error::Error for TapscriptError {}

/// An operand the leaf script pushes. The script is fixed when the address is made, so no
/// tapscript input can be one; inputs reach the leaf only as witness elements. `Constructor`
/// takes any name; `LeafScript` is what keeps inputs out.
#[derive(Debug, Clone, PartialEq)]
pub enum Pushed {
    /// Assembled as written: a number or a hex string.
    Literal(String),
    Constructor(String),
    /// A constructor pubkey tweaked by `func`'s Arkade Script hash.
    TweakedConstructor {
        base: String,
        func: String,
    },
    /// The operator key tweaked by `func`'s Arkade Script hash.
    TweakedOperator(String),
    Operator(Operator),
}

/// `older(value)` or `after(value)`, with the unit the source gives it.
#[derive(Debug, Clone)]
pub(crate) struct Timelock {
    pub(crate) kind: TimelockKind,
    pub(crate) unit: Option<TimeUnit>,
    pub(crate) value: LockValue,
}

#[derive(Debug, Clone)]
pub(crate) enum LockValue {
    /// In the timelock's unit, or the raw sequence or locktime without one.
    Number(u32),
    /// A constructor parameter that holds the raw sequence or locktime.
    Constructor(String),
    Operator(Operator),
}

/// A closure with resolved pushed operands. Its fields are private, so only this module builds
/// one: `leaf::check`, once it has refused every tapscript input in a pushed slot, and the
/// synthesized default leaf.
#[derive(Debug, Clone)]
pub struct LeafScript {
    /// The digest, the preimage width it pins, and the hash the preimage must match.
    condition: Option<(HashFn, Option<usize>, Pushed)>,
    timelock: Option<Timelock>,
    keys: Vec<Pushed>,
}

impl LeafScript {
    /// `checkSig(operatorSig, tweak(operator, function))`.
    pub(crate) fn default_for(function: &str) -> Self {
        LeafScript {
            condition: None,
            timelock: None,
            keys: vec![Pushed::TweakedOperator(function.into())],
        }
    }

    pub(crate) fn condition(&self) -> Option<&(HashFn, Option<usize>, Pushed)> {
        self.condition.as_ref()
    }

    pub(crate) fn timelock(&self) -> Option<&Timelock> {
        self.timelock.as_ref()
    }

    pub(crate) fn keys(&self) -> &[Pushed] {
        &self.keys
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TimelockKind {
    /// `older`: relative, checked by `OP_CHECKSEQUENCEVERIFY`.
    Csv,
    /// `after`: absolute, checked by `OP_CHECKLOCKTIMEVERIFY`.
    Cltv,
}

/// Whether `function` compiles to an Arkade Script of its own: always without a modifier, and as a
/// private function once one of `leaves`, its contract's, tweaks a key to it.
pub(crate) fn has_own_script(function: &Function, leaves: &[CheckedLeaf]) -> bool {
    !function.is_private || leaves.iter().any(|leaf| leaf.group == function.name)
}

/// An author-written leaf that passed its checks, with what emission needs from them.
pub(crate) struct CheckedLeaf {
    pub(crate) tapscript: DefId,
    script: LeafScript,
    pub(crate) name: String,
    /// The function whose group the leaf joins, or the leaf's own name when it tweaks none.
    pub(crate) group: String,
    pub(crate) witness: Vec<LeafInput>,
    /// Whether the leaf is an offchain path, which a CSV delay rules out: an offchain spend sets
    /// nSequence final.
    pub(crate) forfeit: bool,
}

/// A value the leaf takes from its witness.
pub(crate) struct LeafInput {
    pub(crate) name: String,
    pub(crate) ty: TypeName,
    /// Whether the operator supplies it.
    pub(crate) injected: bool,
}

impl CheckedLeaf {
    pub(crate) fn script(&self) -> &LeafScript {
        &self.script
    }
}

#[cfg(test)]
mod tests;
