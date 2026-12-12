//! Tapscript leaves as the operator recognizes them: checks each tapscript against the closure
//! shapes the operator accepts and resolves what its leaf pushes. `crate::back::tapscript` spells
//! the leaf.

pub(crate) mod leaf;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::{error, fmt};

use crate::diagnostics::Span;
use crate::front::program::body::Operator;
use crate::front::program::{DefId, DefKind, Program};
use crate::front::syntax::ast::{
    digest_accepts, Contract, HashFn, KeyExpr, NamedTapscript, TapItem, TapOperand, TimeUnit,
    OPERATOR, OPERATOR_EXIT_DELAY,
};
use crate::front::types::legacy_ast;
use crate::language::types::{bytes_of_width, ArkType, TypeName};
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
    EmptyKeySet {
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
            TapscriptError::EmptyKeySet { tapscript } => {
                write!(f, "tapscript `{tapscript}`: empty key set (F1)")
            }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosureClass {
    Multisig,
    CltvMultisig,
    CsvMultisig,
    ConditionMultisig,
    ConditionCsvMultisig,
}

impl ClosureClass {
    pub fn is_forfeit(&self) -> bool {
        matches!(
            self,
            ClosureClass::Multisig | ClosureClass::CltvMultisig | ClosureClass::ConditionMultisig
        )
    }
}

#[derive(Debug, Clone)]
pub struct Closure {
    pub class: ClosureClass,
    pub preimage_width: Option<usize>,
    pub keys: Vec<KeyExpr>,
}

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
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Timelock {
    pub(crate) kind: TimelockKind,
    pub(crate) unit: Option<TimeUnit>,
    pub(crate) value: LockValue,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum LockValue {
    /// In the timelock's unit, or the raw sequence or locktime without one.
    Number(u32),
    /// A constructor parameter that holds the raw sequence or locktime.
    Constructor(String),
    Operator(Operator),
}

/// A closure with resolved pushed operands. Its fields are private, so only this module builds
/// one: `resolve_leaf_script`, once it has refused every tapscript input in a pushed slot, and
/// the synthesized default leaf.
#[derive(Debug, Clone, PartialEq)]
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

/// Enforces the `condition? · timelock? · multisig` template in source order. The compiler does
/// not reorder, so any out-of-order, duplicate or unrepresentable combination is an error.
pub(crate) fn parse_closure(ts: &NamedTapscript) -> Result<Closure, TapscriptError> {
    let mut condition: Option<(HashFn, String)> = None;
    let mut preimage_width = None;
    let mut timelock: Option<(String, Option<TimeUnit>)> = None;
    let mut is_csv = false;
    let mut multisig: Option<Vec<KeyExpr>> = None;

    for item in &ts.items {
        match item {
            TapItem::Hash {
                hash_fn,
                preimage,
                hash,
            } => {
                if multisig.is_some() {
                    return Err(TapscriptError::ConditionAfterMultisig {
                        tapscript: ts.name.clone(),
                    });
                }
                if timelock.is_some() {
                    return Err(TapscriptError::ConditionAfterTimelock {
                        tapscript: ts.name.clone(),
                    });
                }
                if condition.is_some() {
                    return Err(TapscriptError::SecondCondition {
                        tapscript: ts.name.clone(),
                    });
                }
                condition = Some((hash_fn.clone(), hash.to_string()));
                preimage_width = ts
                    .inputs
                    .iter()
                    .find(|p| *preimage == *p.name)
                    .and_then(|p| match p.param_type.ark_type() {
                        ArkType::Bytes20 => Some(20),
                        ArkType::Bytes32 => Some(32),
                        _ => None,
                    });
            }
            TapItem::Older { value, unit } | TapItem::After { value, unit } => {
                if multisig.is_some() {
                    return Err(TapscriptError::TimelockAfterMultisig {
                        tapscript: ts.name.clone(),
                    });
                }
                if timelock.is_some() {
                    return Err(TapscriptError::SecondTimelock {
                        tapscript: ts.name.clone(),
                    });
                }
                timelock = Some((value.to_string(), *unit));
                is_csv = matches!(item, TapItem::Older { .. });
            }
            TapItem::Sig { keys, sigs: _ } => {
                if multisig.is_some() {
                    return Err(TapscriptError::SecondSignatureCheck {
                        tapscript: ts.name.clone(),
                    });
                }
                multisig = Some(keys.clone());
            }
        }
    }

    let keys = multisig.ok_or_else(|| TapscriptError::MissingSignatureCheck {
        tapscript: ts.name.clone(),
    })?;

    let class = match (&condition, &timelock, is_csv) {
        (None, None, _) => ClosureClass::Multisig,
        (None, Some(_), false) => ClosureClass::CltvMultisig,
        (None, Some(_), true) => ClosureClass::CsvMultisig,
        (Some(_), None, _) => ClosureClass::ConditionMultisig,
        (Some(_), Some(_), true) => ClosureClass::ConditionCsvMultisig,
        (Some(_), Some(_), false) => {
            return Err(TapscriptError::ConditionWithCltv {
                tapscript: ts.name.clone(),
            })
        }
    };
    if keys.is_empty() {
        return Err(TapscriptError::EmptyKeySet {
            tapscript: ts.name.clone(),
        });
    }

    Ok(Closure {
        class,
        preimage_width,
        keys,
    })
}

/// Whether the function named `name` is private, if there is one; an error if it is one that no
/// leaf can tweak a key to. `inherited` is an abstract contract in the HIR, which also holds the
/// functions it inherits that its AST leaves out.
fn tweak_target(
    contract: &Contract,
    inherited: Option<(&Program, DefId)>,
    ts: &NamedTapscript,
    name: &str,
) -> Result<Option<bool>, TapscriptError> {
    // Whether it is private, static, and returns a value.
    let own = (contract.functions.iter().find(|f| f.name == name))
        .map(|f| (f.is_private, f.is_static, f.return_type.is_some()));
    let inherited = || {
        let (program, owner) = inherited?;
        let f = program.inherited_member(owner, DefKind::Function, name)?;
        Some((
            program.private.contains(&f),
            program.statics.contains(&f),
            program.declared_types.contains_key(&f),
        ))
    };
    match own.or_else(inherited) {
        Some((_, is_static, returns)) if is_static || returns => {
            Err(TapscriptError::HelperBinding {
                tapscript: ts.name.clone(),
                func: name.to_string(),
                is_static,
            })
        }
        function => Ok(function.map(|(is_private, ..)| is_private)),
    }
}

/// A leaf named after a function tweaks a key to that function, so the leaf binds its Arkade
/// Script. Unless the function is private, the leaf has no CSV delay, since a CSV leaf sits beside
/// the function's default leaf, which carries that name.
pub(crate) fn check_function_leaf(
    contract: &Contract,
    inherited: Option<(&Program, DefId)>,
    ts: &NamedTapscript,
) -> Result<(), TapscriptError> {
    let Some(is_private) = tweak_target(contract, inherited, ts, &ts.name)? else {
        return Ok(());
    };
    let keys = ts
        .items
        .iter()
        .find_map(|item| match item {
            TapItem::Sig { keys, .. } => Some(keys.as_slice()),
            _ => None,
        })
        .unwrap_or_default();
    match tweak_function(&ts.name, keys)? {
        Some(func) if func != ts.name => Err(TapscriptError::TweakToOtherFunction {
            tapscript: ts.name.clone(),
            func,
        }),
        Some(_)
            if !is_private
                && ts
                    .items
                    .iter()
                    .any(|item| matches!(item, TapItem::Older { .. })) =>
        {
            Err(TapscriptError::CsvDelayOnFunctionLeaf {
                tapscript: ts.name.clone(),
            })
        }
        Some(_) => Ok(()),
        None => Err(TapscriptError::MissingFunctionTweak {
            tapscript: ts.name.clone(),
        }),
    }
}

/// The one function this leaf tweaks a key to. A leaf joins one `leaves` array, so its tweaks may
/// name only one function.
pub(crate) fn tweak_function(
    ts_name: &str,
    keys: &[KeyExpr],
) -> Result<Option<String>, TapscriptError> {
    let mut target: Option<String> = None;
    for key in keys {
        let KeyExpr::Tweak { func, .. } = key else {
            continue;
        };
        if let Some(prev) = &target {
            if prev != func {
                return Err(TapscriptError::TweakTargetsDiffer {
                    tapscript: ts_name.to_string(),
                });
            }
        } else {
            target = Some(func.clone());
        }
    }
    Ok(target)
}

/// The functions that keep their synthesized default leaf: not private, and no author-written
/// non-CSV leaf joins their spend group. The default stays beside a CSV leaf and keeps the Arkade
/// Script reachable offchain.
pub(crate) fn functions_keeping_default_leaf(contract: &Contract) -> HashSet<&str> {
    let private: HashSet<&str> = contract
        .functions
        .iter()
        .filter(|f| f.is_private)
        .map(|f| f.name.as_str())
        .collect();
    let offchain = functions_with_offchain_leaf(contract);
    let names = contract.functions.iter().map(|f| f.name.as_str());
    names
        .filter(|name| !private.contains(name) && !offchain.contains(*name))
        .collect()
}

/// The functions an author-written non-CSV leaf joins the spend group of. An offchain spend sets
/// nSequence final, so a CSV leaf is never an offchain path.
pub(crate) fn functions_with_offchain_leaf(contract: &Contract) -> HashSet<String> {
    let forfeit = contract.tapscripts.iter().filter_map(|ts| {
        let c = parse_closure(ts).ok()?;
        c.class.is_forfeit().then_some(())?;
        tweak_function(&ts.name, &c.keys).ok().flatten()
    });
    forfeit.collect()
}

/// The operator's structural rules, and resolution of every operand the leaf script pushes.
pub fn resolve_leaf_script(
    contract: &Contract,
    inherited: Option<(&Program, DefId)>,
    ts: &NamedTapscript,
    c: &Closure,
) -> Result<LeafScript, TapscriptError> {
    let constructor_scope =
        legacy_ast::build_scope_with_structs(&contract.parameters, &contract.structs);
    let is_input = |name: &str| ts.inputs.iter().any(|p| p.name == name);
    // The type of a scalar constructor binding the script pushes as `role`.
    let fixed = |name: &str, role: &'static str| -> Result<Option<ArkType>, TapscriptError> {
        if is_input(name) {
            return Err(TapscriptError::InputInLeafScript {
                tapscript: ts.name.clone(),
                name: name.to_string(),
                role,
            });
        }
        Ok(constructor_scope
            .get(name)
            .filter(|t| !matches!(t, ArkType::Struct(_) | ArkType::Array(..)))
            .cloned())
    };

    let mut constructor_tweak_funcs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut keys = Vec::with_capacity(c.keys.len());
    for k in &c.keys {
        keys.push(match k {
            KeyExpr::Ident(id) if id == OPERATOR => Pushed::Operator(Operator::Key),
            KeyExpr::Literal(key) => Pushed::Literal(key.clone()),
            KeyExpr::Ident(id) => {
                if fixed(&id.key(), "key")? != Some(ArkType::Bytes) {
                    return Err(TapscriptError::UnknownKey {
                        tapscript: ts.name.clone(),
                        key: id.key(),
                    });
                }
                Pushed::Constructor(id.key())
            }
            KeyExpr::Tweak { base, func } => {
                if base != OPERATOR && fixed(base, "key")? != Some(ArkType::Bytes) {
                    return Err(TapscriptError::InvalidTweakBase {
                        tapscript: ts.name.clone(),
                        base: base.clone(),
                        func: func.clone(),
                    });
                }
                if tweak_target(contract, inherited, ts, func)?.is_none() {
                    return Err(TapscriptError::UnknownTweakFunction {
                        tapscript: ts.name.clone(),
                        base: base.clone(),
                        func: func.clone(),
                    });
                }
                if base == OPERATOR {
                    Pushed::TweakedOperator(func.clone())
                } else {
                    constructor_tweak_funcs
                        .entry(base.clone())
                        .or_default()
                        .insert(func.clone());
                    Pushed::TweakedConstructor {
                        base: base.clone(),
                        func: func.clone(),
                    }
                }
            }
        });
    }
    for (base, funcs) in &constructor_tweak_funcs {
        if funcs.len() > 1 {
            return Err(TapscriptError::AmbiguousTweakTargets {
                tapscript: ts.name.clone(),
                base: base.clone(),
            });
        }
    }
    tweak_function(&ts.name, &c.keys)?;

    let sig_input = |name: &str| -> bool {
        ts.inputs
            .iter()
            .any(|p| p.name == name && p.param_type.name() == Some("signature"))
    };

    // A missing or misaligned signature yields a witness that cannot satisfy the closure.
    for item in &ts.items {
        if let TapItem::Sig { keys, sigs, .. } = item {
            if sigs.len() != keys.len() {
                return Err(TapscriptError::SignatureCountMismatch {
                    tapscript: ts.name.clone(),
                    keys: keys.len(),
                    signatures: sigs.len(),
                });
            }
            for s in sigs {
                if !sig_input(&s.key()) {
                    return Err(TapscriptError::UndeclaredSignature {
                        tapscript: ts.name.clone(),
                        signature: s.key(),
                    });
                }
            }
        }
    }

    // The preimage comes from the witness. The hash and the timelock are pushed,
    // and may also be literals.
    let mut condition = None;
    let mut timelock = None;
    for item in &ts.items {
        match item {
            TapItem::Hash {
                hash_fn,
                preimage,
                hash,
            } => {
                let preimage = preimage.key();
                if !is_input(&preimage) {
                    return Err(TapscriptError::PreimageNotInput {
                        tapscript: ts.name.clone(),
                        constructor: constructor_scope.contains_key(&preimage),
                        preimage,
                    });
                }
                let (t, hash_operand) = match hash {
                    TapOperand::Literal(bytes) => (
                        bytes_of_width(Some((bytes.len() - 2) / 2)),
                        Pushed::Literal(bytes.clone()),
                    ),
                    TapOperand::Name(path) => {
                        let Some(t) = fixed(&path.key(), "hash value")? else {
                            return Err(TapscriptError::HashValueNotParameter {
                                tapscript: ts.name.clone(),
                                hash: hash.to_string(),
                            });
                        };
                        (t, Pushed::Constructor(path.key()))
                    }
                };
                // A literal types as `bytes` only when it is neither 20 nor 32 bytes, so it
                // never equals a digest.
                let unsized_literal = matches!(hash, TapOperand::Literal(_)) && t == ArkType::Bytes;
                if unsized_literal || !digest_accepts(hash_fn, &t) {
                    return Err(TapscriptError::HashValueType {
                        tapscript: ts.name.clone(),
                        hash_fn: hash_fn.name(),
                        hash: hash.to_string(),
                        found: t.as_str(),
                        expected: hash_fn.digest_type(),
                    });
                }
                condition = Some((hash_fn.clone(), c.preimage_width, hash_operand));
            }
            TapItem::Older { value, unit } | TapItem::After { value, unit } => {
                let (kind, call) = match item {
                    TapItem::Older { .. } => (TimelockKind::Csv, "older"),
                    TapItem::After { .. } => (TimelockKind::Cltv, "after"),
                    TapItem::Hash { .. } | TapItem::Sig { .. } => {
                        unreachable!("the outer arm matches only timelocks")
                    }
                };
                let value = value.to_string();
                let operand = match unit {
                    Some(TimeUnit::Blocks) => format!("blocks({value})"),
                    Some(TimeUnit::Seconds) => format!("seconds({value})"),
                    None => value.clone(),
                };
                let mut lock = |value| {
                    let unit = *unit;
                    timelock = Some(Timelock { kind, unit, value });
                };
                if kind == TimelockKind::Csv && value == OPERATOR_EXIT_DELAY {
                    if unit.is_some() {
                        return Err(TapscriptError::ExitDelayWithUnit {
                            tapscript: ts.name.clone(),
                        });
                    }
                    lock(LockValue::Operator(Operator::ExitDelay));
                    continue;
                }
                let Some(n) = timelock_number(&value) else {
                    let declared = fixed(&value, "timelock")?;
                    if unit.is_some() {
                        return Err(TapscriptError::TimelockNotInteger {
                            tapscript: ts.name.clone(),
                            call,
                            operand,
                            raw: declared.map(|_| value),
                        });
                    }
                    match declared {
                        None => {
                            return Err(TapscriptError::TimelockNotOperand {
                                tapscript: ts.name.clone(),
                                value,
                            })
                        }
                        Some(t) if t != ArkType::Int => {
                            return Err(TapscriptError::TimelockType {
                                tapscript: ts.name.clone(),
                                value,
                                found: t.as_str(),
                            })
                        }
                        Some(_) => {
                            lock(LockValue::Constructor(value));
                            continue;
                        }
                    }
                };
                match timelock_range(kind, *unit, n) {
                    Ok(n) => lock(LockValue::Number(n)),
                    Err(expected) => {
                        return Err(TapscriptError::TimelockOutOfRange {
                            tapscript: ts.name.clone(),
                            call,
                            operand,
                            expected,
                        })
                    }
                }
            }
            TapItem::Sig { .. } => {}
        }
    }

    if c.class.is_forfeit() && !c.keys.iter().any(KeyExpr::is_operator) {
        return Err(TapscriptError::ForfeitWithoutOperator {
            tapscript: ts.name.clone(),
        });
    }

    // LIMITATION: whether a CLTV may use seconds or blocks is left to the operator; check it here once
    // the compiler has a source for that policy.

    Ok(LeafScript {
        condition,
        timelock,
        keys,
    })
}

/// The value of a numeric timelock operand, or `None` for a name. Out-of-range
/// digit strings saturate so range checks reject them.
fn timelock_number(value: &str) -> Option<i128> {
    let digits = value.strip_prefix('-').unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(value.parse().unwrap_or(if digits == value {
        i128::MAX
    } else {
        i128::MIN
    }))
}

/// `n` as a timelock of `kind` in `unit`, or the range it is out of.
fn timelock_range(
    kind: TimelockKind,
    unit: Option<TimeUnit>,
    n: i128,
) -> Result<u32, &'static str> {
    let (valid, expected) = match (kind, unit) {
        // BIP68 ignores bits 16-21 and 23-30, and bit 31 disables the lock.
        (TimelockKind::Csv, None) => (
            n & !(0xffff | 1 << 22) == 0,
            "a BIP68 sequence that sets only the 16 value bits and the type flag (bit 22); write \
             blocks(n) or seconds(n)",
        ),
        (TimelockKind::Csv, Some(TimeUnit::Blocks)) => {
            ((1..=0xffff).contains(&n), "1..=65535 blocks")
        }
        (TimelockKind::Csv, Some(TimeUnit::Seconds)) => (
            (1..=0xffff * 512).contains(&n) && n % 512 == 0,
            "a multiple of 512 in 512..=33553920 seconds",
        ),
        (TimelockKind::Cltv, None) => (n >= 0, "a locktime in 0..=4294967295"),
        (TimelockKind::Cltv, Some(TimeUnit::Blocks)) => (
            (1..500_000_000).contains(&n),
            "a block height in 1..=499999999",
        ),
        (TimelockKind::Cltv, Some(TimeUnit::Seconds)) => (
            n >= 500_000_000,
            "a Unix timestamp in 500000000..=4294967295",
        ),
    };
    u32::try_from(n).ok().filter(|_| valid).ok_or(expected)
}

/// An author-written leaf that passed its checks, with what emission needs from them.
#[derive(Debug, PartialEq)]
pub(crate) struct CheckedLeaf {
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
#[derive(Debug, PartialEq)]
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

/// The first literal key of `ts` that is not 32 bytes wide, with the span of the `require` using
/// it. BIP-342 checks accept any signature for a key of another non-zero length.
pub(crate) fn key_width_error(ts: &NamedTapscript) -> Option<(TapscriptError, Span)> {
    ts.items
        .iter()
        .zip(&ts.requires)
        .find_map(|(item, require)| {
            let TapItem::Sig { keys, .. } = item else {
                return None;
            };
            keys.iter().find_map(|key| {
                let KeyExpr::Literal(key) = key else {
                    return None;
                };
                let bytes = key.len().saturating_sub(2) / 2;
                if bytes == 32 {
                    return None;
                }
                let error = TapscriptError::KeyWidth {
                    tapscript: ts.name.clone(),
                    key: key.clone(),
                    bytes,
                };
                Some((error, require.span))
            })
        })
}

pub(crate) fn check_tapscript(
    contract: &Contract,
    inherited: Option<(&Program, DefId)>,
    ts: &NamedTapscript,
) -> Result<CheckedLeaf, TapscriptError> {
    let closure = parse_closure(ts)?;
    check_function_leaf(contract, inherited, ts)?;
    let script = resolve_leaf_script(contract, inherited, ts, &closure)?;
    // The whole witness, then a pushed key or hash, or a pinned preimage's size and width.
    let pinned = matches!(script.condition, Some((_, Some(_), _)));
    let items = ts.inputs.len() + 1 + usize::from(pinned);
    if items > MAX_STACK_ITEMS {
        let tapscript = ts.name.clone();
        return Err(TapscriptError::StackLimit { tapscript, items });
    }
    let group_key = tweak_function(&ts.name, &closure.keys)?.unwrap_or_else(|| ts.name.clone());
    let sigs = ts.items.iter().find_map(|item| match item {
        TapItem::Sig { sigs, .. } => Some(sigs),
        _ => None,
    });
    let signed = closure.keys.iter().zip(sigs.into_iter().flatten());
    let injected: Vec<_> = (signed.filter(|(key, _)| key.is_operator()))
        .map(|(_, sig)| sig.key())
        .collect();
    let witness = ts.inputs.iter().map(|input| LeafInput {
        name: input.name.clone(),
        ty: input.param_type.clone(),
        injected: injected.contains(&input.name),
    });
    Ok(CheckedLeaf {
        script,
        name: ts.name.clone(),
        group: group_key,
        witness: witness.collect(),
        forfeit: closure.class.is_forfeit(),
    })
}

#[cfg(test)]
mod tests;
