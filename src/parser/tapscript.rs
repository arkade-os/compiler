//! Tapscript function bodies: each `require(...)` becomes one `TapItem`, with constants folded
//! into literals. Arkade-Script-only members and witness inputs used twice are rejected here.

use std::collections::HashSet;
use std::iter;

use pest::iterators::Pair;

use super::error::{ParseError, Result};
use super::{expr, Rule};
use crate::builtins;
use crate::compiler::constants::{self, ConstantError};
use crate::diagnostics::CompileError;
use crate::models::{
    Constant, ExprKind, Expression, HashFn, KeyExpr, NamedTapscript, Parameter, Path, TapCheck,
    TapItem, TapKey, TapOperand, TapRequire, TimeUnit,
};
use crate::types::ArkType;

pub(crate) fn function_pair_is_tapscript(pair: &Pair<Rule>) -> bool {
    pair.clone()
        .into_inner()
        .any(|p| p.as_rule() == Rule::tapscript_block)
}

pub(crate) fn parse_named_tapscript(
    pair: Pair<Rule>,
    constants: &[Constant],
) -> Result<NamedTapscript, CompileError> {
    let declaration = pair.as_span().into();
    let mut inner = pair.into_inner().peekable();
    if let Some(visibility) = inner.next_if(|p| p.as_rule() == Rule::function_visibility) {
        let visibility = visibility.as_str().to_string();
        return Err(ParseError::TapscriptVisibility { visibility }.into());
    }
    let name = inner.next().ok_or(ParseError::Missing {
        part: "tapscript name",
    })?;
    let span = name.as_span().into();
    let name = name.as_str().to_string();
    let params = inner.next().ok_or(ParseError::Missing {
        part: "tapscript parameter list",
    })?;
    let inputs = super::parse_parameters(params)?;
    let block = inner.next().ok_or(ParseError::Missing {
        part: "tapscript body",
    })?;
    let mut requires = Vec::new();
    for stmt in block.into_inner() {
        if stmt.as_rule() == Rule::tap_require_stmt {
            let mut inner = stmt.into_inner();
            let expr = inner.next().ok_or(ParseError::Empty {
                what: "require() in tapscript",
            })?;
            reject_misplaced_calls(&expr)?;
            let span = expr.as_span().into();
            let check = parse_tap_check(expr).map_err(|e| CompileError::from(e).at(span))?;
            let message = inner
                .next()
                .map(|message| expr::parse_string_literal(message.as_str()))
                .transpose()?;
            requires.push(TapRequire {
                check,
                message,
                span,
            });
        }
    }
    let items = items(&name, &inputs, &requires, constants)?;
    Ok(NamedTapscript {
        name,
        span,
        declaration,
        attributes: Vec::new(),
        inputs,
        requires,
        items,
    })
}

/// Reject a hash outside a comparison, a tapscript call out of place, and Arkade Script members.
fn reject_misplaced_calls(expr: &Pair<Rule>) -> Result<(), CompileError> {
    // Start and text of the older/after argument a blocks/seconds unit may fill.
    let mut units = Vec::new();
    for part in iter::once(expr.clone()).chain(expr.clone().into_inner().flatten()) {
        let name = match part.as_rule() {
            Rule::function_call => {
                let mut call = part.clone().into_inner();
                let callee = call
                    .next()
                    .ok_or(ParseError::Missing { part: "call name" })?
                    .as_str();
                let args: Vec<_> = call.collect();
                if HashFn::parse(callee).is_some() {
                    let callee = callee.to_string();
                    let error = ParseError::HashOutsideComparison { callee };
                    return Err(CompileError::from(error).at(part.as_span().into()));
                }
                if let Some(params) = builtins::tapscript_params(callee) {
                    let whole = matches!(callee, "older" | "after")
                        && part.as_str() == super::trim_trivia_end(expr.as_str());
                    if whole {
                        units.extend(args.first().map(|arg| {
                            (arg.as_span().start(), super::trim_trivia_end(arg.as_str()))
                        }));
                    }
                    let unit = matches!(callee, "blocks" | "seconds")
                        && units.contains(&(part.as_span().start(), part.as_str()));
                    if whole || unit || params.len() != args.len() {
                        continue;
                    }
                    let error = ParseError::TapscriptCallMisplaced {
                        callee: callee.to_string(),
                        signature: format!("{callee}({})", params.join(", ")),
                    };
                    return Err(CompileError::from(error).at(part.as_span().into()));
                }
                let tapscript_call = callee != "requireRenewal"
                    && builtins::find(callee)
                        .is_none_or(|b| matches!(b.name, "checkSig" | "checkMultisig"));
                if tapscript_call {
                    continue;
                }
                format!("{callee}(...)")
            }
            Rule::primary_expr => match arkade_script_member(&part) {
                Some(name) => name,
                None => continue,
            },
            _ => continue,
        };
        let error = ParseError::ArkadeScriptOnly { name };
        return Err(CompileError::from(error).at(part.as_span().into()));
    }
    Ok(())
}

/// The leaf items `requires` of `tapscript` state, with `constants` folded in; a witness input
/// among `inputs` consumed twice is an error.
pub(crate) fn items(
    tapscript: &str,
    inputs: &[Parameter],
    requires: &[TapRequire],
    constants: &[Constant],
) -> Result<Vec<TapItem>, CompileError> {
    let mut consumed = HashSet::new();
    let mut items = Vec::new();
    for require in requires {
        let item = tap_item(&require.check, constants)
            .map_err(|e| CompileError::from(e).at(require.span))?;
        let operands = match (&item, &require.check) {
            (
                TapItem::Hash { preimage, .. },
                TapCheck::Hash {
                    preimage: written, ..
                },
            ) => {
                vec![(preimage, written)]
            }
            (TapItem::Sig { sigs, .. }, TapCheck::Sig { sigs: written, .. }) => {
                sigs.iter().zip(written).collect()
            }
            _ => Vec::new(),
        };
        for (path, written) in operands {
            let input = path.key();
            if inputs.iter().any(|p| p.name == input) && !consumed.insert(input.clone()) {
                let tapscript = tapscript.to_string();
                let error = ParseError::WitnessInputReused { tapscript, input };
                return Err(CompileError::from(error).at(written.span));
            }
        }
        items.push(item);
    }
    Ok(items)
}

fn tap_item(check: &TapCheck, constants: &[Constant]) -> Result<TapItem> {
    match check {
        TapCheck::Hash {
            hash_fn,
            preimage,
            hash,
        } => {
            let preimage_path =
                operand_path(preimage, constants).ok_or_else(|| ParseError::PreimageNotInput {
                    preimage: preimage.source_text(),
                })?;
            let hash = match &hash.kind {
                ExprKind::Literal(value) => TapOperand::Literal(value.clone()),
                _ => {
                    let path = binding(hash, constants)?;
                    match constant_value(&path, constants) {
                        Some(value) if value.starts_with("0x") => TapOperand::Literal(value),
                        _ => TapOperand::Name(path),
                    }
                }
            };
            Ok(TapItem::Hash {
                hash_fn: hash_fn.clone(),
                preimage: preimage_path,
                hash,
            })
        }
        TapCheck::Timelock {
            relative,
            value,
            unit,
        } => {
            let (value, unit) = (time_value(value, constants)?, *unit);
            Ok(match relative {
                true => TapItem::Older { value, unit },
                false => TapItem::After { value, unit },
            })
        }
        TapCheck::Sig { keys, sigs } => Ok(TapItem::Sig {
            keys: (keys.iter())
                .map(|key| key_expr(key, constants))
                .collect::<Result<_>>()?,
            sigs: (sigs.iter())
                .map(|sig| binding(sig, constants))
                .collect::<Result<_>>()?,
        }),
    }
}

/// The Arkade-Script-only member a `primary_expr` starts with: `this.expiry`, `this.tunnel(...)`,
/// `tx.proof.field(...)` or `tx.proof.has(...)`, or the same under the deprecated `tx.intent`.
fn arkade_script_member(pair: &Pair<Rule>) -> Option<String> {
    let mut inner = pair.clone().into_inner();
    let mut name = inner
        .next()
        .filter(|head| head.as_rule() == Rule::identifier)?
        .as_str()
        .to_string();
    for postfix in inner {
        let mut parts = postfix.into_inner();
        let member = parts.next().filter(|p| p.as_rule() == Rule::identifier)?;
        name = format!("{name}.{}", member.as_str());
        match (name.as_str(), parts.next().is_some()) {
            ("tx.proof" | "tx.intent", false) => continue,
            ("this.expiry", false) => return Some(name),
            (
                "this.tunnel" | "tx.proof.field" | "tx.proof.has" | "tx.intent.field"
                | "tx.intent.has",
                true,
            ) => return Some(format!("{name}(...)")),
            _ => return None,
        }
    }
    None
}

/// The check a tapscript `require`'s condition `pair` states.
fn parse_tap_check(pair: Pair<Rule>) -> Result<TapCheck> {
    match pair.as_rule() {
        Rule::primary_expr if pair.clone().into_inner().nth(1).is_some() => {
            Err(ParseError::TapscriptCheckUnsupported {
                expression: super::trim_trivia_end(pair.as_str()).to_string(),
            })
        }
        rule if expr::is_operator_level(rule)
            || matches!(rule, Rule::unary_expr | Rule::primary_expr) =>
        {
            let mut inner = pair.into_inner();
            let item = inner.next().ok_or(ParseError::Empty {
                what: "expression in tapscript require()",
            })?;
            if inner.next().is_some() {
                return Err(ParseError::CompoundTapscriptRequire);
            }
            parse_tap_check(item)
        }
        Rule::hash_comparison => {
            let mut inner = pair.into_inner();
            let func = inner.next().ok_or(ParseError::Missing {
                part: "hash function",
            })?;
            let mut f_inner = func.into_inner();
            let fn_name = f_inner
                .next()
                .ok_or(ParseError::Missing {
                    part: "hash fn name",
                })?
                .as_str();
            let hash_fn =
                HashFn::parse(fn_name).ok_or_else(|| ParseError::UnknownHashFunction {
                    name: fn_name.to_string(),
                })?;
            let preimage =
                expr::parse_general_expression(f_inner.next().ok_or(ParseError::Missing {
                    part: "hash preimage",
                })?)?;
            let hash = inner
                .next()
                .ok_or(ParseError::Missing { part: "hash value" })?;
            let hash = if hash.as_rule() == Rule::named_binding {
                expr::parse_property_access(hash)?
            } else {
                let span = hash.as_span().into();
                Expression::new(ExprKind::Literal(expr::parse_named_operand(hash)?), span)
            };
            Ok(TapCheck::Hash {
                hash_fn,
                preimage,
                hash,
            })
        }
        Rule::time_comparison => Err(ParseError::LocktimeInTapscript),
        Rule::check_sig => {
            let mut inner = pair.into_inner();
            let sig = inner
                .next()
                .ok_or(ParseError::Missing { part: "signature" })?;
            let key = inner.next().ok_or(ParseError::Missing { part: "key" })?;
            Ok(TapCheck::Sig {
                keys: vec![parse_tap_key(key)?],
                sigs: vec![expr::parse_property_access(sig)?],
            })
        }
        Rule::check_multisig => {
            let mut keys = Vec::new();
            let mut sigs = Vec::new();
            for child in pair.into_inner() {
                match child.as_rule() {
                    Rule::key_array => {
                        for key in child.into_inner() {
                            keys.push(parse_tap_key(key)?);
                        }
                    }
                    Rule::array => {
                        for sig in child.into_inner() {
                            sigs.push(expr::parse_property_access(sig)?);
                        }
                    }
                    _ => {}
                }
            }
            Ok(TapCheck::Sig { keys, sigs })
        }
        Rule::function_call => {
            let mut inner = pair.into_inner();
            let name = inner
                .next()
                .ok_or(ParseError::Missing { part: "call name" })?
                .as_str()
                .to_string();
            if !matches!(name.as_str(), "older" | "after") {
                return Err(ParseError::UnsupportedTapscriptCall { name });
            }
            let one_argument = || ParseError::RequiresOneArgument { name: name.clone() };
            let arg = inner.next().ok_or_else(one_argument)?;
            if inner.next().is_some() {
                return Err(one_argument());
            }
            let (value, unit) = parse_time_operand(&name, arg)?;
            let relative = name == "older";
            Ok(TapCheck::Timelock {
                relative,
                value,
                unit,
            })
        }
        rule => Err(ParseError::TapscriptCheckRuleUnsupported { rule }),
    }
}

/// Split a timelock operand into its value and the unit of a `blocks(n)` or
/// `seconds(n)` wrapper.
fn parse_time_operand(call: &str, arg: Pair<Rule>) -> Result<(Expression, Option<TimeUnit>)> {
    let text = super::trim_trivia_end(arg.as_str());
    let Some(wrapper) = arg
        .clone()
        .into_inner()
        .flatten()
        .find(|p| p.as_rule() == Rule::function_call && p.as_str() == text)
    else {
        return Ok((expr::parse_general_expression(arg)?, None));
    };
    let mut parts = wrapper.into_inner();
    let unit_name = parts
        .next()
        .ok_or(ParseError::Missing { part: "call name" })?
        .as_str();
    let unit = match unit_name {
        "blocks" => TimeUnit::Blocks,
        "seconds" => TimeUnit::Seconds,
        other => {
            return Err(ParseError::UnknownTimeWrapper {
                call: call.to_string(),
                wrapper: other.to_string(),
            })
        }
    };
    let one_argument = || ParseError::RequiresOneArgument {
        name: unit_name.to_string(),
    };
    let value = parts.next().ok_or_else(one_argument)?;
    if parts.next().is_some() {
        return Err(one_argument());
    }
    Ok((expr::parse_general_expression(value)?, Some(unit)))
}

/// A `key_expr`: a pubkey binding or `tweak(base, func)`.
fn parse_tap_key(pair: Pair<Rule>) -> Result<TapKey> {
    match pair.as_rule() {
        Rule::named_binding => Ok(TapKey::Binding(expr::parse_property_access(pair)?)),
        Rule::key_expr => {
            let inner = pair.into_inner().next().ok_or(ParseError::Empty {
                what: "key expression",
            })?;
            parse_tap_key(inner)
        }
        Rule::tweak_key => {
            let mut inner = pair.into_inner();
            let base = inner
                .next()
                .ok_or(ParseError::Missing { part: "tweak base" })?;
            let func = inner.next().ok_or(ParseError::Missing {
                part: "tweak func name",
            })?;
            Ok(TapKey::Tweak {
                base: base.as_str().to_string(),
                func: func.as_str().to_string(),
                names: vec![base.as_span().into(), func.as_span().into()],
            })
        }
        rule => Err(ParseError::UnexpectedKeyExpression { rule }),
    }
}

/// A timelock value: a literal, with constants folded in, or the binding it reads.
fn time_value(value: &Expression, constants: &[Constant]) -> Result<TapOperand> {
    let mut constant =
        |path: &Path| constant_value(path, constants).ok_or_else(|| ConstantError::unknown(path));
    if let Ok(literal) = constants::evaluate(value, &mut constant) {
        return Ok(TapOperand::Literal(literal));
    }
    operand_path(value, constants)
        .map(TapOperand::Name)
        .ok_or_else(|| ParseError::TimelockNotOperand {
            value: value.source_text(),
        })
}

/// The binding `operand` reads, with each index evaluated from the constants, or `None` for
/// any other expression or an index that is not constant.
fn operand_path(operand: &Expression, constants: &[Constant]) -> Option<Path> {
    let index = |index: &Expression| {
        let mut constant = |path: &Path| {
            constant_value(path, constants).ok_or_else(|| ConstantError::unknown(path))
        };
        constants::evaluate(index, &mut constant).ok()?.parse().ok()
    };
    match &operand.kind {
        ExprKind::Name(path) => Some(path.clone()),
        ExprKind::ArrayIndex { array, index: at } => Some(array.clone().index(index(at)?)),
        ExprKind::IndexAccess { value, index: at } => {
            Some(operand_path(value, constants)?.index(index(at)?))
        }
        ExprKind::FieldAccess { value, field } => {
            Some(operand_path(value, constants)?.field(field))
        }
        _ => None,
    }
}

pub(crate) fn constant_value(path: &Path, constants: &[Constant]) -> Option<String> {
    let key = path.key();
    match constants
        .iter()
        .find(|c| c.name == key)
        .map(|c| &c.value.kind)
    {
        Some(ExprKind::Literal(value)) => Some(value.clone()),
        _ => None,
    }
}

fn binding(binding: &Expression, constants: &[Constant]) -> Result<Path> {
    operand_path(binding, constants).ok_or_else(|| ParseError::IndexNotConstant {
        binding: binding.source_text(),
    })
}

/// A key: a pubkey binding, a 32-byte pubkey constant or `tweak(base, func)`.
fn key_expr(key: &TapKey, constants: &[Constant]) -> Result<KeyExpr> {
    match key {
        TapKey::Binding(written) => {
            let path = binding(written, constants)?;
            let pubkey = constants
                .iter()
                .any(|c| c.name == path.key() && c.const_type.ark_type() == ArkType::Bytes);
            if !pubkey {
                return Ok(KeyExpr::Ident(path));
            }
            // BIP-342 checks accept any signature for a key of another non-zero length.
            let Some(value) = constant_value(&path, constants) else {
                return Err(ParseError::UnknownConstant { path });
            };
            match (value.len() - 2) / 2 {
                32 => Ok(KeyExpr::Literal(value)),
                width => Err(ParseError::TapscriptKeyWidth { key: path, width }),
            }
        }
        TapKey::Tweak { base, func, .. } => Ok(KeyExpr::Tweak {
            base: base.clone(),
            func: func.clone(),
        }),
    }
}

#[cfg(test)]
mod tests {
    //! Parser-level tests for the `tapscript` modifier: AST routing, not ABI output.
    use crate::compiler::error::CompileErrorKind;
    use crate::models::{Contract, HashFn, KeyExpr, Path, TapItem, TapOperand};
    use crate::parser::ParseError;

    fn parse(src: &str) -> Contract {
        super::super::parse(src).expect("parse should succeed")
    }

    #[test]
    fn routes_tapscript_into_tapscripts_not_functions() {
        let src = r#"
contract Demo(pubkey owner) {
    function claim() {
        require(tx.outputs[0].value >= 1);
    }
    function claim(bytes preimage, signature operatorSig, signature ownerSig) tapscript {
        require(hash160(preimage) == preimageHash);
        require(checkMultisig([operator, owner], [operatorSig, ownerSig]));
    }
}
"#;
        let c = parse(src);
        assert_eq!(
            c.functions.len(),
            1,
            "Arkade Script function stays in functions"
        );
        assert_eq!(c.functions[0].name, "claim");
        assert_eq!(c.tapscripts.len(), 1, "tapscript routed into tapscripts");
        let ts = &c.tapscripts[0];
        assert_eq!(ts.name, "claim");
        assert_eq!(ts.inputs.len(), 3);
        assert_eq!(ts.inputs[0].name, "preimage");
        match &ts.items[0] {
            TapItem::Hash {
                hash_fn,
                preimage,
                hash,
            } => {
                assert_eq!(*hash_fn, HashFn::Hash160);
                assert_eq!(preimage, "preimage");
                assert_eq!(hash, &TapOperand::Name("preimageHash".into()));
            }
            other => panic!("expected Hash item, got {other:?}"),
        }
        match &ts.items[1] {
            TapItem::Sig { keys, sigs } => {
                assert_eq!(
                    keys,
                    &vec![
                        KeyExpr::Ident("operator".into()),
                        KeyExpr::Ident("owner".into())
                    ]
                );
                assert_eq!(sigs, &vec![Path::new("operatorSig"), Path::new("ownerSig")]);
            }
            other => panic!("expected Sig item, got {other:?}"),
        }
    }

    #[test]
    fn parses_older_after_and_tweak_key() {
        let src = r#"
contract Demo(pubkey owner) {
    function exit(signature ownerSig) tapscript {
        require(older(exitDelay));
        require(checkSig(ownerSig, owner));
    }
    function direct(signature operatorSig) tapscript {
        require(checkSig(operatorSig, tweak(operator, exit)));
    }
    function cancel(signature backupSig, signature operatorSig) tapscript {
        require(after(cancelTime));
        require(checkMultisig([backup, operator], [backupSig, operatorSig]));
    }
}
"#;
        let c = parse(src);
        assert_eq!(c.tapscripts.len(), 3);
        let exit = c.tapscripts.iter().find(|t| t.name == "exit").unwrap();
        assert!(
            matches!(&exit.items[0], TapItem::Older { value: TapOperand::Name(value), unit: None } if value == "exitDelay")
        );
        let direct = c.tapscripts.iter().find(|t| t.name == "direct").unwrap();
        match &direct.items[0] {
            TapItem::Sig { keys, .. } => assert_eq!(
                keys,
                &vec![KeyExpr::Tweak {
                    base: "operator".into(),
                    func: "exit".into()
                }]
            ),
            other => panic!("expected Sig with tweak key, got {other:?}"),
        }
        let cancel = c.tapscripts.iter().find(|t| t.name == "cancel").unwrap();
        assert!(
            matches!(&cancel.items[0], TapItem::After { value: TapOperand::Name(value), unit: None } if value == "cancelTime")
        );
    }

    #[test]
    fn parses_operands_into_paths_with_constant_indexes_and_no_whitespace() {
        let src = r#"
struct Policy { pubkey owner; bytes32 h; int delay; }
contract Demo(pubkey[2] keys, Policy[2] ps) {
    const int SECOND = 1;
    function exit(bytes32 pre , signature s1 , signature s2 ) tapscript {
        require(sha256(pre ) == ps[ 0 ].h );
        require(older(ps[SECOND].delay ));
        require(checkMultisig([keys[ SECOND ] , ps[0].owner ], [s1 , s2 ]));
    }
}
"#;
        let c = parse(src);
        let ps = |at| Path::new("ps").index(at);
        let items = &c.tapscripts[0].items;
        assert!(matches!(
            &items[0],
            TapItem::Hash { preimage, hash: TapOperand::Name(hash), .. }
                if preimage == "pre" && *hash == ps(0).field("h")
        ));
        assert!(matches!(
            &items[1],
            TapItem::Older { value: TapOperand::Name(value), unit: None } if *value == ps(1).field("delay")
        ));
        match &items[2] {
            TapItem::Sig { keys, sigs, .. } => {
                assert_eq!(
                    keys,
                    &vec![
                        KeyExpr::Ident(Path::new("keys").index(1)),
                        KeyExpr::Ident(ps(0).field("owner"))
                    ]
                );
                assert_eq!(sigs, &vec![Path::new("s1"), Path::new("s2")]);
            }
            other => panic!("expected Sig item, got {other:?}"),
        }
    }

    #[test]
    fn rejects_a_runtime_index_in_a_tapscript_operand() {
        let src = "contract Demo(pubkey[2] keys) { function exit(signature s, int i) tapscript { require(checkSig(s, keys[i])); } }";
        let err = super::super::parse(src).unwrap_err();
        assert!(
            matches!(&err.kind, CompileErrorKind::Parse(ParseError::IndexNotConstant { binding }) if binding == "keys[i]"),
            "got: {err}"
        );
    }

    #[test]
    fn rejects_extra_arguments_to_tapscript_time_locks_and_multisig() {
        for call in [
            "older(exitDelay, extra)",
            "after(cancelTime, extra)",
            "checkMultisig([owner], [ownerSig], 1)",
        ] {
            let src = format!(
                r#"
contract Demo(pubkey owner) {{
    function exit(signature ownerSig) tapscript {{
        require({call});
    }}
}}
"#
            );

            assert!(
                super::super::parse(&src).is_err(),
                "{call} should reject extra arguments"
            );
        }
    }

    #[test]
    fn rejects_tx_locktime_in_tapscript() {
        let src = r#"
contract Demo(pubkey owner, int deadline) {
    function exit(signature ownerSig) tapscript {
        require(tx.locktime >= deadline);
        require(checkSig(ownerSig, owner));
    }
}
"#;

        let err = super::super::parse(src).unwrap_err();
        assert_eq!(
            err.kind,
            CompileErrorKind::Parse(ParseError::LocktimeInTapscript)
        );
    }

    #[test]
    fn keeps_unsupported_tapscript_calls_on_unsupported_error_path() {
        let src = r#"
contract Demo(pubkey owner) {
    function exit(signature ownerSig) tapscript {
        require(foo(exitDelay, extra));
    }
}
"#;

        let err = super::super::parse(src).expect_err("unsupported tapscript call should fail");
        assert!(
            matches!(&err.kind, CompileErrorKind::Parse(ParseError::UnsupportedTapscriptCall { name }) if name == "foo"),
            "unexpected error: {err}"
        );
    }
}
