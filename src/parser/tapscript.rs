//! Tapscript function bodies: each `require(...)` becomes one `TapItem`, with constants folded
//! into literals. Arkade-Script-only members and witness inputs used twice are rejected here.

use std::collections::HashSet;
use std::{iter, slice};

use pest::iterators::Pair;

use super::error::{ParseError, Result};
use super::{expr, Rule};
use crate::builtins;
use crate::compiler::constants::{self, ConstantError};
use crate::diagnostics::{CompileError, Span};
use crate::models::{
    Constant, ExprKind, Expression, HashFn, KeyExpr, NamedTapscript, Path, TapItem, TapOperand,
    TimeUnit,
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
    let mut items = Vec::new();
    let mut consumed = HashSet::new();
    for stmt in block.into_inner() {
        if stmt.as_rule() == Rule::tap_require_stmt {
            let mut inner = stmt.into_inner();
            let expr = inner.next().ok_or(ParseError::Empty {
                what: "require() in tapscript",
            })?;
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
            let at = expr.as_span().into();
            let item = parse_tap_item(expr.clone(), constants)
                .map_err(|e| CompileError::from(e).at(at))?;
            let operands = match &item {
                TapItem::Hash { preimage, .. } => slice::from_ref(preimage),
                TapItem::Sig { sigs, .. } => sigs.as_slice(),
                _ => &[],
            };
            for (path, operand) in operands.iter().zip(witness_operands(&expr)) {
                let input = path.key();
                if inputs.iter().any(|p| p.name == input) && !consumed.insert(input.clone()) {
                    let error = ParseError::WitnessInputReused {
                        tapscript: name,
                        input,
                    };
                    return Err(CompileError::from(error).at(operand.as_span().into()));
                }
            }
            items.push(item);
            if let Some(message) = inner.next() {
                expr::parse_string_literal(message.as_str())?;
            }
        } else {
            let start = stmt.as_span().start();
            // An `if` also takes the whitespace and comments before where an `else` would be.
            let end = start + super::trim_trivia_end(stmt.as_str()).len();
            let error = if stmt.as_rule() == Rule::attribute {
                ParseError::TapscriptStatementAttribute
            } else {
                ParseError::TapscriptStatement
            };
            return Err(CompileError::from(error).at(Span { start, end }));
        }
    }
    Ok(NamedTapscript {
        name,
        span,
        declaration,
        attributes: Vec::new(),
        inputs,
        items,
    })
}

/// The operands a tapscript require consumes from the witness, in source order: a hash's
/// preimage or a signature check's signatures.
fn witness_operands<'a>(expr: &Pair<'a, Rule>) -> Vec<Pair<'a, Rule>> {
    let mut inner = expr.clone().into_inner();
    match expr.as_rule() {
        Rule::hash_comparison => inner
            .next()
            .and_then(|f| f.into_inner().nth(1))
            .into_iter()
            .collect(),
        Rule::check_sig => inner.take(1).collect(),
        Rule::check_multisig => inner
            .nth(1)
            .into_iter()
            .flat_map(|sigs| sigs.into_inner())
            .collect(),
        _ => Vec::new(),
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

pub(crate) fn parse_tap_item(pair: Pair<Rule>, constants: &[Constant]) -> Result<TapItem> {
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
            parse_tap_item(item, constants)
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
            let preimage =
                operand_path(&preimage, constants).ok_or_else(|| ParseError::PreimageNotInput {
                    preimage: preimage.source_text(),
                })?;
            let hash = inner
                .next()
                .ok_or(ParseError::Missing { part: "hash value" })?;
            let hash = if hash.as_rule() == Rule::named_binding {
                let path = parse_binding(hash, constants)?;
                match constant_value(&path, constants) {
                    Some(value) if value.starts_with("0x") => TapOperand::Literal(value),
                    _ => TapOperand::Name(path),
                }
            } else {
                TapOperand::Literal(expr::parse_named_operand(hash)?)
            };
            Ok(TapItem::Hash {
                hash_fn,
                preimage,
                hash,
            })
        }
        Rule::time_comparison => Err(ParseError::LocktimeInTapscript),
        Rule::check_sig => {
            let mut inner = pair.into_inner();
            let sig = parse_binding(
                inner
                    .next()
                    .ok_or(ParseError::Missing { part: "signature" })?,
                constants,
            )?;
            let key = parse_key_expr(
                inner.next().ok_or(ParseError::Missing { part: "key" })?,
                constants,
            )?;
            Ok(TapItem::Sig {
                keys: vec![key],
                sigs: vec![sig],
            })
        }
        Rule::check_multisig => parse_tap_multisig(pair, constants),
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
            let (value, unit) = parse_time_operand(&name, arg, constants)?;
            if name == "older" {
                Ok(TapItem::Older { value, unit })
            } else {
                Ok(TapItem::After { value, unit })
            }
        }
        rule => Err(ParseError::TapscriptCheckRuleUnsupported { rule }),
    }
}

/// Split a timelock operand into its value and the unit of a `blocks(n)` or
/// `seconds(n)` wrapper.
fn parse_time_operand(
    call: &str,
    arg: Pair<Rule>,
    constants: &[Constant],
) -> Result<(TapOperand, Option<TimeUnit>)> {
    let text = super::trim_trivia_end(arg.as_str());
    let Some(wrapper) = arg
        .clone()
        .into_inner()
        .flatten()
        .find(|p| p.as_rule() == Rule::function_call && p.as_str() == text)
    else {
        return Ok((parse_time_value(arg, constants)?, None));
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
    Ok((parse_time_value(value, constants)?, Some(unit)))
}

/// A timelock value: a literal, with constants folded in, or the binding it reads.
fn parse_time_value(pair: Pair<Rule>, constants: &[Constant]) -> Result<TapOperand> {
    let value = expr::parse_general_expression(pair)?;
    let mut constant =
        |path: &Path| constant_value(path, constants).ok_or_else(|| ConstantError::unknown(path));
    if let Ok(literal) = constants::evaluate(&value, &mut constant) {
        return Ok(TapOperand::Literal(literal));
    }
    operand_path(&value, constants)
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

fn parse_binding(pair: Pair<Rule>, constants: &[Constant]) -> Result<Path> {
    let binding = expr::parse_property_access(pair)?;
    operand_path(&binding, constants).ok_or_else(|| ParseError::IndexNotConstant {
        binding: binding.source_text(),
    })
}

pub(crate) fn parse_tap_multisig(pair: Pair<Rule>, constants: &[Constant]) -> Result<TapItem> {
    let mut keys = Vec::new();
    let mut sigs = Vec::new();
    for child in pair.into_inner() {
        match child.as_rule() {
            Rule::key_array => {
                for k in child.into_inner() {
                    keys.push(parse_key_expr(k, constants)?);
                }
            }
            Rule::array => {
                for s in child.into_inner() {
                    sigs.push(parse_binding(s, constants)?);
                }
            }
            _ => {}
        }
    }
    Ok(TapItem::Sig { keys, sigs })
}

/// A `key_expr`: a pubkey binding, a 32-byte pubkey constant or `tweak(base, func)`.
pub(crate) fn parse_key_expr(pair: Pair<Rule>, constants: &[Constant]) -> Result<KeyExpr> {
    match pair.as_rule() {
        Rule::named_binding => {
            let path = parse_binding(pair, constants)?;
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
        Rule::key_expr => {
            let inner = pair.into_inner().next().ok_or(ParseError::Empty {
                what: "key expression",
            })?;
            parse_key_expr(inner, constants)
        }
        Rule::tweak_key => {
            let mut inner = pair.into_inner();
            let base = inner
                .next()
                .ok_or(ParseError::Missing { part: "tweak base" })?
                .as_str()
                .to_string();
            let func = inner
                .next()
                .ok_or(ParseError::Missing {
                    part: "tweak func name",
                })?
                .as_str()
                .to_string();
            Ok(KeyExpr::Tweak { base, func })
        }
        rule => Err(ParseError::UnexpectedKeyExpression { rule }),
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
