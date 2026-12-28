//! `tx` and `this` member chains, resolved into introspection nodes. A chain that spells no
//! member parses as the plain path it spells, which validation reports.

use std::array;

use pest::iterators::Pair;

use super::error::{ParseError, Result};
use super::expr::{self, Suffix};
use super::Rule;
use crate::diagnostics::Span;
use crate::front::syntax::ast::{group_io_source, AssetLookupSource, ExprKind, Expression, Path};
use crate::front::Error;
use crate::language::builtins;
use crate::language::operators::BinaryOperator;
use crate::language::properties::{
    AssetProperty, GroupIoProperty, GroupProperty, InputProperty, OutputProperty, ThisProperty,
    TxProperty,
};

use Suffix::{Call, Field, Index};

/// A resolved member, where it ends, and the suffixes after it.
type Member<'s, 'a> = (ExprKind, usize, &'s [Suffix<'a>]);

/// Resolve the member chain of `this`: `this.tunnel(...)`, `this.activeInputIndex` or
/// `this.expiry`, then the suffixes after it. A chain that spells no member reads as the path
/// it spells, which validation reports.
// Out of line, as is `parse_tx_chain`: inlined, their locals join `parse_chain`'s frame, which
// every nested operand stacks.
#[inline(never)]
pub(crate) fn parse_this_chain(
    this: Expression,
    suffixes: &[Suffix],
    text: &str,
) -> Result<Expression> {
    let start = this.span.start;
    let member = match suffixes {
        [Index(..), ..] => return expr::apply_suffixes(this, false, suffixes),
        [Call("tunnel", args, end, _), rest @ ..] => {
            let span = Span { start, end: *end };
            Some((parse_tunnel(args, span)?, *end, rest))
        }
        [Field(name, end), rest @ ..] => {
            ThisProperty::from_name(name).map(|property| (ExprKind::This(property), *end, rest))
        }
        _ => None,
    };
    let (kind, end, rest) = member.unwrap_or((this.kind, this.span.end, suffixes));
    member_value(kind, start, end, rest, text)
}

/// Resolve the member chain of `tx` left to right, then the suffixes after the member. A chain
/// that spells no member reads as the path it spells, which validation reports.
#[inline(never)]
pub(crate) fn parse_tx_chain(
    tx: Expression,
    suffixes: &[Suffix],
    text: &str,
) -> Result<Expression> {
    let start = tx.span.start;
    let (kind, end, rest) = match suffixes {
        [] | [Index(..), ..] => return expr::apply_suffixes(tx, false, suffixes),
        [Field("proof", _), Call(member @ ("field" | "has"), args, end, _), rest @ ..] => {
            let path = Box::new(parse_proof_path(one_argument("tx.proof", member, args)?)?);
            let presence_only = *member == "has";
            (
                ExprKind::IntentInspect {
                    path,
                    presence_only,
                },
                *end,
                rest,
            )
        }
        [Field("proof", _), Field(member, end), rest @ ..] => {
            let span = Span { start, end: *end };
            match proof_member(member, span) {
                Some(kind) => (kind, *end, rest),
                None => return Ok(member_path(text, start)),
            }
        }
        // `.packet.has(type)` reads the presence flag instead of the bytes.
        [Field("packet", _), Call(method @ "has", args, end, _), rest @ ..]
        | [Call(method @ "packet", args, end, _), rest @ ..] => {
            let presence_only = *method == "has";
            let owner = if presence_only { "tx.packet" } else { "tx" };
            let packet_type = operand(one_argument(owner, method, args)?)?;
            (
                ExprKind::PacketInspect {
                    packet_type,
                    presence_only,
                },
                *end,
                rest,
            )
        }
        [Field("inputs", _), Index(index, _), Field("packet", _), Call(method @ "has", args, end, _), rest @ ..]
        | [Field("inputs", _), Index(index, _), Call(method @ "packet", args, end, _), rest @ ..] =>
        {
            let presence_only = *method == "has";
            let owner = if presence_only {
                "tx.inputs[].packet"
            } else {
                "tx.inputs[]"
            };
            let index = operand(index)?;
            let packet_type = operand(one_argument(owner, method, args)?)?;
            (
                ExprKind::InputPacketInspect {
                    index,
                    packet_type,
                    presence_only,
                },
                *end,
                rest,
            )
        }
        [Field(io @ ("inputs" | "outputs"), _), Field("length", end), rest @ ..] => {
            let property = match *io {
                "inputs" => TxProperty::NumInputs,
                _ => TxProperty::NumOutputs,
            };
            (ExprKind::TxIntrospection { property }, *end, rest)
        }
        [Field(io @ ("inputs" | "outputs"), _), Index(index, _), Field("assets", _), assets @ ..] =>
        {
            let source = match *io {
                "inputs" => AssetLookupSource::Input,
                _ => AssetLookupSource::Output,
            };
            match asset_member(source, index, assets)? {
                Some(member) => member,
                None => return Ok(member_path(text, start)),
            }
        }
        [Field(io @ ("inputs" | "outputs"), _), Index(index, _), Field(property, end), rest @ ..] =>
        {
            let index = operand(index)?;
            let kind = match *io {
                "inputs" => InputProperty::from_name(property)
                    .map(|property| ExprKind::InputIntrospection { index, property }),
                _ => OutputProperty::from_name(property)
                    .map(|property| ExprKind::OutputIntrospection { index, property }),
            };
            match kind {
                Some(kind) => (kind, *end, rest),
                None => return Ok(member_path(text, start)),
            }
        }
        [Field("input", _), Field("current", _), rest @ ..] => {
            let current = match rest {
                [Field(name, end), rest @ ..] => {
                    InputProperty::from_name(name).map(|property| (property, *end, rest))
                }
                _ => None,
            };
            let Some((property, end, rest)) = current else {
                return Err(ParseError::CurrentInputMemberRequired {
                    got: super::without_trivia(super::trim_trivia_end(text)),
                });
            };
            (current_input(property, Span { start, end }).kind, end, rest)
        }
        [Field("assetGroups", end), rest @ ..] => match rest {
            [Call("has", args, end, _), rest @ ..] => {
                let asset_id = operand(one_argument("tx.assetGroups", "has", args)?)?;
                (ExprKind::GroupHas { asset_id }, *end, rest)
            }
            [Field("length", end), rest @ ..] => (ExprKind::AssetGroupsLength, *end, rest),
            [Call("lookup", args, end, _), members @ ..] => {
                let kind = ExprKind::GroupLookup {
                    asset_id: operand(one_argument("tx.assetGroups", "lookup", args)?)?,
                };
                let group = Expression::new(kind, Span { start, end: *end });
                match group_member(group, members)? {
                    Some(member) => member,
                    None => return Ok(member_path(text, start)),
                }
            }
            [Index(index, end), members @ ..] => {
                let kind = ExprKind::AssetGroupAt {
                    index: operand(index)?,
                };
                let group = Expression::new(kind, Span { start, end: *end });
                match group_member(group, members)? {
                    Some(member) => member,
                    None => return Ok(member_path(text, start)),
                }
            }
            rest => (ExprKind::Name(Path::from_key("tx.assetGroups")), *end, rest),
        },
        [Field(name, end), rest @ ..] => match TxProperty::from_name(name) {
            Some(property) => (ExprKind::TxIntrospection { property }, *end, rest),
            None => return Ok(member_path(text, start)),
        },
        _ => return Ok(member_path(text, start)),
    };
    member_value(kind, start, end, rest, text)
}

/// A member's value with the field and index suffixes after it applied. A member's value has no
/// members to call, so a call after it reads the whole chain as the path `text` spells.
fn member_value(
    kind: ExprKind,
    start: usize,
    end: usize,
    rest: &[Suffix],
    text: &str,
) -> Result<Expression> {
    if rest.iter().any(|suffix| matches!(suffix, Call(..))) {
        return Ok(member_path(text, start));
    }
    expr::apply_suffixes(Expression::new(kind, Span { start, end }), false, rest)
}

/// The member read on the assets of input or output `index`, if `assets` spells one.
fn asset_member<'s, 'a>(
    source: AssetLookupSource,
    index: &Pair<Rule>,
    assets: &'s [Suffix<'a>],
) -> Result<Option<Member<'s, 'a>>> {
    let index = operand(index)?;
    Ok(Some(match assets {
        [Index(asset, end), rest @ ..] => {
            let read = match rest {
                [Field(name, end), rest @ ..] => {
                    AssetProperty::from_name(name).map(|property| (Some(property), *end, rest))
                }
                _ => None,
            };
            let (property, end, rest) = read.unwrap_or((None, *end, rest));
            let kind = ExprKind::AssetAt {
                source,
                io_index: index,
                asset_index: operand(asset)?,
                property,
            };
            (kind, end, rest)
        }
        [Field("length", end), rest @ ..] => (ExprKind::AssetCount { source, index }, *end, rest),
        [Call(method @ ("has" | "lookup" | "tryLookup"), args, end, _), rest @ ..] => {
            let asset_id = operand(one_argument("tx.inputs[].assets", method, args)?)?;
            let kind = match *method {
                "has" => ExprKind::AssetHas {
                    source,
                    index,
                    asset_id,
                },
                "lookup" => ExprKind::AssetLookup {
                    source,
                    index,
                    asset_id,
                },
                _ => ExprKind::AssetTryLookup {
                    source,
                    index,
                    asset_id,
                },
            };
            (kind, *end, rest)
        }
        _ => return Ok(None),
    }))
}

/// The member read on an asset group of a `tx` chain, or the group itself when `members`
/// starts with none; `None` when a field read on a group record is not one of its own.
fn group_member<'s, 'a>(
    group: Expression,
    members: &'s [Suffix<'a>],
) -> Result<Option<Member<'s, 'a>>> {
    Ok(Some(match members {
        [Call("controlIs", args, end, _), rest @ ..] => {
            let asset_id = operand(one_argument("tx.assetGroups[]", "controlIs", args)?)?;
            let group = Box::new(group);
            (ExprKind::GroupControlIs { group, asset_id }, *end, rest)
        }
        [Field(source @ ("inputs" | "outputs"), _), Index(index, end), rest @ ..] => {
            let (property, end, rest) = match rest {
                [Field(name, end), rest @ ..] => match GroupIoProperty::from_name(name) {
                    Some(property) => (Some(property), *end, rest),
                    None => return Ok(None),
                },
                _ => (None, *end, rest),
            };
            let kind = ExprKind::GroupIOAccess {
                group: Box::new(group),
                io_index: operand(index)?,
                source: group_io_source(source).ok_or(ParseError::InvalidGroupIoSource)?,
                property,
            };
            (kind, end, rest)
        }
        [Field(name, end), rest @ ..] => match GroupProperty::from_name(name) {
            Some(property) => {
                let group = Box::new(group);
                (ExprKind::GroupProperty { group, property }, *end, rest)
            }
            None => (group.kind, group.span.end, members),
        },
        _ => (group.kind, group.span.end, members),
    }))
}

/// The one argument of `method`, documented under `owner` as in `tx.assetGroups` and `has`.
fn one_argument<'p, 'a>(
    owner: &str,
    method: &str,
    args: &'p [Pair<'a, Rule>],
) -> Result<&'p Pair<'a, Rule>> {
    match args {
        [arg] => Ok(arg),
        _ => Err(ParseError::WrongArgumentCount {
            name: method.to_string(),
            signature: format!(
                "{method}({})",
                builtins::method_params(&format!("{owner}.{method}")).join(", ")
            ),
            got: args.len(),
        }),
    }
}

/// A member chain that spells no member, as the path its `text` spells.
fn member_path(text: &str, start: usize) -> Expression {
    let text = super::trim_trivia_end(text);
    let span = Span {
        start,
        end: start + text.len(),
    };
    Expression::new(
        ExprKind::Name(Path::from_key(&super::without_trivia(text))),
        span,
    )
}

fn operand(pair: &Pair<Rule>) -> Result<Box<Expression>> {
    expr::parse_expression(pair.clone()).map(Box::new)
}

enum ProofMember {
    Inspect(&'static str, bool),
    IntField(&'static str),
    Constant(&'static str),
}

fn proof_member_spec(name: &str) -> Option<ProofMember> {
    Some(match name {
        "present" => ProofMember::Inspect("type", true),
        "type" => ProofMember::Inspect("type", false),
        "hasOnchainOutputs" => ProofMember::Inspect("onchain_output_indexes.0", true),
        "expireAt" => ProofMember::IntField("expire_at"),
        "validAt" => ProofMember::IntField("valid_at"),
        "REGISTER" => ProofMember::Constant("register"),
        "DELETE" => ProofMember::Constant("delete"),
        "GET_PENDING_TX" => ProofMember::Constant("get-pending-tx"),
        "ESTIMATE_INTENT_FEE" => ProofMember::Constant("estimate-intent-fee"),
        "GET_INTENT" => ProofMember::Constant("get-intent"),
        "GET_DATA" => ProofMember::Constant("get-data"),
        _ => return None,
    })
}

/// Whether `name` is a named `tx.proof` member or message type constant.
pub(super) fn is_proof_member(name: &str) -> bool {
    proof_member_spec(name).is_some()
}

/// The long form of a named `tx.proof.<name>` member or message type constant.
fn proof_member(name: &str, span: Span) -> Option<ExprKind> {
    let inspect = |path: &str, presence_only| ExprKind::IntentInspect {
        path: Box::new(Expression::new(
            ExprKind::Literal(expr::bytes_literal(path)),
            span,
        )),
        presence_only,
    };
    Some(match proof_member_spec(name)? {
        ProofMember::Inspect(path, presence_only) => inspect(path, presence_only),
        ProofMember::IntField(path) => ExprKind::Builtin {
            builtin: builtins::BuiltinId::Bytes2Int.builtin(),
            args: vec![Expression::new(inspect(path, false), span)],
        },
        ProofMember::Constant(text) => ExprKind::Literal(expr::bytes_literal(text)),
    })
}

/// A proof message path operand; a lone string literal is checked at compile time, any other
/// bytes expression by the VM.
fn parse_proof_path(operand: &Pair<Rule>) -> Result<Expression> {
    let literal = expr::lone(operand);
    if literal.as_rule() != Rule::string_literal {
        return expr::parse_expression(operand.clone());
    }
    let text = expr::parse_string_literal(literal.as_str())?;
    if !is_proof_path(&text) {
        return Err(ParseError::InvalidProofPath { path: text });
    }
    let span = literal.as_span().into();
    Ok(Expression::new(
        ExprKind::Literal(expr::parse_named_operand(literal)?),
        span,
    ))
}

/// The VM's simple path syntax: dot-separated lowercase keys and array indexes.
fn is_proof_path(path: &str) -> bool {
    path.len() <= 520
        && path
            .split('.')
            .all(|segment| match segment.as_bytes().first() {
                Some(b'0'..=b'9') => {
                    !(segment.len() > 1 && segment.starts_with('0'))
                        && segment
                            .parse::<u64>()
                            .is_ok_and(|index| index < 1024 * 1024)
                }
                Some(b'a'..=b'z' | b'_') => segment
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'),
                _ => false,
            })
}

/// `this.tunnel(outputIndex, policy?, exceptions?)`, its policy a struct literal and its
/// exceptions a list literal.
fn parse_tunnel(args: &[Pair<Rule>], span: Span) -> Result<ExprKind> {
    let literals = tunnel_literals(args.get(1..).unwrap_or_default());
    let (Some(index), Some(literals)) = (args.first(), literals) else {
        // Arguments no tunnel takes read as a call, which reports the signature.
        return expr::parse_call("this.tunnel".to_string(), args.to_vec(), span)
            .map(|call| call.kind);
    };
    let output_index = expr::parse_expression(index.clone())?;
    tunnel(output_index, literals, span)
}

struct TunnelLiterals<'a> {
    policy: Option<Pair<'a, Rule>>,
    exceptions: Option<Pair<'a, Rule>>,
}

/// `None` unless `literals` is an optional struct literal, then an optional list literal.
fn tunnel_literals<'a>(literals: &[Pair<'a, Rule>]) -> Option<TunnelLiterals<'a>> {
    let literal = |at: usize, rules: &[Rule]| match literals.get(at).map(expr::lone) {
        Some(literal) if rules.contains(&literal.as_rule()) => Some(Some(literal)),
        Some(_) => None,
        None => Some(None),
    };
    let policy = literal(0, &[Rule::struct_literal])?;
    let exceptions = literal(1, &[Rule::array_literal, Rule::empty_list])?;
    (literals.len() <= 2).then_some(TunnelLiterals { policy, exceptions })
}

fn tunnel(output_index: Expression, literals: TunnelLiterals, span: Span) -> Result<ExprKind> {
    let policy = if let Some(policy) = literals.policy {
        let ExprKind::StructLiteral { fields, .. } = expr::parse_primary_expr(policy)?.kind else {
            return Err(ParseError::TunnelPolicyNotStruct);
        };
        let mut values = [None, None, None];
        for (name, value) in fields {
            let index = match name.as_str() {
                "script" => 0,
                "value" => 1,
                "assets" => 2,
                _ => return Err(ParseError::UnknownTunnelPolicyField { name }),
            };
            if values[index].replace(value).is_some() {
                return Err(ParseError::DuplicateTunnelPolicyField { name });
            }
        }
        let [script, value, assets] = values;
        [
            script.ok_or(ParseError::MissingTunnelPolicyField { name: "script" })?,
            value.ok_or(ParseError::MissingTunnelPolicyField { name: "value" })?,
            assets.ok_or(ParseError::MissingTunnelPolicyField { name: "assets" })?,
        ]
    } else {
        array::from_fn(|_| Expression::new(ExprKind::Literal("true".to_string()), span))
    };
    let exceptions = literals
        .exceptions
        .map(|list| {
            list.into_inner()
                .map(expr::parse_expression)
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?
        .unwrap_or_default();
    Ok(ExprKind::Tunnel {
        output_index: Box::new(output_index),
        policy: Box::new(policy),
        exceptions,
    })
}

/// Seconds before expiry.
const DEFAULT_RENEWAL_WINDOW: &str = "86400";

/// The conditions `requireRenewal(window?, policy?, exceptions?);` requires, each in a `require` of
/// its own, since `&&` would branch around the later ones.
pub(crate) fn parse_renewal(args: &[Pair<Rule>], span: Span) -> Result<[Expression; 4], Error> {
    // A struct or list literal is the tunnel's, so only another first argument is the window.
    let tunnel_rules = [Rule::struct_literal, Rule::array_literal, Rule::empty_list];
    let (window, literals) = match args.split_first() {
        Some((window, literals)) if !tunnel_rules.contains(&expr::lone(window).as_rule()) => {
            (Some(window), literals)
        }
        _ => (None, args),
    };
    let Some(literals) = tunnel_literals(literals) else {
        return Err(ParseError::WrongReservedArguments {
            name: "requireRenewal".to_string(),
            signature: expr::REQUIRE_RENEWAL_SIGNATURE.to_string(),
        }
        .into());
    };
    let at = |kind| Expression::new(kind, span);
    let window = match window {
        Some(window) => expr::parse_expression(window.clone())?,
        None => at(ExprKind::Literal(DEFAULT_RENEWAL_WINDOW.to_string())),
    };
    let (builtin, written) = (&builtins::REQUIRE_RENEWAL, window.span);
    let window = Expression::new(
        ExprKind::Builtin {
            builtin,
            args: vec![window],
        },
        written,
    );
    let binary = |left, op, right: Expression| {
        let (left, right) = (Box::new(at(left)), Box::new(right));
        at(ExprKind::BinaryOp { left, op, right })
    };
    let text = |text: &str| at(ExprKind::Literal(expr::bytes_literal(text)));
    let field = |path: &str, value: &str| {
        let (path, presence_only) = (Box::new(text(path)), false);
        let field = ExprKind::IntentInspect {
            path,
            presence_only,
        };
        binary(field, BinaryOperator::Eq, text(value))
    };
    let expiry = ExprKind::This(ThisProperty::Expiry);
    let builtin = builtins::BuiltinId::CheckTime.builtin();
    let args = vec![binary(expiry, BinaryOperator::Sub, window)];
    // The output a proof pairs with the current input; at input 0 it is -1, and the tunnel fails
    // the spend.
    let one = at(ExprKind::Literal("1".to_string()));
    let index = ExprKind::This(ThisProperty::ActiveInputIndex);
    let index = binary(index, BinaryOperator::Sub, one);
    Ok([
        at(ExprKind::Builtin { builtin, args }),
        field("type", "register"),
        field("onchain_output_indexes", "[]"),
        at(tunnel(index, literals, span)?),
    ])
}

/// `tx.inputs[this.activeInputIndex].<property>`, which `tx.input.current.*` spells.
fn current_input(property: InputProperty, span: Span) -> Expression {
    let index = Expression::new(ExprKind::This(ThisProperty::ActiveInputIndex), span);
    Expression::new(
        ExprKind::InputIntrospection {
            index: Box::new(index),
            property,
        },
        span,
    )
}
