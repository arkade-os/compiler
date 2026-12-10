//! Expressions: folds the grammar's precedence levels into left-associative `BinaryOp`s and
//! resolves each operand's suffix chain into a binding path, access, call or introspection.

use std::fmt::Write;

use pest::iterators::Pair;

use super::error::{ParseError, Result};
use super::{casts, introspection, Rule};
use crate::diagnostics::Span;
use crate::front::syntax::ast::{ExprKind, Expression, Path};
use crate::language::builtins;
use crate::language::operators::{BinaryOperator, UnaryOperator};

pub(crate) fn is_operator_level(rule: Rule) -> bool {
    matches!(
        rule,
        Rule::general_expression
            | Rule::logical_or_expr
            | Rule::logical_and_expr
            | Rule::comparison_expr
            | Rule::bit_or_expr
            | Rule::bit_xor_expr
            | Rule::bit_and_expr
            | Rule::shift_expr
            | Rule::additive_expr
            | Rule::multiplicative_expr
    )
}

pub(crate) fn parse_general_expression(mut pair: Pair<Rule>) -> Result<Expression> {
    // Each level of precedence nests a rule, so a lone operand descends without recursing.
    while is_operator_level(pair.as_rule()) {
        let mut inner = pair.clone().into_inner();
        match (inner.next(), inner.next()) {
            (Some(only), None) => pair = only,
            _ => break,
        }
    }
    match pair.as_rule() {
        rule if is_operator_level(rule) => {
            let mut inner = pair.into_inner();
            let mut result = parse_general_expression(
                inner
                    .next()
                    .ok_or(ParseError::Empty { what: "expression" })?,
            )?;
            while let Some(op) = inner.next() {
                let right = parse_general_expression(inner.next().ok_or(ParseError::Missing {
                    part: "right operand",
                })?)?;
                let op = BinaryOperator::from_symbol(op.as_str()).ok_or_else(|| {
                    ParseError::UnknownOperator {
                        operator: op.as_str().to_string(),
                    }
                })?;
                let span = Span {
                    start: result.span.start,
                    end: right.span.end,
                };
                result = Expression::new(
                    ExprKind::BinaryOp {
                        left: Box::new(result),
                        op,
                        right: Box::new(right),
                    },
                    span,
                );
            }
            Ok(result)
        }
        _ => parse_primary_expr(pair),
    }
}

fn reject_reserved_call(name: &str, args: usize) -> Result<()> {
    if name == "requireRenewal" {
        return Err(ParseError::StatementOnlyCall {
            name: name.to_string(),
        });
    }
    if let Some(signature) = reserved_function_signature(name) {
        if builtins::tapscript_params(name).is_some_and(|params| params.len() == args) {
            let hint = match name {
                "older" | "after" => "; Arkade Script functions use `checkTime(timestamp)`",
                "tweak" => ", as a key inside checkSig or checkMultisig",
                _ => ", inside older(...) or after(...)",
            };
            return Err(ParseError::TapscriptOnlyCall {
                name: name.to_string(),
                hint,
            });
        }
        return Err(ParseError::WrongReservedArguments {
            name: name.to_string(),
            signature,
        });
    }

    Ok(())
}

pub(crate) const REQUIRE_RENEWAL_SIGNATURE: &str = "requireRenewal(window?, policy?, exceptions?)";

pub(crate) fn reserved_function_signature(name: &str) -> Option<String> {
    if let Some(builtin) = builtins::find(name) {
        return Some(builtin.signature());
    }
    if let Some(params) = builtins::tapscript_params(name) {
        return Some(format!("{name}({})", params.join(", ")));
    }
    match name {
        "this.tunnel" => Some("this.tunnel(outputIndex, policy?, exceptions?)".to_string()),
        "requireRenewal" => Some(REQUIRE_RENEWAL_SIGNATURE.to_string()),
        _ => None,
    }
}

pub(crate) fn parse_string_literal(text: &str) -> Result<String> {
    serde_json::from_str(text).map_err(|error| ParseError::InvalidStringLiteral {
        message: error.to_string(),
    })
}

pub(crate) fn parse_named_operand(pair: Pair<Rule>) -> Result<String> {
    let text = pair.as_str();
    if text.starts_with('"') {
        Ok(bytes_literal(&parse_string_literal(text)?))
    } else {
        Ok(text.to_ascii_lowercase())
    }
}

pub(crate) fn bytes_literal(text: &str) -> String {
    let mut hex = String::from("0x");
    for byte in text.bytes() {
        write!(hex, "{byte:02x}").expect("writing to String");
    }
    hex
}

pub(crate) fn parse_primary_expr(pair: Pair<Rule>) -> Result<Expression> {
    let span: Span = pair.as_span().into();
    match pair.as_rule() {
        Rule::primary_expr => {
            let text = pair.as_str();
            let mut inner = pair.into_inner();
            let head = inner.next().ok_or(ParseError::Empty {
                what: "primary expression",
            })?;
            parse_chain(head, suffixes(inner)?, text)
        }
        Rule::parenthesized_expr => {
            let inner = pair.into_inner().next().ok_or(ParseError::Empty {
                what: "grouped expression",
            })?;
            let mut value = parse_primary_expr(inner)?;
            value.span = span;
            Ok(value)
        }
        Rule::unary_expr => {
            let mut inner = pair.into_inner();
            let operand = inner.next_back().ok_or(ParseError::Empty {
                what: "unary expression",
            })?;
            let mut value = parse_primary_expr(operand)?;
            for operator in inner.rev() {
                let op = match operator.as_rule() {
                    Rule::sub_op => UnaryOperator::Neg,
                    Rule::not_op => UnaryOperator::Not,
                    Rule::invert_op => UnaryOperator::Invert,
                    _ => return Err(ParseError::UnexpectedUnaryOperator),
                };
                let span = Span {
                    start: operator.as_span().start(),
                    end: value.span.end,
                };
                value = Expression::new(
                    ExprKind::Unary {
                        op,
                        value: Box::new(value),
                    },
                    span,
                );
            }
            Ok(value)
        }
        rule if is_operator_level(rule) => {
            // An operator level in operand position is a parenthesized subexpression.
            parse_general_expression(pair)
        }
        Rule::identifier => Ok(Expression::new(
            ExprKind::Name(Path::from_key(pair.as_str())),
            span,
        )
        .named(vec![span])),
        // A number's `_` digit separators carry no value.
        Rule::bool_literal | Rule::number_literal => Ok(Expression::new(
            ExprKind::Literal(pair.as_str().replace('_', "")),
            span,
        )),
        Rule::hex_literal | Rule::string_literal => Ok(Expression::new(
            ExprKind::Literal(parse_named_operand(pair)?),
            span,
        )),
        Rule::array_literal => Ok(Expression::new(
            ExprKind::ArrayLiteral(
                pair.into_inner()
                    .map(parse_general_expression)
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            span,
        )),
        Rule::typed_struct_literal => {
            let mut inner = pair.into_inner();
            let name = inner.next().ok_or(ParseError::Missing {
                part: "struct type",
            })?;
            let name_span = name.as_span().into();
            let name = name.as_str().to_string();
            let mut literal = parse_primary_expr(inner.next().ok_or(ParseError::Missing {
                part: "struct literal",
            })?)?;
            if let ExprKind::StructLiteral { name: ty, .. } = &mut literal.kind {
                *ty = Some(name);
            }
            literal.span = span;
            Ok(literal.named(vec![name_span]))
        }
        Rule::struct_literal => Ok(Expression::new(
            ExprKind::StructLiteral {
                name: None,
                fields: pair
                    .into_inner()
                    .map(|field| {
                        let mut field = field.into_inner();
                        let name = field
                            .next()
                            .ok_or(ParseError::Missing {
                                part: "struct literal field name",
                            })?
                            .as_str()
                            .to_string();
                        let value =
                            parse_general_expression(field.next().ok_or(ParseError::Missing {
                                part: "struct literal field value",
                            })?)?;
                        Ok((name, value))
                    })
                    .collect::<Result<Vec<_>>>()?,
            },
            span,
        )),
        Rule::empty_list => Err(ParseError::MisplacedEmptyList),
        Rule::constructor => parse_constructor_to_expression(pair),
        _ => {
            // Any other rule reads as the path its text spells.
            Ok(Expression::new(
                ExprKind::Name(Path::from_key(pair.as_str())),
                span,
            ))
        }
    }
}

pub(crate) fn parse_property_access(pair: Pair<Rule>) -> Result<Expression> {
    let mut inner = pair.into_inner();
    let name = inner.next().ok_or(ParseError::Missing {
        part: "binding name",
    })?;
    let span: Span = name.as_span().into();
    let value = Expression::new(ExprKind::Name(Path::new(name.as_str())), span).named(vec![span]);
    apply_suffixes(value, false, &suffixes(inner)?)
}

/// A field, member-call or index suffix, and the offset where it ends; a call also has its
/// name's span.
pub(crate) enum Suffix<'a> {
    Field(&'a str, usize),
    Call(&'a str, Vec<Pair<'a, Rule>>, usize, Span),
    Index(Pair<'a, Rule>, usize),
}

impl Suffix<'_> {
    /// The span of the field or member a suffix names.
    fn name(&self) -> Option<Span> {
        match self {
            Suffix::Field(name, end) => Some(Span {
                start: end - name.len(),
                end: *end,
            }),
            Suffix::Call(.., span) => Some(*span),
            Suffix::Index(..) => None,
        }
    }
}

fn suffixes<'a>(pairs: impl Iterator<Item = Pair<'a, Rule>>) -> Result<Vec<Suffix<'a>>> {
    pairs
        .map(|pair| {
            // A pair's span can run past its last term over trailing whitespace.
            let end = pair.as_span().end();
            let mut parts = pair.into_inner();
            let part = parts.next().ok_or(ParseError::Missing { part: "suffix" })?;
            Ok(match (part.as_rule(), parts.next()) {
                (Rule::identifier, None) => Suffix::Field(part.as_str(), part.as_span().end()),
                (Rule::identifier, Some(args)) => {
                    let end = args.as_span().end();
                    let name = part.as_span().into();
                    Suffix::Call(part.as_str(), args.into_inner().collect(), end, name)
                }
                _ => Suffix::Index(part, end),
            })
        })
        .collect()
}

/// Resolve an operand and its suffixes: a member of `tx` or `this`, a group's
/// `.controlIs(id)`, a library call, or fields and indexes of any value.
fn parse_chain(head: Pair<Rule>, suffixes: Vec<Suffix>, text: &str) -> Result<Expression> {
    let span: Span = head.as_span().into();
    let root = match head.as_rule() {
        Rule::identifier => head.as_str(),
        Rule::function_call => {
            let mut inner = head.into_inner();
            let name = inner.next().ok_or(ParseError::Missing {
                part: "function name",
            })?;
            let callee = name.as_span().into();
            let name = name.as_str();
            let args: Vec<_> = inner.collect();
            let value = match args.as_slice() {
                [data] if casts::is_cast(name) => casts::parse_cast(name, data.clone(), span)?,
                _ => parse_call(name.to_string(), args, span)?.named(vec![callee]),
            };
            return apply_suffixes(value, false, &suffixes);
        }
        _ => return apply_suffixes(parse_primary_expr(head)?, false, &suffixes),
    };
    let name = Expression::new(ExprKind::Name(Path::new(root)), span).named(vec![span]);
    match root {
        "tx" => introspection::parse_tx_chain(name, &suffixes, text),
        "this" => introspection::parse_this_chain(name, &suffixes, text),
        _ => apply_suffixes(name, true, &suffixes),
    }
}

/// The one operand an expression pair consists of, below its operator levels and prefixes, or
/// the pair where it has more than one.
pub(crate) fn lone<'a>(pair: &Pair<'a, Rule>) -> Pair<'a, Rule> {
    let mut lone = pair.clone();
    while is_operator_level(lone.as_rule())
        || matches!(lone.as_rule(), Rule::unary_expr | Rule::primary_expr)
    {
        let mut inner = lone.clone().into_inner();
        match (inner.next(), inner.next()) {
            (Some(only), None) => lone = only,
            _ => break,
        }
    }
    lone
}

/// Apply `suffixes` to `value`, extending a binding path while it is one. A call is a library
/// call on a bare name, or `.controlIs(id)` on a `group` binding: a `plain` value, one read
/// through fields and indexes only.
pub(crate) fn apply_suffixes(
    mut value: Expression,
    mut plain: bool,
    suffixes: &[Suffix],
) -> Result<Expression> {
    let start = value.span.start;
    for suffix in suffixes {
        let member = suffix.name().into_iter();
        let (kind, end, names) = match (suffix, value.kind) {
            (Suffix::Field(field, end), ExprKind::Name(path)) => {
                let names = value.names.into_iter().chain(member).collect();
                (ExprKind::Name(path.field(*field)), end, names)
            }
            (Suffix::Index(index, end), ExprKind::Name(array)) => {
                let index = Box::new(parse_general_expression(index.clone())?);
                (ExprKind::ArrayIndex { array, index }, end, value.names)
            }
            (Suffix::Call("controlIs", args, end, _), kind) if plain && args.len() == 1 => {
                let group = Box::new(Expression { kind, ..value });
                let asset_id = Box::new(parse_general_expression(args[0].clone())?);
                let kind = ExprKind::GroupControlIs { group, asset_id };
                (kind, end, member.collect())
            }
            (Suffix::Call(name, args, end, _), ExprKind::Name(path))
                if plain && path.segments.is_empty() =>
            {
                let span = Span { start, end: *end };
                let name = format!("{}.{name}", path.root);
                let names = value.names.into_iter().chain(member).collect();
                (parse_call(name, args.clone(), span)?.kind, end, names)
            }
            (Suffix::Call(name, ..), _) => {
                return Err(ParseError::UncallableSuffix {
                    name: name.to_string(),
                });
            }
            (Suffix::Field(field, end), kind) => {
                let value = Box::new(Expression { kind, ..value });
                let field = field.to_string();
                (
                    ExprKind::FieldAccess { value, field },
                    end,
                    member.collect(),
                )
            }
            (Suffix::Index(index, end), kind) => {
                let value = Box::new(Expression { kind, ..value });
                let index = Box::new(parse_general_expression(index.clone())?);
                (
                    ExprKind::IndexAccess { value, index },
                    end,
                    Default::default(),
                )
            }
        };
        // Suffixes after a call apply to a computed value, so they no longer extend a binding path.
        plain &= !matches!(suffix, Suffix::Call(..));
        value = Expression::new(kind, Span { start, end: *end });
        value.names = names;
    }
    Ok(value)
}

pub(crate) fn parse_call(name: String, args: Vec<Pair<Rule>>, span: Span) -> Result<Expression> {
    let builtin = builtins::find(&name);
    if builtin.is_none() {
        reject_reserved_call(&name, args.len())?;
    }
    let args: Vec<Expression> = args
        .into_iter()
        .map(parse_general_expression)
        .collect::<Result<_, _>>()?;
    let Some(builtin) = builtin else {
        let return_type = None;
        return Ok(Expression::new(
            ExprKind::Call {
                name,
                args,
                return_type,
            },
            span,
        ));
    };
    if !builtin.accepts_arity(args.len()) {
        return Err(ParseError::WrongArgumentCount {
            name: builtin.name,
            signature: builtin.signature(),
            got: args.len(),
        });
    }
    Ok(Expression::new(ExprKind::Builtin { builtin, args }, span))
}

/// `new Name(args)`, which the compiler lowers to a `<CONTRACT:Name(...)>` placeholder.
pub(crate) fn parse_constructor_to_expression(pair: Pair<Rule>) -> Result<Expression> {
    let span: Span = pair.as_span().into();
    let mut inner = pair.into_inner();

    let contract_name = inner.next().ok_or(ParseError::MissingInStatement {
        part: "contract name in constructor",
    })?;
    let name_span = contract_name.as_span().into();
    let contract_name = contract_name.as_str().to_string();

    let args = if let Some(args_pair) = inner.next() {
        parse_constructor_args(args_pair)?
    } else {
        Vec::new()
    };

    Ok(Expression::new(
        ExprKind::ContractInstance {
            contract_name,
            args,
        },
        span,
    )
    .named(vec![name_span]))
}

pub(crate) fn parse_constructor_args(pair: Pair<Rule>) -> Result<Vec<Expression>> {
    pair.into_inner().map(parse_general_expression).collect()
}
