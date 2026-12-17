//! Parses Arkade source into a `Contract` AST with pest, rewriting pest errors into
//! source-language messages. Expressions, `tx`/`this` chains, casts and tapscript bodies are
//! mapped in the submodules.

use std::ops::Range;
use std::sync::Mutex;
use std::{array, iter, mem, result};

use pest::error::{Error as PestError, ErrorVariant};
use pest::iterators::{Pair, Pairs};
use pest::Parser;
use pest_derive::Parser;

use crate::diagnostics::{Diagnostic, Span};
use crate::front::constants::legacy_ast_folding;
use crate::front::syntax::ast::{
    AssignmentTarget, Attribute, AttributeArg, Base, Constant, Contract, ExprKind, Expression,
    Function, LocatedStatement, NamedTapscript, Parameter, Statement, StructDefinition,
};
use crate::front::{Error, ErrorKind};
use crate::language::builtins;
use crate::language::constants::ConstantError;
use crate::language::limits::{BRACKET_COST, MAX_NESTING_COST};
use crate::language::types::{ArraySize, TypeName};

#[derive(Parser)]
#[grammar = "front/syntax/parser/grammar.pest"]
pub struct ArkadeParser;

mod casts;
mod error;
mod expr;
mod introspection;
mod tapscript;

pub(crate) use error::ParseError;
pub(crate) use expr::reserved_function_signature;

#[cfg(test)]
use crate::front::constants::leaf;
use error::Result;

#[cfg(test)]
pub fn parse(source: &str) -> Result<Contract, Error> {
    let mut contract = build_ast(parse_main(source)?, &[])?;
    legacy_ast_folding::evaluate_declarations(&mut contract)?;
    leaf::fill_tap_items(&mut contract)?;
    Ok(contract)
}

/// A name `import { ... } from` lists, with its span, and the alias `as` gives it, with its span.
#[derive(Debug, Clone)]
pub(crate) struct ImportName {
    pub(crate) name: String,
    pub(crate) span: Span,
    pub(crate) alias: Option<(String, Span)>,
}

impl ImportName {
    /// The name the importing file uses, and where the import spells it.
    pub(crate) fn local(&self) -> (&str, Span) {
        match &self.alias {
            Some((alias, span)) => (alias, *span),
            None => (&self.name, self.span),
        }
    }
}

/// The names `import { ... } from` lists; `None` imports every name.
pub(crate) type Selection = Option<Vec<ImportName>>;

/// Each import's path, the span of its statement, and the names it selects.
pub(crate) fn imports(pairs: &Pairs<'_, Rule>) -> Result<Vec<(String, Span, Selection)>, Error> {
    pairs
        .clone()
        .next()
        .expect("main")
        .into_inner()
        .filter(|p| p.as_rule() == Rule::import_stmt)
        .map(|p| {
            let span = p.as_span().into();
            let mut inner = p.into_inner();
            let path = inner.next_back().expect("import path");
            let path = expr::parse_string_literal(path.as_str())
                .map_err(|error| Error::from(error).at(span))?;
            let Some(list) = inner.next() else {
                return Ok((path, span, None));
            };
            let mut names: Vec<ImportName> = Vec::new();
            for name in list.into_inner() {
                let mut parts = name.into_inner();
                let declared = parts.next().expect("import name");
                let span: Span = declared.as_span().into();
                let name = declared.as_str().to_string();
                if names.iter().any(|listed| listed.name == name) {
                    let error = ParseError::DuplicateImport { name };
                    return Err(Error::from(error).at(span));
                }
                let alias = parts
                    .next_back()
                    .map(|alias| (alias.as_str().to_string(), alias.as_span().into()));
                names.push(ImportName { name, span, alias });
            }
            Ok((path, span, Some(names)))
        })
        .collect()
}

/// Fail at the leading pragma of `source` when compiler `version` satisfies none of its
/// alternatives; only major.minor.patch counts, so a prerelease satisfies what its release does.
/// The pragma is parsed alone so a file for another compiler fails here, not on syntax this one
/// lacks. An absent or malformed pragma passes; the full parse reports a malformed one.
pub(crate) fn check_pragma(source: &str, version: &str) -> Result<(), Error> {
    let Ok(mut head) = ArkadeParser::parse(Rule::pragma_head, source) else {
        return Ok(());
    };
    let head = head.next().expect("pragma head");
    let pragma = head.into_inner().next().expect("pragma");
    let current = version_numbers(version);
    let mut satisfied = false;
    let mut alternatives = Vec::new();
    for range in pragma
        .clone()
        .into_inner()
        .filter(|p| p.as_rule() == Rule::pragma_range)
    {
        let mut all = true;
        let mut constraints = Vec::new();
        for constraint in range.into_inner() {
            let operator = [">=", "<=", ">", "<", "=", "^", "~"]
                .into_iter()
                .find(|operator| constraint.as_str().starts_with(operator))
                .unwrap_or("");
            let wanted = constraint
                .into_inner()
                .next()
                .expect("pragma version")
                .as_str();
            all &= satisfies(operator, version_numbers(wanted), current);
            constraints.push(format!("{operator}{wanted}"));
        }
        satisfied |= all;
        alternatives.push(constraints.join(" "));
    }
    if satisfied {
        return Ok(());
    }
    let error = ParseError::PragmaUnsatisfied {
        alternatives,
        version: version.to_string(),
    };
    Err(Error::from(error).at(pragma.as_span().into()))
}

fn version_numbers(version: &str) -> [u64; 3] {
    // A component beyond u64 saturates; the compiler's own never does, so comparisons stay exact.
    let mut parts = version
        .split(['.', '-', '+'])
        .map(|part| part.parse().unwrap_or(u64::MAX));
    array::from_fn(|_| parts.next().expect("three version components"))
}

/// Whether `version` satisfies `operator` `wanted`, with npm's caret and tilde ranges.
fn satisfies(operator: &str, wanted: [u64; 3], version: [u64; 3]) -> bool {
    match operator {
        ">" => version > wanted,
        ">=" => version >= wanted,
        "<" => version < wanted,
        "<=" => version <= wanted,
        // `^` keeps the first nonzero component, so `^0.0.x` is exact; `~` keeps major.minor.
        "^" if wanted[0] > 0 => version >= wanted && version[0] == wanted[0],
        "^" if wanted[1] > 0 => version >= wanted && version[..2] == wanted[..2],
        "~" => version >= wanted && version[..2] == wanted[..2],
        _ => version == wanted,
    }
}

#[cfg(test)]
pub(crate) fn parse_main(source: &str) -> Result<Pairs<'_, Rule>> {
    parse_pairs(source).map_err(|error| ParseError::Syntax(Box::new(error)))
}

fn too_deep() -> ErrorVariant<Rule> {
    let levels = MAX_NESTING_COST / BRACKET_COST;
    let message = format!(
        "nested too deeply: past {levels} brackets and blocks, the enclosing ones included, \
         or {BRACKET_COST} chained operators to a bracket"
    );
    ErrorVariant::CustomError { message }
}

/// Rejects brackets nested past `MAX_NESTING_COST` before pest, whose recursive descent would
/// otherwise fail on them with a message naming no cause.
fn check_brackets(source: &str) -> result::Result<(), PestError<Rule>> {
    let (mut depth, mut rest) = (0usize, source);
    while let Some(c) = rest.chars().next() {
        let skip = match c {
            '"' => {
                let mut chars = rest.char_indices().skip(1);
                let mut end = rest.len();
                while let Some((at, c)) = chars.next() {
                    match c {
                        '\\' => _ = chars.next(),
                        '"' => {
                            end = at + 1;
                            break;
                        }
                        _ => {}
                    }
                }
                end
            }
            '/' if rest.starts_with("//") => rest.find('\n').unwrap_or(rest.len()),
            '/' if rest.starts_with("/*") => rest.find("*/").map_or(rest.len(), |end| end + 2),
            '(' | '[' | '{' => {
                depth += BRACKET_COST;
                1
            }
            ')' | ']' | '}' => {
                depth = depth.saturating_sub(BRACKET_COST);
                1
            }
            _ => c.len_utf8(),
        };
        if depth > MAX_NESTING_COST {
            let at =
                pest::Position::new(source, source.len() - rest.len()).expect("a char boundary");
            return Err(PestError::new_from_pos(too_deep(), at));
        }
        rest = &rest[skip.min(rest.len())..];
    }
    Ok(())
}

/// Rejects source whose AST would nest past `MAX_NESTING_COST`, walking the parse without recursion
/// so that any depth is reported rather than overflowing the stack.
fn check_nesting(pairs: &Pairs<'_, Rule>) -> result::Result<(), PestError<Rule>> {
    let mut pending: Vec<(Pair<Rule>, usize)> = pairs.clone().map(|pair| (pair, 0)).collect();
    while let Some((pair, depth)) = pending.pop() {
        let inner = pair.clone().into_inner();
        let children = inner.clone().count();
        let levels = match pair.as_rule() {
            rule if expr::is_operator_level(rule) => children / 2,
            Rule::unary_expr | Rule::primary_expr => children.saturating_sub(1),
            // An `else if` nests without a bracket.
            Rule::parenthesized_expr
            | Rule::call_args
            | Rule::array_literal
            | Rule::if_stmt
            | Rule::for_stmt => BRACKET_COST,
            _ => 0,
        };
        let depth = depth + levels;
        if depth > MAX_NESTING_COST {
            return Err(PestError::new_from_span(too_deep(), pair.as_span()));
        }
        pending.extend(inner.map(|pair| (pair, depth)));
    }
    Ok(())
}

/// Rewrite a pest error in source-language terms: report the farthest position
/// reached, quote the closing tokens expected there, and name rules in plain words.
fn readable_error(error: PestError<Rule>, source: &str) -> PestError<Rule> {
    use pest::error::{Error, ErrorVariant, InputLocation};
    let Some(attempts) = error.parse_attempts() else {
        return error;
    };
    // Literal tokens only; `a..z` style entries are character ranges.
    let tokens: Vec<String> = attempts
        .expected_tokens()
        .iter()
        .map(ToString::to_string)
        .filter(|t| !t.trim().is_empty() && t != "//" && t != "/*" && !t.contains(".."))
        .map(|t| format!("'{t}'"))
        .collect();
    let mut expected: Vec<String> = tokens
        .iter()
        .filter(|t| ["';'", "')'", "'}'", "']'", "','"].contains(&t.as_str()))
        .cloned()
        .collect();
    // Pest's rule positives can point at an earlier position than the attempts.
    if let ErrorVariant::ParsingError { positives, .. } = &error.variant {
        if error.location == InputLocation::Pos(attempts.max_position) {
            for term in positives.iter().filter_map(rule_term) {
                if !expected.contains(&term) {
                    expected.push(term);
                }
            }
        }
    }
    // A block comment left open fails where the file ends, where pest may not name `*/`.
    let unterminated =
        unterminated_comment(source).filter(|_| attempts.max_position == source.len());
    if unterminated.is_some() {
        expected = vec!["'*/'".to_string()];
    } else if expected.is_empty() {
        expected = tokens;
    }
    let message = match expected.split_last() {
        None => "unexpected input".to_string(),
        Some((last, [])) => format!("expected {last}"),
        Some((last, rest)) => format!("expected {} or {last}", rest.join(", ")),
    };
    let closing = ["';'", "')'", "'}'", "']'", "','", "an operator"];
    let mut at = attempts.max_position;
    if let Some(open) = unterminated {
        at = open;
    } else if let Some(word) = lone_word(source, at) {
        let message = format!("`{}` on its own is not a statement", &source[word.clone()]);
        return match (
            pest::Position::new(source, word.start),
            pest::Position::new(source, word.end),
        ) {
            (Some(start), Some(end)) => {
                Error::new_from_span(ErrorVariant::CustomError { message }, start.span(&end))
            }
            _ => error,
        };
    }
    if !expected.is_empty() && expected.iter().all(|t| closing.contains(&t.as_str())) {
        at = missing_at(source, at);
    }
    match pest::Position::new(source, at) {
        Some(pos) => Error::new_from_pos(ErrorVariant::CustomError { message }, pos),
        None => error,
    }
}

/// Where a token missing before `at` belongs: on the last character of the code before it, when a
/// line break separates them, since the token ends that line. Otherwise `at` itself.
fn missing_at(source: &str, at: usize) -> usize {
    let end = code_end(source, at);
    match source[..end].char_indices().next_back() {
        Some((last, _)) if source[end..at].contains('\n') => last,
        _ => at,
    }
}

pub(crate) fn trim_trivia_end(text: &str) -> &str {
    &text[..code_end(text, text.len())]
}

/// The end of the code before `at`, past whitespace and comments.
fn code_end(source: &str, at: usize) -> usize {
    code(&source[..at]).last().map_or(0, |code| code.end)
}

pub(crate) fn without_trivia(text: &str) -> String {
    code(text).map(|code| &text[code]).collect()
}

/// The byte ranges of `source` that are code: each character outside comments, string literal
/// contents and escapes included, other than whitespace outside string literals.
fn code(source: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    let (mut i, mut quoted) = (0, false);
    iter::from_fn(move || loop {
        let c = source[i..].chars().next()?;
        if let Some(comment) = comment_len(&source[i..]).filter(|_| !quoted) {
            i += comment;
            continue;
        }
        let start = i;
        i += c.len_utf8();
        match c {
            '\\' if quoted => i += source[i..].chars().next().map_or(0, char::len_utf8),
            '"' => quoted = !quoted,
            // A string literal cannot span lines.
            '\n' => quoted = false,
            _ => {}
        }
        if quoted || !c.is_whitespace() {
            return Some(start..i);
        }
    })
}

/// Where the block comment that `source` ends inside opens, if it ends inside one.
fn unterminated_comment(source: &str) -> Option<usize> {
    let mut at = code_end(source, source.len());
    loop {
        at = source.len() - source[at..].trim_start().len();
        let comment = &source[at..at + comment_len(&source[at..])?];
        if comment.starts_with("/*") && !comment[2..].ends_with("*/") {
            return Some(at);
        }
        at += comment.len();
    }
}

/// The length of the `//` or `/* */` comment that starts `text`; an unterminated block comment
/// runs to the end of `text`.
pub(crate) fn comment_len(text: &str) -> Option<usize> {
    if text.starts_with("//") {
        return Some(text.find('\n').unwrap_or(text.len()));
    }
    let body = text.strip_prefix("/*")?;
    Some(body.find("*/").map_or(text.len(), |end| end + 4))
}

/// The range of a word that starts a statement and ends the code before `at`, as `dasd` on its
/// own line.
fn lone_word(source: &str, at: usize) -> Option<Range<usize>> {
    let end = code_end(source, at);
    let start = source[..end]
        .trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_')
        .len();
    let word = &source[start..end];
    let before = &source[..code_end(source, start)];
    // The `{` of `import {` opens a list of names, not a block.
    let starts_statement = before.ends_with([';', '{', '}'])
        && !trim_trivia_end(&before[..before.len() - 1]).ends_with("import");
    let keyword = [
        "return", "else", "require", "let", "if", "for", "import", "from",
    ]
    .contains(&word);
    // A word the error splits, as at the `é` of `héllo`, is not one on its own.
    let split = source[end..].starts_with(char::is_alphanumeric);
    let lone = word.starts_with(|c: char| c.is_ascii_alphabetic())
        && starts_statement
        && !keyword
        && !split;
    lone.then_some(start..end)
}

fn rule_term(rule: &Rule) -> Option<String> {
    let term = match rule {
        Rule::main => return None,
        Rule::EOI => "end of file",
        Rule::comparison_operator
        | Rule::add_op
        | Rule::sub_op
        | Rule::not_op
        | Rule::and_op
        | Rule::or_op
        | Rule::bit_and_op
        | Rule::bit_or_op
        | Rule::bit_xor_op
        | Rule::shift_op
        | Rule::invert_op
        | Rule::mul_op
        | Rule::div_op
        | Rule::rem_op
        // Field, index and call suffixes are postfix operators.
        | Rule::binding_suffix
        | Rule::postfix
        | Rule::call_args => "an operator",
        Rule::identifier => "a name",
        Rule::import_names => "'{'",
        Rule::const_keyword => "a constant",
        Rule::function_visibility | Rule::function => "a function",
        Rule::data_type => "a type",
        Rule::block => "a block",
        // Expected where `;` declares a function instead, which the `';'` token names.
        Rule::no_body => "a body",
        Rule::attribute => "an attribute",
        Rule::attribute_name => "a name",
        Rule::unary_expr
        | Rule::primary_expr
        | Rule::parenthesized_expr
        | Rule::general_expression
        | Rule::empty_list => "an expression",
        Rule::number_literal => "a number",
        Rule::string_literal => "a string",
        // LIMITATION: unmapped rules read as their grammar name with spaces, or a keyword rule
        // as its quoted keyword; map any that read confusingly in real errors.
        other => {
            let name = format!("{other:?}");
            return Some(match name.strip_suffix("_keyword") {
                Some(keyword) => format!("'{keyword}'"),
                None => name.replace('_', " "),
            });
        }
    };
    Some(term.to_string())
}

/// The raw pest parse, its error rewritten by `readable_error`, for callers that need the
/// failure's byte position rather than a rendered message.
pub(crate) fn parse_pairs(source: &str) -> Result<Pairs<'_, Rule>, PestError<Rule>> {
    // Tracking parse attempts, which only the error message needs, slows every parse, so a
    // failed parse is repeated with it unless it was already on, which an error with attempts
    // shows. The flag is global: only the lock holder turns it on, and back off.
    static DETAILED: Mutex<()> = Mutex::new(());
    check_brackets(source)?;
    ArkadeParser::parse(Rule::main, source)
        .or_else(|error| {
            if error.parse_attempts().is_some() {
                return Err(error);
            }
            let _detailed = DETAILED
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            pest::set_error_detail(true);
            let detailed = ArkadeParser::parse(Rule::main, source);
            pest::set_error_detail(false);
            detailed
        })
        .map_err(|e| readable_error(e, source))
        .and_then(|pairs| check_nesting(&pairs).map(|()| pairs))
}

pub(crate) fn parse_error_diagnostic(
    error: &PestError<Rule>,
    file: &str,
    source: &str,
) -> Diagnostic {
    use pest::error::InputLocation;
    let (start, end) = match error.location {
        // A point location still needs a non-empty span to underline: cover the
        // character there, or at end of input the last non-whitespace one.
        InputLocation::Pos(pos) => match source[pos..].chars().next() {
            Some(c) => (pos, pos + c.len_utf8()),
            None => {
                let text = source[..pos].trim_end();
                let start = text.char_indices().next_back().map_or(0, |(i, _)| i);
                (start, text.len())
            }
        },
        InputLocation::Span((start, end)) => (start, end),
    };
    Diagnostic::error(file, error.variant.message().into_owned()).with_span(Span { start, end })
}

pub(crate) fn build_ast(pairs: Pairs<Rule>, constants: &[Constant]) -> Result<Contract, Error> {
    let mut contract = Contract {
        name: String::new(),
        span: Default::default(),
        is_library: false,
        is_abstract: false,
        is_test: false,
        bases: Vec::new(),
        structs: Vec::new(),
        parameters: Vec::new(),
        functions: Vec::new(),
        tapscripts: Vec::new(),
        imports: Vec::new(),
        constants: constants.to_vec(),
        declaration: Default::default(),
        attributes: Vec::new(),
    };

    for pair in pairs {
        match pair.as_rule() {
            Rule::main => {
                let mut attributes = Vec::new();
                for inner_pair in pair.into_inner() {
                    match inner_pair.as_rule() {
                        Rule::attribute => attributes.push(parse_attribute(inner_pair)?),
                        Rule::import_stmt => {
                            if let Some(path_pair) = inner_pair.into_inner().next_back() {
                                let path = expr::parse_string_literal(path_pair.as_str())?;
                                contract.imports.push(path);
                            }
                        }
                        Rule::contract | Rule::library => {
                            contract.attributes = mem::take(&mut attributes);
                            parse_contract(&mut contract, inner_pair)?;
                        }
                        Rule::struct_definition => {
                            let span = inner_pair.as_span().into();
                            let definition = parse_struct_definition(inner_pair)
                                .map_err(|error| Error::from(error).at(span))?;
                            contract.structs.push(definition);
                        }
                        _ => {}
                    }
                }
            }
            Rule::contract | Rule::library => {
                parse_contract(&mut contract, pair)?;
            }
            _ => {}
        }
    }

    Ok(contract)
}

fn parse_attribute(pair: Pair<Rule>) -> Result<Attribute> {
    let span = pair.as_span().into();
    let mut inner = pair.into_inner();
    let name = inner.next().ok_or(ParseError::Missing {
        part: "attribute name",
    })?;
    let args = inner
        .map(|arg| {
            let span = arg.as_span().into();
            Ok(match arg.as_rule() {
                Rule::string_literal => {
                    AttributeArg::Text(expr::parse_string_literal(arg.as_str())?, span)
                }
                _ => AttributeArg::Name(arg.as_str().to_string(), span),
            })
        })
        .collect::<Result<_>>()?;
    Ok(Attribute {
        name: name.as_str().to_string(),
        name_span: name.as_span().into(),
        args,
        span,
    })
}

fn parse_struct_definition(pair: Pair<Rule>) -> Result<StructDefinition> {
    let mut inner = pair.into_inner();
    let name = inner.next().ok_or(ParseError::Missing {
        part: "struct name",
    })?;
    let span = name.as_span().into();
    let name = name.as_str().to_string();
    let fields = inner
        .map(|field| {
            let mut field = field.into_inner();
            let missing = |part| ParseError::StructFieldMissing {
                name: name.clone(),
                part,
            };
            let param_type = parse_data_type(field.next().ok_or_else(|| missing("type"))?);
            let name = field.next().ok_or_else(|| missing("name"))?;
            Ok(Parameter {
                name: name.as_str().to_string(),
                param_type,
                span: name.as_span().into(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(StructDefinition { name, fields, span })
}

fn parse_contract(contract: &mut Contract, pair: Pair<Rule>) -> Result<(), Error> {
    contract.is_library = pair.as_rule() == Rule::library;
    contract.declaration = pair.as_span().into();
    let mut inner_pairs = pair.into_inner().peekable();
    let modifier = inner_pairs
        .next_if(|p| matches!(p.as_rule(), Rule::abstract_keyword | Rule::test_keyword))
        .map(|p| p.as_rule());
    contract.is_abstract = modifier == Some(Rule::abstract_keyword);
    contract.is_test = modifier == Some(Rule::test_keyword);

    let name = inner_pairs.next().ok_or(ParseError::Missing {
        part: "contract name",
    })?;
    contract.name = name.as_str().to_string();
    contract.span = name.as_span().into();

    if !contract.is_library {
        if let Some(param_list) = inner_pairs.next() {
            contract.parameters = parse_parameters(param_list)?;
        }
    }
    while let Some(base) = inner_pairs.next_if(|p| p.as_rule() == Rule::base) {
        let mut inner = base.into_inner();
        let name = inner
            .next()
            .ok_or(ParseError::Missing { part: "base name" })?;
        contract.bases.push(Base {
            name: name.as_str().to_string(),
            span: name.as_span().into(),
            args: inner.next().map(expr::parse_constructor_args).transpose()?,
        });
    }

    let constants = inner_pairs
        .clone()
        .filter(|pair| pair.as_rule() == Rule::const_decl)
        .map(|pair| {
            let span = pair.as_span().into();
            parse_const_decl(pair).map_err(|error| Error::from(error).at(span))
        })
        .collect::<Result<Vec<_>, _>>()?;
    contract.constants.extend(constants);
    // An invalid constant is reported before the bodies that read it; the HIR takes the
    // constants unfolded, so only a copy is resolved here. In a contract that extends others, a
    // name it does not declare may be a constant it inherits, which the loader resolves.
    // ponytail: the values of the constants after the first that reads such a name are then
    // checked only after the bases; resolve each on its own if a base argument reading one needs
    // its error first.
    if let Err(error) = legacy_ast_folding::evaluate_declarations(&mut contract.clone()) {
        let unknown = match &error.kind {
            ErrorKind::Constant(ConstantError::InConstant { error, .. }) => {
                matches!(**error, ConstantError::UnknownConstant { .. })
            }
            _ => false,
        };
        if contract.bases.is_empty() || !unknown {
            return Err(error);
        }
    }

    let mut attributes = Vec::new();
    for func_pair in inner_pairs {
        match func_pair.as_rule() {
            Rule::attribute => {
                attributes.push(parse_attribute(func_pair)?);
                continue;
            }
            Rule::function => {}
            _ => continue,
        }
        let attributes = mem::take(&mut attributes);
        if tapscript::function_pair_is_tapscript(&func_pair) {
            let span = func_pair.as_span().into();
            let error = if contract.is_library {
                Some(ParseError::LibraryTapscript)
            } else if func_pair.clone().into_inner().next().map(|p| p.as_rule())
                == Some(Rule::test_keyword)
            {
                Some(ParseError::TestTapscript)
            } else if contract.is_test {
                Some(ParseError::TestContractTapscript)
            } else {
                None
            };
            if let Some(error) = error {
                return Err(Error::from(error).at(span));
            }
            let ts = tapscript::parse_named_tapscript(func_pair).map_err(|error| error.at(span))?;
            check_declaration(
                contract,
                &ts.name,
                ts.has_body,
                ts.is_override,
                ts.is_virtual,
                false,
                ts.span,
            )?;
            contract
                .tapscripts
                .push(NamedTapscript { attributes, ..ts });
        } else {
            let func = parse_function(func_pair, contract.is_library)?;
            let error = if func.is_test && contract.is_abstract {
                Some(ParseError::TestInAbstract)
            } else if contract.is_test && !func.is_test && !func.is_private {
                let name = func.name.clone();
                Some(ParseError::TestContractSpendPath { name })
            } else {
                None
            };
            if let Some(error) = error {
                return Err(Error::from(error).at(func.span));
            }
            check_declaration(
                contract,
                &func.name,
                func.has_body,
                func.is_override,
                func.is_virtual,
                func.is_static,
                func.span,
            )?;
            contract.functions.push(Function { attributes, ..func });
        }
    }
    Ok(())
}

/// Reject `virtual` outside an abstract contract, and a member without a body that is no valid
/// declaration: only an abstract contract declares one, always `virtual`, and never one that is
/// static or an override.
fn check_declaration(
    contract: &Contract,
    name: &str,
    has_body: bool,
    is_override: bool,
    is_virtual: bool,
    is_static: bool,
    span: Span,
) -> Result<(), Error> {
    let error = if is_virtual && !contract.is_abstract {
        ParseError::VirtualOutsideAbstract
    } else if has_body || contract.is_abstract && is_virtual && !is_override && !is_static {
        return Ok(());
    } else if is_override {
        ParseError::OverrideWithoutBody
    } else if !contract.is_abstract {
        ParseError::DeclarationOutsideAbstract
    } else if is_static {
        ParseError::StaticWithoutBody
    } else {
        ParseError::DeclarationNotVirtual {
            name: name.to_string(),
        }
    };
    Err(Error::from(error).at(span))
}

fn parse_const_decl(pair: Pair<Rule>) -> Result<Constant> {
    let mut inner = pair
        .into_inner()
        .filter(|p| p.as_rule() != Rule::const_keyword);
    let missing = |part| ParseError::Missing { part };
    let const_type = parse_data_type(inner.next().ok_or(missing("constant type"))?);
    let name = inner.next().ok_or(missing("constant name"))?;
    let value = expr::parse_expression(inner.next().ok_or(missing("constant value"))?)?;
    Ok(Constant {
        name: name.as_str().to_string(),
        const_type,
        value,
        span: name.as_span().into(),
    })
}

fn parse_function(pair: Pair<Rule>, is_library: bool) -> Result<Function, Error> {
    let declaration = pair.as_span().into();
    let mut inner = pair.into_inner().peekable();
    let is_test = inner
        .next_if(|p| p.as_rule() == Rule::test_keyword)
        .is_some();
    let virtual_keyword = inner.next_if(|p| p.as_rule() == Rule::virtual_keyword);
    let is_virtual = virtual_keyword.is_some();
    let override_keyword = inner.next_if(|p| p.as_rule() == Rule::override_keyword);
    let is_override = override_keyword.is_some();
    let override_list = parse_override_list(&mut inner);
    let modifier = inner.next_if(|p| p.as_rule() == Rule::function_visibility);
    let visibility = modifier.as_ref().map_or("", |p| p.as_str());
    let refused = [&virtual_keyword, &override_keyword, &modifier];
    if let Some(keyword) = refused.into_iter().flatten().next().filter(|_| is_test) {
        let modifier = keyword.as_str().to_string();
        let error = ParseError::TestModifier { modifier };
        return Err(Error::from(error).at(keyword.as_span().into()));
    }
    if is_library && visibility == "static" {
        let span = modifier.expect("static modifier").as_span().into();
        return Err(Error::from(ParseError::StaticLibraryFunction).at(span));
    }
    // A test is neither a library function nor a helper, wherever it is declared.
    let is_static = !is_test && (is_library || visibility == "static");
    let is_private = !is_test && (is_library || !visibility.is_empty());
    let is_exported = is_static && visibility != "private";
    let name = inner.next().ok_or(ParseError::Missing {
        part: "function name",
    })?;
    let span = Span {
        start: name.as_span().start(),
        end: name.as_span().end(),
    };
    let name = name.as_str().to_string();
    let parameters = parse_parameters(inner.next().ok_or(ParseError::Missing {
        part: "parameter list",
    })?)?;
    let return_type = if inner.peek().is_some_and(|p| p.as_rule() == Rule::data_type) {
        let ty = inner.next().expect("return type");
        if is_test {
            let error = ParseError::TestReturnType { name: name.clone() };
            return Err(Error::from(error).at(ty.as_span().into()));
        }
        Some(parse_data_type(ty))
    } else {
        None
    };
    let has_body = inner.peek().is_none_or(|p| p.as_rule() != Rule::no_body);
    let statements = match has_body {
        true => parse_statements(&name, inner)?,
        false => Vec::new(),
    };
    Ok(Function {
        name,
        span,
        declaration,
        parameters,
        statements,
        is_private,
        is_static,
        is_exported,
        is_test,
        return_type,
        attributes: Vec::new(),
        has_body,
        is_override,
        override_list,
        is_virtual,
        origin: None,
    })
}

/// The bases an `override(A, B)` list names, the next of `inner` when it is one.
fn parse_override_list(inner: &mut iter::Peekable<Pairs<Rule>>) -> Vec<Base> {
    let list = inner.next_if(|p| p.as_rule() == Rule::override_list);
    (list.into_iter().flat_map(Pair::into_inner))
        .map(|name| Base {
            name: name.as_str().to_string(),
            span: name.as_span().into(),
            args: None,
        })
        .collect()
}

/// A function body or block's statements, each after its own attributes.
fn parse_statements<'a>(
    function_name: &str,
    pairs: impl Iterator<Item = Pair<'a, Rule>>,
) -> Result<Vec<LocatedStatement>, Error> {
    let mut statements = Vec::new();
    let mut attributes = Vec::new();
    for pair in pairs {
        let span = pair.as_span().into();
        if pair.as_rule() == Rule::attribute {
            attributes.push(parse_attribute(pair).map_err(|e| Error::from(e).at(span))?);
            continue;
        }
        let parsed = parse_statement(function_name, pair).map_err(|e| e.at(span))?;
        // The attributes are in force over the span every statement of a pair shares.
        statements.extend(parsed.into_iter().map(|statement| LocatedStatement {
            attributes: mem::take(&mut attributes),
            ..statement
        }));
    }
    Ok(statements)
}

fn parse_statement(function_name: &str, pair: Pair<Rule>) -> Result<Vec<LocatedStatement>, Error> {
    let mut span: Span = pair.as_span().into();
    let mut names = Vec::new();
    let mut branches: Vec<Span> = Vec::new();
    let mut message = None;
    let missing = |part| ParseError::MissingInStatement { part };
    let invalid = |what| ParseError::InvalidInStatement { what };
    let statement = match pair.as_rule() {
        Rule::require_stmt => {
            let mut inner = pair.into_inner();
            let expr = match inner.next() {
                Some(expr) => expr,
                None => {
                    let function = function_name.to_string();
                    return Err(ParseError::RequireWithoutCondition { function }.into());
                }
            };
            let condition = expr::parse_expression(expr)?;

            if let Some(text) = inner.next() {
                message = Some(expr::parse_string_literal(text.as_str())?);
            }

            Statement::Require(condition)
        }
        Rule::let_binding => {
            let mut inner = pair.into_inner();
            let name = inner
                .next()
                .ok_or(missing("variable name in let binding"))?;
            names.push(name.as_span().into());
            let name = name.as_str().to_string();
            let value_pair = inner.next().ok_or(missing("value in let binding"))?;
            let value = expr::parse_expression(value_pair)?;

            Statement::LetBinding {
                name,
                declared_type: None,
                value,
            }
        }
        Rule::var_assign => {
            let mut inner = pair.into_inner();
            let target = inner.next().ok_or(missing("assignment target"))?;
            let (target, target_names) = parse_assignment_target(target)?;
            names = target_names;
            let value_pair = inner.next().ok_or(missing("value in assignment"))?;
            let value = expr::parse_expression(value_pair)?;

            Statement::VarAssign { target, value }
        }
        Rule::if_stmt => {
            let mut inner = pair.into_inner();
            let condition_pair = inner.next().ok_or(missing("condition in if statement"))?;
            let condition = expr::parse_expression(condition_pair)?;

            let then_block = inner.next().ok_or(missing("then block in if statement"))?;
            branches.push(then_block.as_span().into());
            let then_body = parse_block(function_name, then_block)?;

            let else_body =
                if let Some(else_block) = inner.find(|p| p.as_rule() != Rule::else_keyword) {
                    branches.push(else_block.as_span().into());
                    Some(match else_block.as_rule() {
                        Rule::if_stmt => parse_statements(function_name, iter::once(else_block))?,
                        _ => parse_block(function_name, else_block)?,
                    })
                } else {
                    // The pair also takes the whitespace and comments before where an `else` would be.
                    span.end = branches[0].end;
                    None
                };

            Statement::IfElse {
                condition,
                then_body,
                else_body,
            }
        }
        Rule::for_stmt => {
            let loop_statement = pair.into_inner().next().ok_or(missing("for loop"))?;
            let loop_rule = loop_statement.as_rule();
            let mut inner = loop_statement.into_inner();
            match loop_rule {
                Rule::for_in_stmt => {
                    let index_var = inner.next().ok_or(missing("index variable in for loop"))?;
                    let value_var = inner.next().ok_or(missing("value variable in for loop"))?;
                    names.extend([index_var.as_span(), value_var.as_span()].map(Span::from));
                    let (index_var, value_var) = (
                        index_var.as_str().to_string(),
                        value_var.as_str().to_string(),
                    );
                    let iterable = expr::parse_expression(
                        inner.next().ok_or(missing("iterable in for loop"))?,
                    )?;
                    let body = inner.next().ok_or(missing("body in for loop"))?;
                    let body = parse_block(function_name, body)?;
                    Statement::ForIn {
                        index_var,
                        value_var,
                        iterable,
                        body,
                    }
                }
                Rule::for_count_stmt => {
                    let count =
                        expr::parse_expression(inner.next().ok_or(missing("count in for loop"))?)?;
                    let body = inner.next().ok_or(missing("body in for loop"))?;
                    let body = parse_block(function_name, body)?;
                    Statement::ForCount { count, body }
                }
                Rule::for_range_stmt => {
                    let [index_var, range, body] = <[_; 3]>::try_from(inner.collect::<Vec<_>>())
                        .map_err(|_| ParseError::RangeLoopVariables)?;
                    if range.as_rule() != Rule::loop_range {
                        return Err(ParseError::RangeLoopNotRange.into());
                    }
                    names.push(index_var.as_span().into());
                    let mut bounds = range.into_inner();
                    let (Some(start), Some(end)) = (bounds.next(), bounds.next()) else {
                        return Err(invalid("loop range").into());
                    };
                    Statement::ForRange {
                        index_var: index_var.as_str().to_string(),
                        start: Box::new(expr::parse_expression(start)?),
                        end: Box::new(expr::parse_expression(end)?),
                        body: parse_block(function_name, body)?,
                    }
                }
                _ => return Err(invalid("for loop").into()),
            }
        }
        Rule::function_call_stmt => {
            let mut inner = pair.into_inner();
            let mut name = Vec::new();
            let mut names = Vec::new();
            let args = loop {
                let part = inner.next().ok_or(ParseError::Missing {
                    part: "call arguments",
                })?;
                if part.as_rule() == Rule::call_args {
                    break part;
                }
                name.push(part.as_str());
                names.push(part.as_span().into());
            };
            let name = name.join(".");
            if name == "this.tunnel" || builtins::find(&name).is_some() {
                return Err(ParseError::CallStatement { name }.into());
            }
            let call = Span {
                start: span.start,
                end: args.as_span().end(),
            };
            let args: Vec<_> = args.into_inner().collect();
            if name == "requireRenewal" {
                let require = |condition| LocatedStatement {
                    span,
                    names: Vec::new(),
                    branches: Vec::new(),
                    message: None,
                    statement: Statement::Require(condition),
                    attributes: Vec::new(),
                };
                return Ok(introspection::parse_renewal(&args, call)?
                    .map(require)
                    .into());
            }
            Statement::Call(expr::parse_call(name, args, call)?.named(names))
        }
        Rule::return_stmt => {
            let value = pair
                .into_inner()
                .nth(1)
                .map(expr::parse_expression)
                .transpose()?;
            Statement::Return(value)
        }
        Rule::variable_declaration => {
            let mut inner = pair.into_inner();
            let declared_type = parse_data_type(inner.next().ok_or(missing("variable type"))?);
            let name = inner.next().ok_or(missing("variable name"))?;
            names.push(name.as_span().into());
            let name = name.as_str().to_string();
            match inner.next() {
                Some(value) => Statement::LetBinding {
                    name,
                    declared_type: Some(declared_type),
                    value: expr::parse_expression(value)?,
                },
                None => Statement::Declaration {
                    name,
                    declared_type,
                },
            }
        }
        _ => return Ok(Vec::new()),
    };
    Ok(vec![LocatedStatement {
        span,
        names,
        branches,
        message,
        statement,
        attributes: Vec::new(),
    }])
}

/// The target, and the spans of the identifiers in a binding or array target's path.
fn parse_assignment_target(pair: Pair<Rule>) -> Result<(AssignmentTarget, Vec<Span>)> {
    Ok(match expr::parse_property_access(pair)? {
        Expression {
            kind: ExprKind::Name(path),
            name_spans: names,
            ..
        } => (AssignmentTarget::Binding(path), names.to_vec()),
        Expression {
            kind: ExprKind::ArrayIndex { array, index },
            name_spans: names,
            ..
        } => (
            AssignmentTarget::ArrayIndex { array, index },
            names.to_vec(),
        ),
        value => (AssignmentTarget::Access(Box::new(value)), Vec::new()),
    })
}

fn parse_block(function_name: &str, pair: Pair<Rule>) -> Result<Vec<LocatedStatement>, Error> {
    parse_statements(function_name, pair.into_inner())
}

pub(crate) fn parse_data_type(type_pair: Pair<Rule>) -> TypeName {
    let text = type_pair.as_str().trim().to_string();
    let mut inner = type_pair.into_inner();
    let Some(base) = inner.next() else {
        return TypeName::Named(text);
    };
    // `T[a][b]` holds `a` elements of `T[b]`, so the last size is the innermost.
    inner.rfold(
        TypeName::Named(base.as_str().to_string()),
        |element, size| TypeName::Array(Box::new(element), ArraySize::parse(size.as_str())),
    )
}

pub(crate) fn parse_parameters(params: Pair<Rule>) -> Result<Vec<Parameter>> {
    let mut parameters = Vec::new();
    for param_pair in params.into_inner() {
        if param_pair.as_rule() == Rule::parameter {
            let mut param_inner = param_pair.into_inner();
            let param_type = match param_inner.next() {
                Some(type_pair) => parse_data_type(type_pair),
                None => return Err(ParseError::ParameterMissingType),
            };
            let Some(name) = param_inner.next() else {
                return Err(ParseError::Missing {
                    part: "parameter name after data type",
                });
            };
            parameters.push(Parameter {
                name: name.as_str().to_string(),
                param_type,
                span: name.as_span().into(),
            });
        }
    }
    Ok(parameters)
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use super::{parse, ParseError};
    use crate::diagnostics::Span;
    use crate::front::syntax::ast;
    use crate::front::syntax::ast::{
        AssignmentTarget, Attribute, AttributeArg, ExprKind, Expression, Function, Statement,
    };
    use crate::front::{Error, ErrorKind};
    use crate::language::builtins::BuiltinId;
    use crate::language::operators::UnaryOperator;
    use crate::language::properties::TxProperty;

    #[test]
    fn require_renewal_errors_are_typed() {
        let error = |statement: &str| {
            let source = format!(
                "contract C() {{ const int ZERO = 0; function spend() {{ {statement} }} }}"
            );
            match parse(&source).expect_err(statement).kind {
                ErrorKind::Parse(error) => error,
                other => panic!("{statement}: {other:?}"),
            }
        };
        for statement in [
            "requireRenewal(1, 2);",
            "requireRenewal([], 1);",
            "requireRenewal(1, [], []);",
        ] {
            assert!(
                matches!(error(statement), ParseError::WrongReservedArguments { name, .. } if name == "requireRenewal"),
                "{statement}"
            );
        }
        for statement in ["require(requireRenewal());", "let x = requireRenewal();"] {
            assert!(
                matches!(error(statement), ParseError::StatementOnlyCall { name } if name == "requireRenewal"),
                "{statement}"
            );
        }
        assert_eq!(
            error("require(this.tunnel([]));"),
            ParseError::MisplacedEmptyList
        );
    }

    #[test]
    fn transaction_member_forms_parse_by_rule() {
        let value = |expression: &str| {
            let source = format!("contract C() {{ function spend(bytes32 t, int g) {{ let v = {expression}; require(v == v); }} }}");
            match parse(&source)
                .map(|contract| contract.functions[0].statements[0].statement.clone())
            {
                Ok(Statement::LetBinding { value, .. }) => Ok(value.kind),
                Ok(other) => panic!("{other:?}"),
                Err(error) => Err(error),
            }
        };
        assert!(matches!(
            value("tx.input.current.value"),
            Ok(ExprKind::InputIntrospection { .. })
        ));
        assert!(matches!(
            value("tx.assetGroups.has({ txid: t, gidx: g })"),
            Ok(ExprKind::GroupHas { .. })
        ));
        assert!(matches!(
            value("tx.assetGroups.length"),
            Ok(ExprKind::AssetGroupsLength)
        ));
        assert!(matches!(
            value("tx.assetGroups[g].delta"),
            Ok(ExprKind::GroupProperty { .. })
        ));
        assert!(
            matches!(value("tx.assetGroups"), Ok(ExprKind::Name(path)) if path.key() == "tx.assetGroups")
        );
        assert!(matches!(
            value("tx.version"),
            Ok(ExprKind::TxIntrospection { .. })
        ));
        for misuse in [
            "tx.input.current",
            "tx.input.current.weight",
            "tx.input. /* c */ current",
        ] {
            let error = value(misuse).unwrap_err();
            assert!(
                matches!(
                    error.kind,
                    ErrorKind::Parse(ParseError::CurrentInputMemberRequired { .. })
                ),
                "{misuse}: {error}"
            );
        }
    }

    #[test]
    fn member_chains_resolve_after_parsing() {
        let value = |expression: &str| -> Result<ExprKind, Error> {
            let source = format!(
                "contract C() {{ function spend(AssetGroup g) {{ let v = {expression}; }} }}"
            );
            let statement = parse(&source)?.functions[0].statements[0].statement.clone();
            let Statement::LetBinding { value, .. } = statement else {
                panic!("{statement:?}");
            };
            let start = source.find(expression).unwrap();
            assert_eq!(
                (value.span.start, value.span.end),
                (start, start + expression.len())
            );
            Ok(value.kind)
        };
        assert!(matches!(
            value("g.controlIs(id)"),
            Ok(ExprKind::GroupControlIs { .. })
        ));
        assert!(matches!(
            value("g . controlIs(id)"),
            Ok(ExprKind::GroupControlIs { .. })
        ));
        assert!(matches!(
            value("tx.packet(1)"),
            Ok(ExprKind::PacketInspect {
                presence_only: false,
                ..
            })
        ));
        assert!(matches!(
            value("tx.inputs[0].packet.has(1)"),
            Ok(ExprKind::InputPacketInspect {
                presence_only: true,
                ..
            })
        ));
        assert!(matches!(
            value("tx . outputs [ i ] . assets . lookup ( id , )"),
            Ok(ExprKind::AssetLookup { .. })
        ));
        assert!(matches!(
            value("tx.inputs[0].assets[1]"),
            Ok(ExprKind::AssetAt { property: None, .. })
        ));
        assert!(matches!(
            value("tx.inputs[0].assets[1].amount"),
            Ok(ExprKind::AssetAt {
                property: Some(_),
                ..
            })
        ));
        assert!(matches!(
            value("tx.assetGroups.lookup(id).inputs[0].amount"),
            Ok(ExprKind::GroupIOAccess {
                property: Some(_),
                ..
            })
        ));
        for (count, property) in [
            ("inputs", TxProperty::NumInputs),
            ("outputs", TxProperty::NumOutputs),
        ] {
            assert!(matches!(
                value(&format!("tx.{count}.length")),
                Ok(ExprKind::TxIntrospection { property: p }) if p == property
            ));
        }
        assert!(matches!(
            value("this.tunnel(0, {script: true, value: true, assets: true}, [])"),
            Ok(ExprKind::Tunnel { exceptions, .. }) if exceptions.is_empty()
        ));
        let error = value("this.tunnel(0, ({script: true, value: true, assets: true}))");
        assert!(matches!(
            error.unwrap_err().kind,
            ErrorKind::Parse(ParseError::WrongReservedArguments { name, .. }) if name == "this.tunnel"
        ));
        assert!(matches!(value("bytes32(x)"), Ok(ExprKind::Cast { .. })));
        assert!(matches!(value("int(0x0100)"), Ok(ExprKind::Literal(value)) if value == "256"));
        assert!(matches!(
            value("tx.inputs[0].script.program"),
            Ok(ExprKind::FieldAccess { value, .. }) if matches!(value.kind, ExprKind::InputIntrospection { .. })
        ));
        assert!(matches!(value("this.expiry"), Ok(ExprKind::This(_))));
        assert!(
            matches!(value("xs.length"), Ok(ExprKind::Name(path)) if path.key() == "xs.length")
        );
        assert!(matches!(value("Lib . f(x)"), Ok(ExprKind::Call { name, .. }) if name == "Lib.f"));
        assert!(
            matches!(value("Lib.length(x)"), Ok(ExprKind::Call { name, .. }) if name == "Lib.length")
        );
        for (chain, path) in [
            ("tx.inputs[0].valueX", "tx.inputs[0].valueX"),
            (
                "tx.assetGroups[0].inputs[0].amountX",
                "tx.assetGroups[0].inputs[0].amountX",
            ),
        ] {
            assert!(
                matches!(value(chain), Ok(ExprKind::Name(p)) if p.key() == path),
                "{chain}"
            );
        }
        for (call, method, count) in [
            (r#"tx.packet("a b", "//x")"#, "packet", 2),
            ("tx.packet.has()", "has", 0),
            ("tx.inputs[0].packet(1, 2)", "packet", 2),
            ("tx.inputs[0].packet.has()", "has", 0),
            (r#"tx.proof.field("a", "b")"#, "field", 2),
            ("tx.proof.has()", "has", 0),
            ("tx.outputs[0].assets.lookup(t, g)", "lookup", 2),
            ("tx.inputs[0].assets.has()", "has", 0),
            ("tx.outputs[0].assets.tryLookup(t, g)", "tryLookup", 2),
            ("tx.assetGroups.has()", "has", 0),
            ("tx.assetGroups.lookup(t, g).delta", "lookup", 2),
            ("tx.assetGroups[0].controlIs()", "controlIs", 0),
        ] {
            assert!(
                matches!(
                    value(call).unwrap_err().kind,
                    ErrorKind::Parse(ParseError::WrongArgumentCount { name, got, .. })
                        if name == method && got == count
                ),
                "{call}"
            );
        }
        for call in ["a.b.c(x)", "f(x).controlIs(id)", "(Lib).f(x)"] {
            assert!(
                matches!(
                    value(call).unwrap_err().kind,
                    ErrorKind::Parse(ParseError::UncallableSuffix { .. })
                ),
                "{call}"
            );
        }
        for (call, name) in [
            ("g.controlIs(id)", "g.controlIs"),
            ("Lib . check(x)", "Lib.check"),
        ] {
            let source = format!("contract C() {{ function spend(AssetGroup g) {{ {call}; }} }}");
            let statement = &parse(&source).unwrap().functions[0].statements[0].statement;
            assert!(
                matches!(statement, Statement::Call(value) if matches!(&value.kind, ExprKind::Call { name: n, .. } if n == name)),
                "{call}"
            );
        }
    }

    #[test]
    fn nested_operands_parse_in_linear_time() {
        // Each operand has one parse, so a failure deep inside one is never retried by another.
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let nested = [
                "Lib.f(",
                "size(tx.packet(",
                "this.tunnel(",
                "bytes(",
                "g.controlIs(",
                "(Lib.f(",
            ]
            .map(|open| format!("{}0", open.repeat(24)));
            let closed = format!("{}0{}", "tx.inputs[".repeat(24), "].value".repeat(24));
            for operand in nested.iter().chain([&closed]) {
                let source =
                    format!("contract C() {{ function spend() {{ require({operand} > 0); }} }}");
                let _ = parse(&source);
            }
            sender.send(()).unwrap();
        });
        let parsed = receiver.recv_timeout(Duration::from_secs(10));
        assert!(
            parsed.is_ok(),
            "deeply nested operands did not parse in time"
        );
    }

    #[test]
    fn typed_struct_literals_nest_and_leave_loop_bodies_alone() {
        let source = "contract C() { function spend(int a) {
            let p = Outer { inner: Inner { x: a }, id: { txid: t, gidx: 0 } };
            for (i, x) in items { require(x > i); }
            for (i, x) in Lib.items { require(x > i); }
            for (i, x) in items { y = x; }
            for (i, x) in items {}
            require(f(AssetId { txid: t, gidx: 0 }) == AssetId { txid: t, gidx: 1 });
        } }";
        let contract = parse(source).unwrap();
        let statements = &contract.functions[0].statements;
        let Statement::LetBinding { value, .. } = &statements[0].statement else {
            panic!("{:?}", statements[0]);
        };
        assert!(source[value.span.start..value.span.end].starts_with("Outer {"));
        let ExprKind::StructLiteral {
            name: Some(outer),
            fields,
        } = &value.kind
        else {
            panic!("{value:?}");
        };
        assert_eq!(outer, "Outer");
        assert!(
            matches!(&fields[0].1.kind, ExprKind::StructLiteral { name: Some(name), .. } if name == "Inner")
        );
        assert!(matches!(
            &fields[1].1.kind,
            ExprKind::StructLiteral { name: None, .. }
        ));
        let loops = [("items", 1), ("Lib.items", 1), ("items", 1), ("items", 0)];
        for (statement, (name, length)) in statements[1..5].iter().zip(loops) {
            let Statement::ForIn { iterable, body, .. } = &statement.statement else {
                panic!("{statement:?}");
            };
            assert!(matches!(&iterable.kind, ExprKind::Name(path) if path.key() == name));
            assert_eq!(body.len(), length);
        }
        let Statement::Require(Expression {
            kind: ExprKind::BinaryOp { left, right, .. },
            ..
        }) = &statements[5].statement
        else {
            panic!("{:?}", statements[5]);
        };
        let ExprKind::Call { args, .. } = &left.kind else {
            panic!("{left:?}");
        };
        for literal in [&args[0], &**right] {
            assert!(
                matches!(&literal.kind, ExprKind::StructLiteral { name: Some(name), .. } if name == "AssetId")
            );
        }
    }

    #[test]
    fn typed_declarations_may_omit_initializers() {
        let contract = parse("contract C() { function spend() { int x; int[2] values; x = 7; values = [7, 9]; require(x == values[0]); } }").unwrap();
        let statements = &contract.functions[0].statements;
        assert!(
            matches!(&statements[0].statement, Statement::Declaration { name, declared_type } if name == "x" && declared_type.to_string() == "int")
        );
        assert!(
            matches!(&statements[1].statement, Statement::Declaration { name, declared_type } if name == "values" && declared_type.to_string() == "int[2]")
        );
        assert!(matches!(
            &statements[2].statement,
            Statement::VarAssign { .. }
        ));
        assert!(parse("contract C() { function spend() { let x; } }").is_err());
        assert!(parse("contract C() { const int X; }").is_err());
    }

    #[test]
    fn let_prefix_assignments_are_not_declarations() {
        for name in ["letter", "letValue", "let_value", "let2"] {
            let source = format!(
                "contract C() {{ function spend() {{ int {name}; {name} = 6; let alias = {name}; require(alias == 6); }} }}"
            );
            let contract = parse(&source).unwrap();
            let statements = &contract.functions[0].statements;
            assert!(matches!(
                &statements[1].statement,
                Statement::VarAssign { target: AssignmentTarget::Binding(target), .. }
                    if target.key() == name
            ));
            assert!(matches!(
                &statements[2].statement,
                Statement::LetBinding { name, declared_type: None, .. } if name == "alias"
            ));
            crate::compile(&source).unwrap();
        }
    }

    #[test]
    fn keywords_end_at_a_word_boundary() {
        // One glued keyword per source. The `if`, `for`, `tapscript` and `new` boundaries change no
        // parse: `(` or `{` follows the first three, and a glued `new` call reads as a call.
        for source in [
            "structPoint { int x; } contract C(pubkey pk) { function spend(signature s) { require(checkSig(s, pk)); } }",
            "contractC(pubkey pk) { function spend(signature s) { require(checkSig(s, pk)); } }",
            "contract C(pubkey pk) { functionspend(signature s) { require(checkSig(s, pk)); } }",
            "libraryL { function f() int { return 1; } }",
            "contract C() { private functionf() int { return 1; } function g() { require(true); } }",
            "contract C(pubkey pk, int[2] xs) { function spend(signature s) { require(checkSig(s, pk)); for (i, v) inxs { require(v > 0); } } }",
        ] {
            assert!(parse(source).is_err(), "{source}");
        }

        let source = "struct structure { int index; int inputs; }
            contract contractor(pubkey library_key, structure functional, int[2] inputs) {
                function format(signature s, int newValue) {
                    require(checkSig(s, library_key));
                    int iffy = tapscriptX(newValue);
                    iffy = iffy + functional.index;
                    for (index, input) in inputs { require(input == iffy + index); }
                    require(functional.inputs == tx.inputs.length);
                }
                private function tapscriptX(int index) int { return index; }
            }";
        let contract = parse(source).unwrap();
        assert_eq!(contract.name, "contractor");
        assert_eq!(contract.structs[0].name, "structure");
        let names = |functions: &[Function]| -> Vec<String> {
            functions.iter().map(|f| f.name.clone()).collect()
        };
        assert_eq!(names(&contract.functions), ["format", "tapscriptX"]);
        let statements = &contract.functions[0].statements;
        assert!(matches!(
            &statements[2].statement,
            Statement::VarAssign { target: AssignmentTarget::Binding(target), .. } if target.key() == "iffy"
        ));
        assert!(matches!(
            &statements[3].statement,
            Statement::ForIn { index_var, iterable, .. }
                if index_var == "index" && matches!(&iterable.kind, ExprKind::Name(path) if path.key() == "inputs")
        ));
        crate::compile(source).unwrap();

        // A word that only starts with `tapscript` is a return type.
        let contract = parse("contract C(pubkey o) { function f(signature s) tapscript{ require(checkSig(s, o)); } function g() tapscriptX { require(true); } }").unwrap();
        assert_eq!(contract.tapscripts[0].name, "f");
        let return_type = contract.functions[0].return_type.as_ref().unwrap();
        assert_eq!(return_type.base_name(), "tapscriptX");
    }

    #[test]
    fn an_if_without_else_ends_at_its_block() {
        let source = "contract C() { function spend(int n) {
            if (n > 0) { require(n > 1); }
            // next
            require(n > 2);
        } }";
        let span = parse(source).expect("parses").functions[0].statements[0].span;
        assert_eq!(
            &source[span.start..span.end],
            "if (n > 0) { require(n > 1); }"
        );
    }

    #[test]
    fn ranges_parse_only_as_the_iterable_of_a_single_variable_loop() {
        let source = "contract C() { function spend(int a) {
            for (i) in 0..N { require(a > i); }
            for (i) in a.b..c.d(e) {}
            for (i) in 0 .. Lib.N - 1 {}
            for (i, x) in items {}
            for (N) {}
        } }";
        let statements = &parse(source).unwrap().functions[0].statements;
        let text = |expression: &Expression| &source[expression.span.start..expression.span.end];
        for (statement, expected) in
            statements
                .iter()
                .zip([("0", "N", 1), ("a.b", "c.d(e)", 0), ("0", "Lib.N - 1", 0)])
        {
            let Statement::ForRange {
                index_var,
                start,
                end,
                body,
            } = &statement.statement
            else {
                panic!("{statement:?}");
            };
            assert_eq!(index_var, "i");
            assert_eq!((text(start), text(end), body.len()), expected);
        }
        assert!(matches!(statements[3].statement, Statement::ForIn { .. }));
        assert!(matches!(
            statements[4].statement,
            Statement::ForCount { .. }
        ));
        for (statement, expected) in [
            ("for (i) in items {}", "one loop variable iterates a range"),
            ("for (i, x) in 0..N {}", "a range binds one loop variable"),
            ("let r = 0..N;", "Parse error"),
            ("require(f(0..N));", "Parse error"),
            ("for (i) in (0..N) {}", "Parse error"),
            ("for (i) in 0...N {}", "Parse error"),
            ("for (i) in 0..N..M {}", "Parse error"),
            ("for (i) in 0.. {}", "Parse error"),
            ("for (i) in ..N {}", "Parse error"),
            ("for (i) 0..N {}", "Parse error"),
        ] {
            let source = format!("contract C() {{ function spend() {{ {statement} }} }}");
            let error = parse(&source).unwrap_err().to_string();
            assert!(error.contains(expected), "{statement}: {error}");
        }
    }

    #[test]
    fn expression_spans_cover_their_source_and_nest() {
        let source = "contract C(bytes a, bytes32 h, int[2] xs) { function spend(int n) {
            require(sha256(cat(a, a)) == h);
            let total = xs[n] + -n * 2;
            let mask = ~a ^ a;
            let flipped = -~n;
            let grouped = (n) + ((2));
            let prefixed = -!(n);
            let packet = tx.packet(-!(n));
            let sum = tx.assetGroups[n].sumInputs;
            let owned = tx.assetGroups.lookup(id).controlIs(AssetId { txid: h, gidx: n });
            require(total > 0);
        } }";
        let contract = parse(source).expect("parses");
        let text = |e: &Expression| &source[e.span.start..e.span.end];
        fn walk<'a>(e: &'a Expression, out: &mut Vec<&'a Expression>) {
            out.push(e);
            for child in ast::child_exprs(e) {
                assert!(
                    e.span.start <= child.span.start && child.span.end <= e.span.end,
                    "{child:?} escapes {e:?}"
                );
                walk(child, out);
            }
        }
        let mut nodes = Vec::new();
        for statement in &contract.functions[0].statements {
            match &statement.statement {
                Statement::Require(value) | Statement::LetBinding { value, .. } => {
                    walk(value, &mut nodes)
                }
                other => panic!("unexpected statement {other:?}"),
            }
        }
        let texts: Vec<&str> = nodes.iter().map(|e| text(e)).collect();
        for expected in [
            "sha256(cat(a, a))",
            "cat(a, a)",
            "h",
            "xs[n] + -n * 2",
            "xs[n]",
            "-n * 2",
            "-n",
            "~a ^ a",
            "~a",
            "-~n",
            "~n",
            "(n) + ((2))",
            "(n)",
            "((2))",
            "-!(n)",
            "!(n)",
            "tx.packet(-!(n))",
            "tx.assetGroups[n].sumInputs",
            "tx.assetGroups.lookup(id).controlIs(AssetId { txid: h, gidx: n })",
            "AssetId { txid: h, gidx: n }",
            "total",
            "0",
        ] {
            assert!(
                texts.contains(&expected),
                "no node spans {expected:?} in {texts:?}"
            );
        }
    }

    #[test]
    fn attributes_attach_to_the_node_after_them() {
        let source = r#"
@allow(unused-parameter, "kept")
contract C(pubkey k, int unused) {
    @deny(self-comparison)
    function f(signature s, int x) {
        if (x > 0) {
            @allow(self-comparison, "a")
            @warn(divide-before-multiply)
            require(x == x);
        }
        require(checkSig(s, k));
    }
    @allow(timelock-without-unit, "raw")
    function t(signature s) tapscript { require(checkSig(s, k)); }
}"#;
        let contract = parse(source).unwrap();
        fn names(attributes: &[Attribute]) -> Vec<&str> {
            attributes.iter().map(|a| a.name.as_str()).collect()
        }
        assert_eq!(names(&contract.attributes), ["allow"]);
        assert_eq!(names(&contract.functions[0].attributes), ["deny"]);
        assert_eq!(names(&contract.tapscripts[0].attributes), ["allow"]);
        let Statement::IfElse { then_body, .. } = &contract.functions[0].statements[0].statement
        else {
            panic!("expected if");
        };
        assert_eq!(names(&then_body[0].attributes), ["allow", "warn"]);
        assert!(matches!(
            &then_body[0].attributes[0].args[..],
            [AttributeArg::Name(lint, _), AttributeArg::Text(reason, _)]
                if lint == "self-comparison" && reason == "a"
        ));
        assert!(contract.functions[0].statements[1].attributes.is_empty());
        for span in [
            then_body[0].span,
            contract.functions[0].declaration,
            contract.declaration,
        ] {
            assert!(!source[span.start..span.end].starts_with('@'));
        }
    }

    #[test]
    fn parses_version_pragmas_without_enforcing_compatibility() {
        for version in [
            "0.1.0",
            "=0.1.0",
            "^0.1.0",
            "~0.1.0",
            ">=0.1.0 <0.2.0",
            ">0.0.0 <=0.1.0",
            "^0.1.0 || >=1.0.0 <2.0.0",
            "99.0.0",
            "^ // constraint\n 0.1.0",
        ] {
            let source = format!("// header\npragma arkade {version}; contract C() {{}}");
            assert_eq!(parse(&source).unwrap().name, "C", "{version}");
        }
    }

    #[test]
    fn rejects_malformed_or_misplaced_pragmas() {
        for header in [
            "pragma arkade;",
            "pragma other ^0.1.0;",
            "pragmaarkade ^0.1.0;",
            "pragma arkade0.1.0;",
            "pragma arkade ^0.1;",
            "pragma arkade 0.1.*;",
            "pragma arkade 0.1.0-beta;",
            "pragma arkade 0.1.0+build;",
            "pragma arkade ^0.1.0",
            "pragma arkade ^01.1.0;",
            "pragma arkade ^0.01.0;",
            "pragma arkade ^0.1.00;",
            "pragma arkade 0.1.00.2.0;",
            "pragma arkade 0.1.0.0;",
            "pragma arkade 0 .1.0;",
            "pragma arkade =>0.1.0;",
            "pragma arkade ^0.1.0 ||;",
            "pragma arkade ^0.1.0; pragma arkade ^0.1.0;",
            "import \"a.ark\"; pragma arkade ^0.1.0;",
            "struct S { int value; } pragma arkade ^0.1.0;",
        ] {
            assert!(
                parse(&format!("{header} contract C() {{}}")).is_err(),
                "{header}"
            );
        }
        assert!(parse("contract C() { pragma arkade ^0.1.0; }").is_err());
        assert!(parse("contract C() {} pragma arkade ^0.1.0;").is_err());
    }

    #[test]
    fn checks_version_pragmas_against_the_compiler_version() {
        let check = |constraint: &str, version: &str| {
            let source = format!("pragma arkade {constraint}; contract C() {{}}");
            super::check_pragma(&source, version)
        };
        for (constraint, version, accepted) in [
            ("1.2.3", "1.2.3", true),
            ("1.2.3", "1.2.4", false),
            ("=1.2.3", "1.2.3", true),
            ("=1.2.3", "1.2.2", false),
            (">1.2.3", "1.2.4", true),
            (">1.2.3", "1.2.3", false),
            (">=1.2.3", "1.2.3", true),
            (">=1.2.3", "1.2.2", false),
            ("<1.2.3", "1.2.2", true),
            ("<1.2.3", "1.2.3", false),
            ("<=1.2.3", "1.2.3", true),
            ("<=1.2.3", "1.2.4", false),
            ("^1.2.3", "1.9.0", true),
            ("^1.2.3", "2.0.0", false),
            ("^1.2.3", "1.2.2", false),
            ("^0.1.2", "0.1.9", true),
            ("^0.1.2", "0.2.0", false),
            ("^0.1.2", "0.1.1", false),
            ("^0.0.3", "0.0.3", true),
            ("^0.0.3", "0.0.4", false),
            ("~1.2.3", "1.2.9", true),
            ("~1.2.3", "1.3.0", false),
            ("~1.2.3", "1.2.2", false),
            ("~0.0.3", "0.0.9", true),
            (">=0.1.0 <0.2.0", "0.1.5", true),
            (">=0.1.0 <0.2.0", "0.2.0", false),
            ("^0.1.0 || ^1.0.0", "0.1.3", true),
            ("^0.1.0 || ^1.0.0", "1.4.0", true),
            ("^0.1.0 || ^1.0.0", "0.2.0", false),
            ("^0.1.0", "0.1.0-rc.1", true),
            (">0.1.0", "0.1.0-rc.1", false),
            ("^ // constraint\n 1.2.3", "1.3.0", true),
            ("<99999999999999999999.0.0", "0.1.0", true),
        ] {
            assert_eq!(
                check(constraint, version).is_ok(),
                accepted,
                "{constraint} with {version}"
            );
        }
        let error = check("^1.0.0 || >=2.0.0 // range\n <3.0.0", "0.1.0-rc.1").unwrap_err();
        assert_eq!(
            error.to_string(),
            "pragma requires arkade ^1.0.0 || >=2.0.0 <3.0.0, but this compiler is version 0.1.0-rc.1"
        );
    }

    #[test]
    fn parses_constant_array_sizes_without_changing_index_expressions() {
        let contract = parse(
            "struct State { int[N] values; } contract C(pubkey[C.N] keys) { const int N = 2; function spend(int[N] values) { int[N] local = [1, 2]; local[N - 1] = values[0]; require(true); } }",
        ).unwrap();
        assert_eq!(
            contract.structs[0].fields[0].param_type.to_string(),
            "int[N]"
        );
        assert_eq!(contract.parameters[0].param_type.to_string(), "pubkey[C.N]");
        assert_eq!(
            contract.functions[0].parameters[0].param_type.to_string(),
            "int[N]"
        );
        assert!(
            matches!(&contract.functions[0].statements[0].statement, Statement::LetBinding { declared_type: Some(ty), .. } if ty.to_string() == "int[N]")
        );
        assert!(
            matches!(&contract.functions[0].statements[1].statement, Statement::VarAssign { target: AssignmentTarget::ArrayIndex { index, .. }, .. } if matches!(&index.kind, ExprKind::BinaryOp { op, .. } if op.symbol() == "-"))
        );
        for size in ["", "0", "-1", "1 2", "N + 1"] {
            assert!(
                parse(&format!("contract C(int[{size}] values) {{}}")).is_err(),
                "{size}"
            );
        }
    }

    #[test]
    fn nested_array_types_list_sizes_outermost_first() {
        use crate::language::types::{ArraySize, TypeName};
        let array =
            |element, size: &str| TypeName::Array(Box::new(element), ArraySize::parse(size));
        let int = || TypeName::Named("int".into());
        let contract = parse(
            "struct Grid { int[2][N] cells; } contract C(pubkey[4][2][3] keys) { function spend(int [N] [M] grid) { int[2][3] local = [[1, 2, 3], [4, 5, 6]]; require(true); } }",
        )
        .unwrap();
        assert_eq!(
            contract.structs[0].fields[0].param_type,
            array(array(int(), "N"), "2")
        );
        let keys = &contract.parameters[0].param_type;
        let pubkey = TypeName::Named("pubkey".into());
        assert_eq!(*keys, array(array(array(pubkey, "3"), "2"), "4"));
        assert_eq!(keys.to_string(), "pubkey[4][2][3]");
        assert_eq!(
            contract.functions[0].parameters[0].param_type,
            array(array(int(), "M"), "N")
        );
        assert!(
            matches!(&contract.functions[0].statements[0].statement, Statement::LetBinding { declared_type: Some(ty), .. } if *ty == array(array(int(), "3"), "2"))
        );
        for sizes in ["[2][]", "[][2]", "[2][0]", "[2]x[3]"] {
            assert!(
                parse(&format!("contract C(int{sizes} values) {{}}")).is_err(),
                "{sizes}"
            );
        }
    }

    #[test]
    fn parses_bytes_literals_before_decimal_and_preserves_utf8() {
        let contract = parse(
            r#"contract C() { function spend() {
            bytes x = 0xDEADbeef;
            bytes y = "ž\n";
            require("hello" == 0x68656c6c6f);
        } }"#,
        )
        .unwrap();
        let statements = &contract.functions[0].statements;
        assert!(
            matches!(&statements[0].statement, Statement::LetBinding { value: Expression { kind: ExprKind::Literal(value), .. }, .. } if value == "0xdeadbeef")
        );
        assert!(
            matches!(&statements[1].statement, Statement::LetBinding { value: Expression { kind: ExprKind::Literal(value), .. }, .. } if value == "0xc5be0a")
        );
        assert!(
            matches!(&statements[2].statement, Statement::Require(Expression { kind: ExprKind::BinaryOp { left, right, .. }, .. })
                if matches!((&left.kind, &right.kind), (ExprKind::Literal(left), ExprKind::Literal(right)) if left == "0x68656c6c6f" && left == right))
        );
    }

    #[test]
    fn distinguishes_property_access_from_qualified_calls() {
        let contract = parse(
            "contract C() { function spend() { let field = x.field; let call = Helper.value(); } }",
        )
        .unwrap();
        let statements = &contract.functions[0].statements;
        assert!(
            matches!(&statements[0].statement, Statement::LetBinding { value: Expression { kind: ExprKind::Name(path), .. }, .. } if path.key() == "x.field")
        );
        assert!(
            matches!(&statements[1].statement, Statement::LetBinding { value: Expression { kind: ExprKind::Call { name, args, .. }, .. }, .. } if name == "Helper.value" && args.is_empty())
        );
    }

    #[test]
    fn parses_private_visibility_return_types_and_call_arguments() {
        use crate::front::syntax::ast::{ExprKind, Expression};
        let contract = parse(
            r#"contract C() {
            function spend(int amount) { check(amount + 1 * 2); }
            private function check(int value) { let returnValue = value; return; }
            private function sufficient(int value) bool { return value >= 1; }
            function other() { require(true); }
        }"#,
        )
        .unwrap();
        assert!(!contract.functions[0].is_private);
        assert!(contract.functions[1].is_private);
        assert_eq!(contract.functions[2].return_type, Some("bool".into()));
        assert!(!contract.functions[3].is_private);
        assert!(
            matches!(&contract.functions[0].statements[0].statement, Statement::Call(Expression { kind: ExprKind::Call { name, args, .. }, .. }) if name == "check" && matches!(&args[0].kind, ExprKind::BinaryOp { op, .. } if op.symbol() == "+"))
        );
        assert!(matches!(
            &contract.functions[1].statements[1].statement,
            Statement::Return(None)
        ));
        assert!(matches!(
            &contract.functions[2].statements[0].statement,
            Statement::Return(Some(_))
        ));
    }

    #[test]
    fn parses_logical_precedence_and_grouping() {
        let contract = parse("contract C() { function spend() { let value = !a == b || c && d && e; require((a || b) && !(c < d)); } }").unwrap();
        let Statement::LetBinding {
            value:
                Expression {
                    kind: ExprKind::BinaryOp { left, op, right },
                    ..
                },
            ..
        } = &contract.functions[0].statements[0].statement
        else {
            panic!("expected logical expression");
        };
        assert_eq!(op.symbol(), "||");
        assert!(matches!(&left.kind, ExprKind::BinaryOp { left, op, .. }
            if op.symbol() == "==" && matches!(&left.kind, ExprKind::Unary { op: UnaryOperator::Not, .. })));
        assert!(matches!(&right.kind, ExprKind::BinaryOp { left, op, .. }
            if op.symbol() == "&&" && matches!(&left.kind, ExprKind::BinaryOp { op, .. } if op.symbol() == "&&")));
        assert!(matches!(&contract.functions[0].statements[1].statement,
            Statement::Require(Expression { kind: ExprKind::BinaryOp { left, op, right }, .. })
            if op.symbol() == "&&"
                && matches!(&left.kind, ExprKind::BinaryOp { op, .. } if op.symbol() == "||")
                && matches!(&right.kind, ExprKind::Unary { op: UnaryOperator::Not, value }
                    if matches!(&value.kind, ExprKind::BinaryOp { op, .. } if op.symbol() == "<"))));
    }

    #[test]
    fn parses_unary_prefix_order_and_boolean_boundaries() {
        let contract = parse("contract Unary() { function spend() { let result = -!true != false; let truth = !trueValue; } }").unwrap();
        let Statement::LetBinding {
            value:
                Expression {
                    kind: ExprKind::BinaryOp { left, op, right },
                    ..
                },
            ..
        } = &contract.functions[0].statements[0].statement
        else {
            panic!("comparison must be the outer expression");
        };
        assert_eq!(op.symbol(), "!=");
        let ExprKind::Unary {
            op: UnaryOperator::Neg,
            value,
        } = &left.kind
        else {
            panic!("minus must be the outer prefix");
        };
        let ExprKind::Unary {
            op: UnaryOperator::Not,
            value,
        } = &value.kind
        else {
            panic!("not must be the inner prefix");
        };
        assert!(matches!(&value.kind, ExprKind::Literal(value) if value == "true"));
        assert!(matches!(&right.kind, ExprKind::Literal(value) if value == "false"));
        assert!(
            matches!(&contract.functions[0].statements[1].statement, Statement::LetBinding { value: Expression { kind: ExprKind::Unary { op: UnaryOperator::Not, value }, .. }, .. } if matches!(&value.kind, ExprKind::Name(path) if path.key() == "trueValue"))
        );
    }

    #[test]
    fn parses_operand_paths_as_structured_accesses() {
        let contract = parse(
            r#"
contract C() {
    function spend(signature sig) {
        require(checkSig(sig, signers[i + 1].keys[0]));
        let part = substr(rows[0].data, p.offset, 1);
    }
}
"#,
        )
        .unwrap();
        let statements = &contract.functions[0].statements;
        assert!(matches!(
            &statements[0].statement,
            Statement::Require(Expression { kind: ExprKind::Builtin { builtin, args }, .. })
                if builtin.id == BuiltinId::CheckSig && matches!(&args[1].kind, ExprKind::IndexAccess { .. })
                    && args[1].source_text() == "signers[i + 1].keys[0]"
        ));
        assert!(matches!(
            &statements[1].statement,
            Statement::LetBinding { value: Expression { kind: ExprKind::Builtin { builtin, args }, .. }, .. }
                if builtin.id == BuiltinId::Substr
                    && matches!(&args[0].kind, ExprKind::FieldAccess { field, .. } if field == "data")
                    && matches!(&args[1].kind, ExprKind::Name(path) if path.key() == "p.offset")
        ));
    }

    #[test]
    fn parses_field_and_index_suffixes_on_computed_values() {
        let source = "contract C() { function spend(int i) {
            require(make(i).points[i].x == tx.outputs[0].script.version);
            require((p).x == 1);
        } }";
        let contract = parse(source).unwrap();
        let statements = &contract.functions[0].statements;
        let Statement::Require(Expression {
            kind: ExprKind::BinaryOp { left, right, .. },
            ..
        }) = &statements[0].statement
        else {
            panic!("{:?}", statements[0].statement);
        };
        let span = left.span;
        assert_eq!(&source[span.start..span.end], "make(i).points[i].x");
        let ExprKind::FieldAccess { value: element, .. } = &left.kind else {
            panic!("{left:?}");
        };
        let ExprKind::IndexAccess { value: points, .. } = &element.kind else {
            panic!("{element:?}");
        };
        let ExprKind::FieldAccess { value: call, .. } = &points.kind else {
            panic!("{points:?}");
        };
        assert!(matches!(&call.kind, ExprKind::Call { name, .. } if name == "make"));
        let ExprKind::FieldAccess { value: script, .. } = &right.kind else {
            panic!("{right:?}");
        };
        assert!(matches!(&script.kind, ExprKind::OutputIntrospection { .. }));
        // A parenthesized binding, `(p).x`, still parses as the plain path `p.x`.
        assert!(matches!(
            &statements[1].statement,
            Statement::Require(Expression { kind: ExprKind::BinaryOp { left, .. }, .. })
                if matches!(&left.kind, ExprKind::Name(path) if path.key() == "p.x")
        ));
    }

    #[test]
    fn parses_structured_assignment_targets() {
        let contract = parse(
            r#"
struct State {
    bool enabled;
    int[3] values;
}

contract Demo() {
    function spend(State state, int index) {
        state.enabled = true;
        state.values[index + 1] = 9;
        index = 0;
        require(true);
    }
}
"#,
        )
        .expect("contract should parse");

        let statements = &contract.functions[0].statements;
        assert!(matches!(
            &statements[0].statement,
            Statement::VarAssign {
                target: AssignmentTarget::Binding(name),
                ..
            } if name.key() == "state.enabled"
        ));
        assert!(matches!(
            &statements[1].statement,
            Statement::VarAssign {
                target: AssignmentTarget::ArrayIndex { array, index },
                ..
            } if array.key() == "state.values"
                && matches!(&index.kind, ExprKind::BinaryOp { op, .. } if op.symbol() == "+")
        ));
        assert!(matches!(
            &statements[2].statement,
            Statement::VarAssign {
                target: AssignmentTarget::Binding(name),
                ..
            } if name.key() == "index"
        ));
    }

    #[test]
    fn retains_declared_local_types_and_multisig_signatures() {
        let contract = parse(
            r#"
contract Demo(pubkey first, pubkey second) {
    function spend(signature firstSig, signature secondSig) {
        let inferred = 1;
        int explicit = inferred + 1;
        require(checkMultisig([first, second], [firstSig, secondSig]));
    }
}
"#,
        )
        .expect("contract should parse");

        let statements = &contract.functions[0].statements;
        assert!(matches!(
            &statements[0].statement,
            Statement::LetBinding {
                name,
                declared_type: None,
                ..
            } if name == "inferred"
        ));
        assert!(matches!(
            &statements[1].statement,
            Statement::LetBinding {
                name,
                declared_type: Some(declared_type),
                ..
            } if name == "explicit" && declared_type.to_string() == "int"
        ));
        assert!(matches!(
            &statements[2].statement,
            Statement::Require(Expression { kind: ExprKind::Builtin { builtin, args }, .. })
                if builtin.id == BuiltinId::CheckMultisig && args.len() == 2
                    && matches!(&args[0].kind, ExprKind::ArrayLiteral(keys) if keys.iter().map(Expression::source_text).eq(["first", "second"]))
                    && matches!(&args[1].kind, ExprKind::ArrayLiteral(sigs) if sigs.iter().map(Expression::source_text).eq(["firstSig", "secondSig"]))
        ));
    }

    #[test]
    fn retains_constant_thresholds_in_nested_helper_bodies() {
        let contract = parse(
            r#"
contract Demo() {
    static function authorize(pubkey key, signature sig, bool choose) {
        if (choose) { require(checkMultisig([key], [sig], QUORUM)); }
        else { require(checkMultisig([key], [sig], QUORUM)); }
    }
    const int QUORUM = 1;
}
"#,
        )
        .unwrap();
        let Statement::IfElse {
            then_body,
            else_body: Some(else_body),
            ..
        } = &contract.functions[0].statements[0].statement
        else {
            panic!("expected if/else");
        };
        for body in [then_body, else_body] {
            assert!(matches!(
                &body[0].statement,
                Statement::Require(Expression { kind: ExprKind::Builtin { builtin, args }, .. })
                    if builtin.id == BuiltinId::CheckMultisig && matches!(&args[2].kind, ExprKind::Name(path) if path.key() == "QUORUM")
            ));
        }
    }

    #[test]
    fn rejects_multisig_without_explicit_signatures() {
        for call in ["checkMultisig([first, second])"] {
            for modifier in ["", " tapscript"] {
                let source = format!(
                    r#"
contract Demo(pubkey first, pubkey second) {{
    function spend(signature firstSig, signature secondSig){modifier} {{
        require({call});
    }}
}}
"#
                );
                assert!(
                    parse(&source).is_err(),
                    "checkMultisig without signatures must fail for `{modifier}` functions"
                );
            }
        }
    }

    #[test]
    fn else_if_is_an_else_block_holding_one_if() {
        let contract = parse(
            "contract C() { function spend(int x) {
                if (x == 1) { require(x > 0); } else if (x == 2) { require(x > 1); }
                else if (x == 3) { require(x > 2); } else { require(x > 3); }
            } }",
        )
        .unwrap();
        let mut statement = &contract.functions[0].statements[0].statement;
        let mut arms = 1;
        while let Statement::IfElse {
            else_body: Some(body),
            ..
        } = statement
        {
            arms += 1;
            match body.as_slice() {
                [nested] if matches!(nested.statement, Statement::IfElse { .. }) => {
                    statement = &nested.statement
                }
                [_] => break,
                _ => panic!("{body:?}"),
            }
        }
        assert_eq!(arms, 4);
        for chain in [
            "elseif (x == 2) { require(x > 1); }",
            "else if x == 2 { require(x > 1); }",
        ] {
            let source = format!(
                "contract C() {{ function spend(int x) {{ if (x == 1) {{ require(x > 0); }} {chain} }} }}"
            );
            assert!(parse(&source).is_err(), "{chain}");
        }
    }

    #[test]
    fn block_comments_separate_tokens_and_do_not_nest() {
        let contract = parse(
            r#"/* header
            */ contract/**/C(/* none */) { function spend(/* a */int/* b */x/* c */) {
                bytes text = "/* text */"; // a line comment holds /* without closing it
                let groups = tx /* all */ . /* the */ assetGroups;
                require(x /* multi
                   line */ == /* // */ 1);
            } }"#,
        )
        .unwrap();
        let statements = &contract.functions[0].statements;
        assert!(
            matches!(&statements[0].statement, Statement::LetBinding { value: Expression { kind: ExprKind::Literal(value), .. }, .. } if value == "0x2f2a2074657874202a2f")
        );
        assert!(
            matches!(&statements[1].statement, Statement::LetBinding { value: Expression { kind: ExprKind::Name(path), .. }, .. } if path.key() == "tx.assetGroups")
        );
        for source in [
            "/* /* nested */ */ contract C() {}",
            "contract C() {} /* unterminated",
            "contract C() {} /* unterminated *",
            "contract C() {} /*/",
            "contract C() {} / * split * /",
        ] {
            assert!(parse(source).is_err(), "{source}");
        }
        let error = parse("contract C() {}\n/* unterminated")
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("--> 2:1") && error.contains("expected '*/'"),
            "{error}"
        );
    }

    #[test]
    fn every_list_takes_one_trailing_comma() {
        let contract = parse(
            r#"import { A, B, } from "a.ark";
            @allow(unused-parameter, "kept",)
            contract C(pubkey k, int[2] xs,) {
            function spend(signature s, int n, bytes32 id,) {
                let a = [n, 2,];
                let p = { x: n, y: 2, };
                let m = min(n, 2,);
                let h = sha256(cat(id, id,),);
                let v = int(0x01,);
                let l = tx.inputs[0].assets.lookup(AssetId { txid: id, gidx: 0, },);
                let f = tx.proof.field("type",);
                let t = this.tunnel(0, { script: true, value: true, assets: true, }, [id,],);
                require(checkMultisig([k, k,], [s, s,], 2,), "m",);
                require(n > 0,);
            }
            function exit(signature s,) tapscript {
                require(checkSig(s, tweak(k, spend,),),);
                require(older(blocks(144,),), "wait",);
            }
        }"#,
        )
        .unwrap();
        assert_eq!(contract.imports, ["a.ark"]);
        assert_eq!(contract.parameters.len(), 2);
        assert_eq!(contract.functions[0].parameters.len(), 3);
        assert_eq!(contract.functions[0].statements.len(), 10);
        let error = parse(r#"contract C() { function spend() { let f = tx.proof.field("Bad Path",); require(f == f); } }"#).unwrap_err();
        assert!(
            matches!(&error.kind, ErrorKind::Parse(ParseError::InvalidProofPath { path }) if path == "Bad Path"),
            "{error}"
        );
        for list in [
            "f(,)",
            "f(n,,)",
            "f(, n)",
            "[,]",
            "[n,,]",
            "{,}",
            "{ x: n,, }",
            "(n,)",
            "int(,)",
            "sha256(,)",
            "new C(,)",
        ] {
            let source = format!(
                "contract C() {{ function spend(int n) {{ let a = {list}; require(a); }} }}"
            );
            assert!(parse(&source).is_err(), "{list}");
        }
        for source in [
            "contract C(,) {}",
            "contract C(int n,,) {}",
            "@allow(,) contract C() {}",
            "contract C() { function spend(int n) { require(n > 0,,); } }",
            "contract C() { function spend(int n) { require(,); } }",
            "contract C(pubkey k) { function exit(signature s) tapscript { require(checkSig(s, k,,)); } }",
            r#"import { , } from "a.ark"; contract C() {}"#,
            r#"import { A,, } from "a.ark"; contract C() {}"#,
        ] {
            assert!(parse(source).is_err(), "{source}");
        }
    }

    #[test]
    fn imports_select_names_with_aliases_and_reject_repeats() {
        let source = r#"import "a.ark"; import { Policy, Fees as Costs, as as asx } from "./b.ark"; contract C() {}"#;
        let imports = super::imports(&super::parse_main(source).unwrap()).unwrap();
        let [(a, _, None), (b, span, Some(names))] = &imports[..] else {
            panic!("{imports:?}");
        };
        assert_eq!((a.as_str(), b.as_str()), ("a.ark", "./b.ark"));
        assert_eq!(
            &source[span.start..span.end],
            r#"import { Policy, Fees as Costs, as as asx } from "./b.ark";"#
        );
        let text = |span: Span| &source[span.start..span.end];
        let names: Vec<_> = names
            .iter()
            .map(|name| {
                (
                    text(name.span),
                    name.alias.as_ref().map(|(_, at)| text(*at)),
                )
            })
            .collect();
        assert_eq!(
            names,
            [
                ("Policy", None),
                ("Fees", Some("Costs")),
                ("as", Some("asx"))
            ]
        );
        assert_eq!(parse(source).unwrap().imports, ["a.ark", "./b.ark"]);

        for (list, at, expected) in [
            (
                "Policy, Fees, Policy",
                "Policy",
                ParseError::DuplicateImport {
                    name: "Policy".into(),
                },
            ),
            (
                "Policy as P, Policy as Q",
                "Policy",
                ParseError::DuplicateImport {
                    name: "Policy".into(),
                },
            ),
        ] {
            let source = format!(r#"import {{ {list} }} from "b.ark"; contract C() {{}}"#);
            let error = super::imports(&super::parse_main(&source).unwrap()).unwrap_err();
            assert_eq!(error.kind, ErrorKind::Parse(expected), "{list}");
            let span = error.span.unwrap();
            assert_eq!(span.start, source.rfind(at).unwrap(), "{list}");
            assert_eq!(&source[span.start..span.end], at, "{list}");
        }
        for import in [
            r#"import {} from "b.ark";"#,
            r#"import { Policy } "b.ark";"#,
            r#"import { Policy as } from "b.ark";"#,
            r#"import { Policy asP } from "b.ark";"#,
            r#"import { Policy as P as Q } from "b.ark";"#,
            r#"import { as P } from "b.ark";"#,
            r#"import Policy from "b.ark";"#,
            r#"import { Policy } from b;"#,
        ] {
            let source = format!("{import} contract C() {{}}");
            assert!(super::parse_main(&source).is_err(), "{import}");
        }
    }

    #[test]
    fn digit_separators_sit_between_digits_and_drop_out_of_values() {
        let contract = parse(
            "contract C(int[1_0] xs) { const int BIG = 1_000_000; function spend(int n) { let a = 1_2_3 + 1000; require(n > 0); } }",
        )
        .unwrap();
        assert_eq!(contract.parameters[0].param_type.to_string(), "int[10]");
        assert!(
            matches!(&contract.constants[0].value.kind, ExprKind::Literal(value) if value == "1000000")
        );
        assert!(
            matches!(&contract.functions[0].statements[0].statement, Statement::LetBinding { value: Expression { kind: ExprKind::BinaryOp { left, .. }, .. }, .. } if matches!(&left.kind, ExprKind::Literal(value) if value == "123"))
        );
        for literal in ["_1", "1_", "1__0", "1_ 0", "0_1", "01", "0x1_0", "0x_10"] {
            let source = format!(
                "contract C() {{ function spend(int n) {{ let a = {literal}; require(n > a); }} }}"
            );
            assert!(parse(&source).is_err(), "{literal}");
        }
        for source in [
            "contract C(int[0_1] xs) {}",
            "contract C(int[1_] xs) {}",
            "pragma arkade ^0.1_0.0; contract C() {}",
        ] {
            assert!(parse(source).is_err(), "{source}");
        }
    }

    #[test]
    fn abstract_contracts_parse_bases_declarations_and_overrides() {
        let contract = parse(
            "abstract contract A(int x) is B, C(x, 1,), {
                virtual function f(int a);
                virtual function t(signature s) tapscript;
                virtual private function h(int a) bool;
                override function g() { require(true); }
                override private function k(int a) bool { return a > 0; }
                override function u(signature s) tapscript { require(checkSig(s, operator)); }
            }",
        )
        .unwrap();
        assert!(contract.is_abstract);
        let bases: Vec<_> = contract
            .bases
            .iter()
            .map(|b| (b.name.as_str(), b.args.as_ref().map(Vec::len)))
            .collect();
        assert_eq!(bases, [("B", None), ("C", Some(2))]);
        let functions: Vec<_> = contract
            .functions
            .iter()
            .map(|f| (f.name.as_str(), f.has_body, f.is_override, f.is_private))
            .collect();
        assert_eq!(
            functions,
            [
                ("f", false, false, false),
                ("h", false, false, true),
                ("g", true, true, false),
                ("k", true, true, true),
            ]
        );
        assert_eq!(contract.functions[1].return_type, Some("bool".into()));
        let tapscripts: Vec<_> = contract
            .tapscripts
            .iter()
            .map(|t| (t.name.as_str(), t.has_body, t.is_override))
            .collect();
        assert_eq!(tapscripts, [("t", false, false), ("u", true, true)]);

        let plain = parse(
            "contract abstraction(int island) { function overrides() { require(island > 0); } }",
        )
        .unwrap();
        assert!(!plain.is_abstract && plain.bases.is_empty());
        assert!(plain.functions[0].has_body && !plain.functions[0].is_override);

        for (source, message) in [
            ("abstractcontract A() {}", "Parse error"),
            ("contract C() isB {}", "Parse error"),
            ("contract C() is {}", "Parse error"),
            ("abstract library L {}", "Parse error"),
            ("library L is B {}", "Parse error"),
            (
                "contract C() { overridefunction f() { require(true); } }",
                "Parse error",
            ),
            (
                "abstract contract A() { private override function f() int; }",
                "Parse error",
            ),
            (
                "contract C() { function f(); }",
                "only an abstract contract can declare",
            ),
            (
                "contract C() { function t(signature s) tapscript; }",
                "only an abstract contract can declare",
            ),
            (
                "abstract contract A() { static function f(); }",
                "a static function needs a body",
            ),
            (
                "library L { function f(int a) int; }",
                "only an abstract contract can declare",
            ),
            (
                "abstract contract A() { override function f(); }",
                "an override needs a body",
            ),
            (
                "abstract contract A() { override function t() tapscript; }",
                "an override needs a body",
            ),
            (
                "abstract contract A() { function f(int a); }",
                "declaration 'f' must be marked `virtual`",
            ),
            (
                "abstract contract A() { function t(signature s) tapscript; }",
                "declaration 't' must be marked `virtual`",
            ),
            (
                "abstract contract A() { private function h(int a) bool; }",
                "declaration 'h' must be marked `virtual`",
            ),
        ] {
            let error = parse(source).unwrap_err();
            assert!(error.to_string().contains(message), "{source}: {error}");
        }
    }

    #[test]
    fn an_override_lists_the_bases_it_overrides_from() {
        let source = "abstract contract A() is B, C {
                override(B, C) function f() { require(true); }
                virtual override (B,C,) private function g() bool { return true; }
                override(C, B) function t(signature s) tapscript { require(checkSig(s, operator)); }
                override function u() { require(true); }
            }";
        let contract = parse(source).unwrap();
        let names = |list: &[ast::Base]| list.iter().map(|b| b.name.clone()).collect::<Vec<_>>();
        let [f, g, u] = &contract.functions[..] else {
            panic!("three functions");
        };
        assert!(f.is_override && g.is_override && g.is_virtual && g.is_private);
        assert_eq!(names(&f.override_list), ["B", "C"]);
        assert_eq!(names(&g.override_list), ["B", "C"]);
        assert_eq!(names(&contract.tapscripts[0].override_list), ["C", "B"]);
        assert!(u.is_override && u.override_list.is_empty());
        let span = f.override_list[1].span;
        assert_eq!(&source[span.start..span.end], "C");
        for source in [
            "abstract contract A() { override() function f() { require(true); } }",
            "abstract contract A() { override(B C) function f() { require(true); } }",
            "abstract contract A() { override(1) function f() { require(true); } }",
            "abstract contract A() { override(B.C) function f() { require(true); } }",
            "abstract contract A() { (B) function f() { require(true); } }",
            "abstract contract A() { virtual(B) function f() { require(true); } }",
            "abstract contract A() { override(B) virtual function f() { require(true); } }",
            "abstract contract A() { private override(B) function f() { require(true); } }",
        ] {
            assert!(parse(source).is_err(), "{source}");
        }
    }

    #[test]
    fn virtual_comes_before_override_private_and_static() {
        let contract = parse(
            "abstract contract A() {
                virtual function f(int a);
                virtual override function g() { require(true); }
                virtual private function h(int a) bool { return a > 0; }
                virtual override static function s(int a) int { return a; }
                function u() { require(true); }
                virtual function t(signature s) tapscript { require(checkSig(s, operator)); }
                virtual override function v(signature s) tapscript { require(checkSig(s, operator)); }
            }",
        )
        .unwrap();
        let functions: Vec<_> = contract
            .functions
            .iter()
            .map(|f| (f.name.as_str(), f.is_virtual, f.is_override, f.is_static))
            .collect();
        assert_eq!(
            functions,
            [
                ("f", true, false, false),
                ("g", true, true, false),
                ("h", true, false, false),
                ("s", true, true, true),
                ("u", false, false, false),
            ]
        );
        assert!(contract.functions[2].is_private);
        let tapscripts: Vec<_> = contract
            .tapscripts
            .iter()
            .map(|t| (t.name.as_str(), t.is_virtual, t.is_override))
            .collect();
        assert_eq!(tapscripts, [("t", true, false), ("v", true, true)]);

        for source in [
            "abstract contract A() { override virtual function f() { require(true); } }",
            "abstract contract A() { private virtual function f() bool { return true; } }",
            "abstract contract A() { static virtual function f() int { return 1; } }",
            "abstract contract A() { virtual virtual function f() { require(true); } }",
            "abstract contract A() { virtualfunction f() { require(true); } }",
        ] {
            let error = parse(source).unwrap_err();
            assert!(
                error.to_string().contains("Parse error"),
                "{source}: {error}"
            );
        }
    }

    #[test]
    fn test_marks_functions_and_contracts_only_before_their_keyword() {
        let contract = parse(
            r#"library Fees {
                function test(int a) int { return a; }
                private function check(int test) { require(test >= 0, "negative"); }
                @fails("negative")
                test function rejects() { check(-1); }
                test function takes(int a, int b) { require(a <= b || test(a) > 0); }
            }"#,
        )
        .unwrap();
        let functions: Vec<_> = (contract.functions.iter())
            .map(|f| (f.name.as_str(), f.is_test, f.is_private, f.is_static))
            .collect();
        assert_eq!(
            functions,
            [
                ("test", false, true, true),
                ("check", false, true, true),
                ("rejects", true, false, false),
                ("takes", true, false, false),
            ]
        );
        assert_eq!(contract.functions[2].attributes[0].name, "fails");
        assert_eq!(contract.functions[3].parameters.len(), 2);

        let contract = parse(
            "test contract VaultTest() is Vault(5, 3) {
                const int ONE = 1;
                private function helper() int { return ONE; }
                static function twice(int a) int { return a * 2; }
                test function bumps() { require(helper() == 1); }
            }",
        )
        .unwrap();
        assert!(contract.is_test && !contract.is_abstract && !contract.is_library);
        assert_eq!(contract.bases.len(), 1);
        // A contract named `test`, and `testing` before `contract`, are not the modifier.
        assert!(
            !parse("contract test() { function f() { require(true); } }")
                .unwrap()
                .is_test
        );
        assert!(parse("testing contract C() { function f() { require(true); } }").is_err());
        assert!(parse("contract C() { testfunction f() { require(true); } }").is_err());
    }

    #[test]
    fn test_functions_and_contracts_refuse_other_members_and_modifiers() {
        for (source, message) in [
            (
                "contract C() { test private function t() { require(true); } }",
                "a test function cannot be `private`",
            ),
            (
                "contract C() { test static function t() { require(true); } }",
                "a test function cannot be `static`",
            ),
            (
                "abstract contract C() { test virtual function t() { require(true); } }",
                "a test function cannot be `virtual`",
            ),
            (
                "contract C() { test override function t() { require(true); } }",
                "a test function cannot be `override`",
            ),
            (
                "contract C() { test function t() int { return 1; } }",
                "test function 't' cannot declare a return type",
            ),
            (
                "contract C(pubkey k) { test function t(signature s) tapscript { require(checkSig(s, k)); } }",
                "so it cannot be a tapscript",
            ),
            (
                "abstract contract C() { test function t() { require(true); } }",
                "an abstract contract cannot declare a test function",
            ),
            (
                "test contract T() { function spend() { require(true); } }",
                "a test contract declares no Arkade Script function",
            ),
            (
                "test contract T(pubkey k) { function leaf(signature s) tapscript { require(checkSig(s, k)); } }",
                "a test contract cannot declare a tapscript function",
            ),
        ] {
            let error = parse(source).unwrap_err().to_string();
            assert!(error.contains(message), "{source}: {error}");
        }
        for source in [
            "test abstract contract C() { function f() { require(true); } }",
            "abstract test contract C() { function f() { require(true); } }",
            "contract C() { private test function t() { require(true); } }",
            "test library L { function f() { require(true); } }",
        ] {
            assert!(parse(source).is_err(), "{source}");
        }
    }
}
