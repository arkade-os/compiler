//! Lint attributes: `@allow`, `@warn`, `@deny` and `@expect` set the level of the lints they name
//! on the node they precede and everything inside it, as rustc's lint attributes do.

use std::cmp::Reverse;
use std::collections::HashMap;

use super::{Finding, FindingKind, Level, Lint};
use crate::diagnostics::Span;
use crate::hir;
use crate::models::{Attribute, AttributeArg};
use crate::validator::ValidationError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Allow,
    Warn,
    Deny,
    /// Allows the lint, and reports when it does not fire.
    Expect,
}

impl Kind {
    fn named(name: &str) -> Option<Kind> {
        Some(match name {
            "allow" => Kind::Allow,
            "warn" => Kind::Warn,
            "deny" => Kind::Deny,
            "expect" => Kind::Expect,
            _ => return None,
        })
    }
}

/// Why `attribute` is malformed: an unknown attribute, no lint, or text other than one closing
/// reason, which `@allow` and `@expect` require.
pub(crate) fn error(attribute: &Attribute) -> Option<(ValidationError, Span)> {
    let name = attribute.name.clone();
    let Some(kind) = Kind::named(&name) else {
        let error = ValidationError::UnknownAttribute { name };
        return Some((error, attribute.name_span));
    };
    let (texts, lints): (Vec<_>, Vec<_>) = attribute
        .args
        .iter()
        .partition(|arg| matches!(arg, AttributeArg::Text(..)));
    let reason = match attribute.args.last() {
        Some(AttributeArg::Text(text, _)) => Some(text),
        _ => None,
    };
    if lints.is_empty() {
        let error = ValidationError::AttributeWithoutLint { name };
        return Some((error, attribute.span));
    }
    if texts.len() > usize::from(reason.is_some()) {
        let error = ValidationError::AttributeArguments { name };
        return Some((error, attribute.span));
    }
    let silences = matches!(kind, Kind::Allow | Kind::Expect);
    if silences && reason.is_none_or(|reason| reason.trim().is_empty()) {
        let error = ValidationError::AttributeWithoutReason { name };
        return Some((error, attribute.span));
    }
    None
}

/// One lint an attribute names, in force over `scope`.
struct Entry {
    scope: Span,
    lint: Lint,
    kind: Kind,
    name_span: Span,
    fulfilled: bool,
}

/// `findings` each with the level `file`'s attributes give it, or `None` where none does,
/// plus an `unknown-lint` finding for each unknown name and an `unfulfilled-expectation` finding
/// for each `@expect` whose lint did not fire. A finding in a body `file`'s contract inherits
/// takes the level the attributes of the file that wrote it give it, where an `@expect` only
/// allows, else the level of the contract's own attributes.
pub(super) fn levels(
    (program, file): (&hir::Program, hir::FileId),
    findings: Vec<Finding>,
) -> Vec<(Finding, Option<Level>)> {
    let (mut entries, unknown) = self::entries(&program.files[file]);
    let mut inherited = HashMap::new();
    let contract = program.files[file].contract.map(|c| program.defs[c].span);
    let mut leveled = Vec::new();
    for finding in findings.into_iter().chain(unknown) {
        let lint = finding.kind.lint();
        let level = match finding.file.as_deref().and_then(|path| program.file(path)) {
            None => level(&mut entries, lint, finding.span),
            Some(origin) => {
                let origin = inherited
                    .entry(origin)
                    .or_insert_with(|| self::entries(&program.files[origin]).0);
                let own = || level(&mut entries, lint, contract?);
                level(origin, lint, finding.span).or_else(own)
            }
        };
        leveled.push((finding, level));
    }
    let unfulfilled: Vec<_> = entries
        .iter()
        .filter(|entry| entry.kind == Kind::Expect && !entry.fulfilled)
        .map(|entry| {
            let kind = FindingKind::UnfulfilledExpectation { lint: entry.lint };
            Finding::new(entry.name_span, kind)
        })
        .collect();
    for finding in unfulfilled {
        let level = level(&mut entries, finding.kind.lint(), finding.span);
        leveled.push((finding, level));
    }
    leveled
}

/// The lint each of `file`'s attributes names, and an `unknown-lint` finding for each unknown
/// name.
fn entries(file: &hir::File) -> (Vec<Entry>, Vec<Finding>) {
    let mut entries = Vec::new();
    let mut unknown = Vec::new();
    for (declaration, attributes) in &file.attributes {
        // An attribute is in force over its node's own attributes too, as rustc's are.
        let scope = Span {
            start: attributes[0].span.start,
            end: declaration.end,
        };
        for attribute in attributes {
            let kind = Kind::named(&attribute.name).expect("validated attribute");
            for arg in &attribute.args {
                let AttributeArg::Name(name, name_span) = arg else {
                    continue;
                };
                match name.parse() {
                    Ok(lint) => entries.push(Entry {
                        scope,
                        lint,
                        kind,
                        name_span: *name_span,
                        fulfilled: false,
                    }),
                    Err(_) => unknown.push(Finding::new(
                        *name_span,
                        FindingKind::UnknownLint { name: name.clone() },
                    )),
                }
            }
        }
    }
    (entries, unknown)
}

/// The level of the innermost entry for `lint` around `span`; in one scope, the later attribute
/// wins.
fn level(entries: &mut [Entry], lint: Lint, span: Span) -> Option<Level> {
    let size = |entry: &Entry| entry.scope.end - entry.scope.start;
    let innermost = entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| {
            entry.lint == lint && entry.scope.start <= span.start && span.end <= entry.scope.end
        })
        .min_by_key(|(index, entry)| (size(entry), Reverse(*index)))
        .map(|(index, _)| index)?;
    let entry = &mut entries[innermost];
    Some(match entry.kind {
        Kind::Allow => Level::Allow,
        Kind::Warn => Level::Warn,
        Kind::Deny => Level::Deny,
        Kind::Expect => {
            entry.fulfilled = true;
            Level::Allow
        }
    })
}
