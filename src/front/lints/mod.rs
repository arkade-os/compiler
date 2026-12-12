//! Lints: named checks for code that compiles but is likely wrong or unsafe. They run as their
//! own pass over a validated contract. Each finding's level comes from the innermost `@allow`,
//! `@warn`, `@deny` or `@expect` around it, or else from the caller's [`Levels`]; a level of
//! warn then takes the level the caller gives `warnings`, as rustc's `-D warnings` does.

use crate::diagnostics::{Diagnostic, Span};
use crate::front::program;
use crate::front::rules::body::Checker;
use crate::front::syntax::ast::{Contract, NamedTapscript, TapItem, TapOperand};

pub(crate) mod attributes;
mod expressions;
mod finding;
mod functions;
mod inspections;
mod signatures;
mod unused;
mod walk;

use finding::FindingKind;

/// One lint's finding, at the node that reports it.
#[derive(Debug, Clone)]
pub(crate) struct Finding {
    span: Span,
    kind: FindingKind,
    /// The file `span` is in; `None` for the file being checked.
    file: Option<String>,
}

impl Finding {
    fn new(span: Span, kind: FindingKind) -> Self {
        Self {
            span,
            kind,
            file: None,
        }
    }

    /// A finding at `tapscript`'s name, in the file that wrote it.
    fn at_tapscript(tapscript: &NamedTapscript, kind: FindingKind) -> Self {
        let file = tapscript.origin.clone();
        Self {
            file,
            ..Self::new(tapscript.span, kind)
        }
    }
}

/// Puts `findings`, from a walk of `at`, in the file of its body.
fn assign_file(findings: &mut [Finding], at: &Checker) {
    let file = at.origin();
    for finding in findings {
        finding.file.clone_from(&file);
    }
}

/// A file's findings, each with the level its attributes give it, if any.
#[derive(Debug, Clone, Default)]
pub(crate) struct Lints(Vec<(Finding, Option<Level>)>);

impl Lints {
    /// Each finding of `file` as a diagnostic, an allowed one as a warning, with its level in
    /// `levels`; an imported file's are at most warnings, since only the file being compiled
    /// decides what fails it.
    pub(crate) fn diagnostics(
        &self,
        file: &str,
        levels: &Levels,
        imported: bool,
    ) -> Vec<(Diagnostic, Level)> {
        self.0
            .iter()
            .map(|(finding, attribute)| {
                let lint = finding.kind.lint();
                let mut level = attribute.unwrap_or_else(|| levels.level(lint));
                if level == Level::Warn {
                    level = levels.warnings().unwrap_or(level);
                }
                if imported {
                    level = level.min(Level::Warn);
                }
                let file = finding.file.as_deref().unwrap_or(file);
                let diagnostic = match level {
                    Level::Deny => Diagnostic::error(file, finding.kind.to_string()),
                    _ => Diagnostic::warning(file, finding.kind.to_string()),
                };
                (diagnostic.with_lint(lint).with_span(finding.span), level)
            })
            .collect()
    }
}

/// Every lint's findings in a contract that passed validation.
pub(crate) fn check(
    contract: &Contract,
    (program, file): (&program::Program, program::FileId),
) -> Lints {
    let mut findings = Vec::new();
    timelock_units(contract, &mut findings);
    unused::check(program, file, &mut findings);
    inspections::check(program, file, &mut findings);
    signatures::check(program, file, &mut findings);
    functions::check(contract, (program, file), &mut findings);
    expressions::check(contract, (program, file), &mut findings);
    Lints(attributes::levels((program, file), findings))
}

/// A literal or constant timelock without blocks(n) or seconds(n) is pushed raw.
fn timelock_units(contract: &Contract, findings: &mut Vec<Finding>) {
    for tapscript in &contract.tapscripts {
        for item in &tapscript.items {
            let kind = match item {
                TapItem::Older {
                    value: TapOperand::Literal(value),
                    unit: None,
                } if value.parse::<i64>().is_ok() => FindingKind::RawSequence {
                    tapscript: tapscript.name.clone(),
                    value: value.clone(),
                },
                TapItem::After {
                    value: TapOperand::Literal(value),
                    unit: None,
                } if value.parse::<i64>().is_ok() => FindingKind::RawLockTime {
                    tapscript: tapscript.name.clone(),
                    value: value.clone(),
                },
                _ => continue,
            };
            findings.push(Finding::at_tapscript(tapscript, kind));
        }
    }
}

pub use crate::diagnostics::lints::{Category, Level, Levels, Lint, UnknownLint};
