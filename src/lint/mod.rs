//! Lints: named checks for code that compiles but is likely wrong or unsafe. They run as their
//! own pass over a validated contract. Each finding's level comes from the innermost `@allow`,
//! `@warn`, `@deny` or `@expect` around it, or else from the caller's [`Levels`]; a level of
//! warn then takes the level the caller gives `warnings`, as rustc's `-D warnings` does.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::{error, fmt};

use crate::diagnostics::{Diagnostic, Span};
use crate::models::{Contract, TapItem, TapOperand};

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
    /// The file an inherited member's finding is in; `None` for the checked file.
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
}

/// A file's findings, each with the level its attributes give it, if any.
#[derive(Debug, Clone, Default)]
pub(crate) struct Lints(Vec<(Finding, Option<Level>)>);

impl Lints {
    /// The findings of `file`'s contract that `levels` does not allow, those in an inherited
    /// member in the file that wrote it; an imported file's are at most warnings, since only the
    /// file being compiled decides what fails it.
    pub(crate) fn diagnostics(
        &self,
        file: &str,
        levels: &Levels,
        imported: bool,
    ) -> Vec<Diagnostic> {
        self.0
            .iter()
            .filter_map(|(finding, attribute)| {
                let lint = finding.kind.lint();
                let mut level = attribute.unwrap_or_else(|| levels.level(lint));
                if level == Level::Warn {
                    level = levels.warnings.unwrap_or(level);
                }
                if imported {
                    level = level.min(Level::Warn);
                }
                let file = finding.file.as_deref().unwrap_or(file);
                let diagnostic = match level {
                    Level::Allow => return None,
                    Level::Warn => Diagnostic::warning(file, finding.kind.to_string()),
                    Level::Deny => Diagnostic::error(file, finding.kind.to_string()),
                };
                Some(diagnostic.with_lint(lint).with_span(finding.span))
            })
            .collect()
    }

    /// The file, span and lint id of every finding, allowed ones included, as `diagnostics`
    /// gives them for `file`.
    pub(crate) fn sites(&self, file: &str) -> Vec<(String, Option<Span>, Option<String>)> {
        let site = |finding: &Finding| {
            let file = finding.file.as_deref().unwrap_or(file).to_string();
            (
                file,
                Some(finding.span),
                Some(finding.kind.lint().id().to_string()),
            )
        };
        self.0.iter().map(|(finding, _)| site(finding)).collect()
    }
}

/// Every lint's findings in a contract that passed validation.
pub(crate) fn check(contract: &Contract) -> Lints {
    let mut findings = Vec::new();
    timelock_units(contract, &mut findings);
    unused::check(contract, &mut findings);
    inspections::check(contract, &mut findings);
    signatures::check(contract, &mut findings);
    functions::check(contract, &mut findings);
    expressions::check(contract, &mut findings);
    let mut lints = attributes::levels(contract, findings);
    for (finding, _) in &mut lints {
        if let Some((file, span)) = contract.origin(finding.span) {
            finding.file = Some(file.to_string());
            finding.span = span;
        }
    }
    Lints(lints)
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
            findings.push(Finding::new(tapscript.span, kind));
        }
    }
}

/// How a finding is reported; `Allow` drops it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Level {
    Allow,
    Warn,
    Deny,
}

/// A group of lints that [`Levels::set_named`] can set at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Category {
    Security,
    Correctness,
    Performance,
    Style,
}

/// Declares every lint: its variant, id, category, default level and summary. Its explanation
/// is `docs/<id>.md`.
macro_rules! lints {
    ($($variant:ident: $id:literal, $category:ident, $level:ident, $summary:literal;)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum Lint {
            $($variant),*
        }

        impl Lint {
            pub const ALL: &'static [Lint] = &[$(Lint::$variant),*];

            /// Id, category, default level and summary.
            fn describe(self) -> (&'static str, Category, Level, &'static str) {
                match self {
                    $(Lint::$variant => ($id, Category::$category, Level::$level, $summary)),*
                }
            }

            /// What the lint reports, why it matters and how to fix it, in Markdown.
            pub fn explanation(self) -> &'static str {
                match self {
                    $(Lint::$variant => include_str!(concat!("docs/", $id, ".md"))),*
                }
            }
        }
    };
}

lints! {
    UnsignedSpendPath: "unsigned-spend-path", Security, Warn, "an Arkade Script function with a spending path that checks no transaction signature";
    OutputScriptUnchecked: "output-script-unchecked", Security, Warn, "an output whose value is checked but not its scriptPubKey";
    OutputValueUnchecked: "output-value-unchecked", Security, Warn, "an output whose scriptPubKey is checked but not its value or assets";
    OutputsSharedAcrossInputs: "outputs-shared-across-inputs", Security, Warn, "an unsigned function that constrains outputs by index without bounding the inputs, so one output can satisfy two";
    OracleMessageUnbound: "oracle-message-unbound", Security, Warn, "a checkSigFromStack message taken from the witness as given";
    SignerFromWitness: "signer-from-witness", Security, Warn, "a signature key or multisig threshold taken from the witness as given";
    DuplicateMultisigKey: "duplicate-multisig-key", Security, Warn, "a key listed twice in checkMultisig, so one signer counts twice";
    AmbiguousHashConcat: "ambiguous-hash-concat", Security, Warn, "a hash of two concatenated variable-length parameters, which other values can match";
    OffchainLocktime: "offchain-locktime", Correctness, Deny, "tx.locktime in an Arkade Script function, which the operator sets to 0 offchain";
    DivideBeforeMultiply: "divide-before-multiply", Correctness, Warn, "(a / b) * c, which truncates before it scales";
    SelfComparison: "self-comparison", Correctness, Warn, "a comparison or logical operator with the same operand on both sides";
    UnusedParameter: "unused-parameter", Correctness, Warn, "a constructor parameter no function reads";
    UnusedVariable: "unused-variable", Correctness, Deny, "a local variable nothing reads";
    TimelockWithoutUnit: "timelock-without-unit", Style, Warn, "older(n) or after(n) with a raw number instead of blocks(n) or seconds(n)";
    RepeatedInspection: "repeated-inspection", Performance, Warn, "a multi-result inspection read more than once instead of bound once";
    SignatureMayFail: "signature-may-fail", Correctness, Warn, "a signature check used as a value that can be false, which an invalid non-empty signature fails instead";
    UnknownLint: "unknown-lint", Correctness, Warn, "a lint attribute naming a lint that does not exist";
    UnfulfilledExpectation: "unfulfilled-expectation", Correctness, Warn, "an @expect whose lint does not fire where it applies";
}

impl Lint {
    /// The id the diagnostic `code`, the CLI and lint attributes use.
    pub fn id(self) -> &'static str {
        self.describe().0
    }

    pub fn category(self) -> Category {
        self.describe().1
    }

    pub fn level(self) -> Level {
        self.describe().2
    }

    pub fn summary(self) -> &'static str {
        self.describe().3
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct UnknownLint {
    id: String,
}

impl fmt::Display for UnknownLint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown lint '{}'", self.id)
    }
}

impl fmt::Debug for UnknownLint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.to_string(), f)
    }
}

impl error::Error for UnknownLint {}

impl FromStr for Lint {
    type Err = UnknownLint;

    fn from_str(id: &str) -> Result<Self, UnknownLint> {
        Lint::ALL
            .iter()
            .copied()
            .find(|lint| lint.id() == id)
            .ok_or_else(|| UnknownLint { id: id.to_string() })
    }
}

/// A level for each lint, defaulting to its own, and the level of `warnings`, which applies to
/// every finding whose level is otherwise warn.
#[derive(Debug, Clone, Default)]
pub struct Levels {
    lints: BTreeMap<Lint, Level>,
    warnings: Option<Level>,
}

impl Levels {
    pub fn set(&mut self, lint: Lint, level: Level) {
        self.lints.insert(lint, level);
    }

    /// Sets the lints `id` names: one lint, a category (`security`, `correctness`,
    /// `performance`, `style`), `all`, or `warnings` for every finding left at warn.
    pub fn set_named(&mut self, id: &str, level: Level) -> Result<(), UnknownLint> {
        if id == "warnings" {
            self.warnings = Some(level);
            return Ok(());
        }
        let category = match id {
            "security" => Some(Category::Security),
            "correctness" => Some(Category::Correctness),
            "performance" => Some(Category::Performance),
            "style" => Some(Category::Style),
            _ => None,
        };
        let lints: Vec<Lint> = match id {
            "all" => Lint::ALL.to_vec(),
            _ if category.is_some() => Lint::ALL
                .iter()
                .copied()
                .filter(|lint| Some(lint.category()) == category)
                .collect(),
            _ => vec![id.parse()?],
        };
        for lint in lints {
            self.set(lint, level);
        }
        Ok(())
    }

    pub fn level(&self, lint: Lint) -> Level {
        self.lints.get(&lint).copied().unwrap_or(lint.level())
    }
}
