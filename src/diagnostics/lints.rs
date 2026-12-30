//! The lints a compiler run can report: each one's id, category, default level and
//! explanation, and the levels a caller sets. The lints themselves run in `front::lints`.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::{error, fmt};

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
/// is `lints/<id>.md`.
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
                    $(Lint::$variant => include_str!(concat!("lints/", $id, ".md"))),*
                }
            }
        }
    };
}

lints! {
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
    ImpossibleHashEquality: "impossible-hash-equality", Correctness, Warn, "a hash compared with its own data or with another hash of it, which practically never match";
    HashedComparison: "hashed-comparison", Performance, Warn, "two hashes of one function compared, which match exactly when their data does";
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

    /// The level every finding left at warn takes, if set.
    pub(crate) fn warnings(&self) -> Option<Level> {
        self.warnings
    }
}

/// A lint attribute: `@allow`, `@warn`, `@deny` or `@expect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LintAttribute {
    Allow,
    Warn,
    Deny,
    /// Allows the lint, and reports when it does not fire.
    Expect,
}

impl LintAttribute {
    pub(crate) fn from_name(name: &str) -> Option<LintAttribute> {
        Some(match name {
            "allow" => LintAttribute::Allow,
            "warn" => LintAttribute::Warn,
            "deny" => LintAttribute::Deny,
            "expect" => LintAttribute::Expect,
            _ => return None,
        })
    }
}
