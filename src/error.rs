//! Errors raised while emitting Arkade Script and artifacts.

use std::{error, fmt};

use crate::diagnostics::codes::ErrorCode;
use crate::diagnostics::{Diagnostic, Located};
use crate::front;
use crate::front::rules::ValidationError;
use crate::front::sources::LoadError;
use crate::front::syntax::ast::{LayoutError, LoopRangeError};
use crate::front::syntax::parser::ParseError;
use crate::language::constants::ConstantError;
use crate::language::domains::OperandError;
use crate::products::artifact;
use crate::vm::limits::{MAX_ELEMENT_SIZE, MAX_SCRIPT_SIZE, MAX_STACK_ITEMS};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CompileErrorKind {
    Front(front::ErrorKind),
    Internal(InternalError),
    MultisigThresholdRange { value: String },
    Operand(OperandError),
    IndexOutOfRange { index: String, array: String },
    RequireAlwaysFails,
    StackLimit { function: String, peak: usize },
    StackOverflow { function: String },
    ScriptSizeLimit { function: String, size: usize },
    ElementSizeLimit { function: String },
    FailsTarget { message: String, found: usize },
    InvalidArtifact { errors: Vec<ValidationError> },
    UnassignedTapscriptGroups,
    Serialize { message: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InternalError {
    UnknownCodeHashName { name: String },
    ContractNotLoaded { name: String },
    Codegen { message: String },
}

impl fmt::Display for CompileErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompileErrorKind::Front(error) => error.fmt(f),
            CompileErrorKind::Internal(error) => write!(f, "internal compiler error: {error}"),
            CompileErrorKind::MultisigThresholdRange { value } => write!(
                f,
                "checkMultisig threshold must be between 1 and the number of public keys, got \
                 {value}"
            ),
            CompileErrorKind::Operand(error) => error.fmt(f),
            CompileErrorKind::IndexOutOfRange { index, array } => {
                write!(f, "array index '{index}' is out of range for '{array}'")
            }
            CompileErrorKind::RequireAlwaysFails => {
                write!(
                    f,
                    "this require always fails, so the function can never be spent"
                )
            }
            CompileErrorKind::StackOverflow { function } => write!(
                f,
                "function '{function}' holds more than {MAX_STACK_ITEMS} stack items at once, \
                 the VM limit"
            ),
            CompileErrorKind::StackLimit { function, peak } => write!(
                f,
                "function '{function}' can hold {peak} stack items, above the VM limit of \
                 {MAX_STACK_ITEMS}"
            ),
            CompileErrorKind::ScriptSizeLimit { function, size } => write!(
                f,
                "function '{function}' assembles to at least {size} bytes, above the VM limit of \
                 {MAX_SCRIPT_SIZE}"
            ),
            CompileErrorKind::ElementSizeLimit { function } => write!(
                f,
                "function '{function}' pushes a value above the VM element limit of \
                 {MAX_ELEMENT_SIZE}"
            ),
            CompileErrorKind::FailsTarget { message, found: 0 } => write!(
                f,
                "the `require` with the message \"{message}\" never runs in this test, like one \
                 after a `return`, so @fails cannot expect it to fail"
            ),
            CompileErrorKind::FailsTarget { message, found } => write!(
                f,
                "{found} `require` statements this test runs have the message \"{message}\"; give \
                 the one this test expects to fail a message of its own"
            ),
            CompileErrorKind::InvalidArtifact { errors } => {
                for (index, error) in errors.iter().enumerate() {
                    if index > 0 {
                        f.write_str("; ")?;
                    }
                    write!(f, "output validation error: {error}")?;
                }
                Ok(())
            }
            CompileErrorKind::UnassignedTapscriptGroups => {
                f.write_str("unassigned tapscript groups (compiler bug)")
            }
            CompileErrorKind::Serialize { message } => f.write_str(message),
        }
    }
}

impl fmt::Display for InternalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InternalError::UnknownCodeHashName { name } => {
                write!(f, "codeHash: unknown name '{name}'")
            }
            InternalError::ContractNotLoaded { name } => {
                write!(f, "contract '{name}' is not loaded")
            }
            InternalError::Codegen { message } => write!(f, "{message}"),
        }
    }
}

impl CompileErrorKind {
    fn code(&self) -> Option<ErrorCode> {
        match self {
            CompileErrorKind::RequireAlwaysFails => Some(ErrorCode::RequireAlwaysFails),
            CompileErrorKind::Operand(_) => Some(ErrorCode::OperandDomain),
            _ => None,
        }
    }
}

impl error::Error for CompileErrorKind {}

impl error::Error for InternalError {}

pub(crate) type CompileError = Located<CompileErrorKind>;

impl CompileError {
    pub(crate) fn is_internal(&self) -> bool {
        matches!(self.kind, CompileErrorKind::Internal(_))
    }

    pub(crate) fn diagnostic(&self, file: &str) -> Diagnostic {
        Diagnostic::error(self.file.as_deref().unwrap_or(file), self.to_string())
            .with_code(match self.kind.code() {
                Some(code) => code.id(),
                None if self.is_internal() => "internal",
                None => "emission",
            })
            .with_span(self.span)
    }
}

impl From<InternalError> for CompileError {
    fn from(error: InternalError) -> Self {
        CompileErrorKind::Internal(error).into()
    }
}

impl From<front::Error> for CompileError {
    fn from(error: front::Error) -> Self {
        CompileError {
            kind: CompileErrorKind::Front(error.kind),
            span: error.span,
            file: error.file,
        }
    }
}

macro_rules! from_front {
    ($($error:ty),*) => {$(
        impl From<$error> for CompileError {
            fn from(error: $error) -> Self {
                front::Error::from(error).into()
            }
        }
    )*};
}

from_front!(
    ParseError,
    LoadError,
    ConstantError,
    LayoutError,
    LoopRangeError
);

impl From<LayoutError> for CompileErrorKind {
    fn from(error: LayoutError) -> Self {
        CompileErrorKind::Front(error.into())
    }
}

impl From<front::ErrorKind> for CompileErrorKind {
    fn from(error: front::ErrorKind) -> Self {
        CompileErrorKind::Front(error)
    }
}

impl From<artifact::Error> for CompileErrorKind {
    fn from(error: artifact::Error) -> Self {
        match error {
            artifact::Error::Layout(error) => error.into(),
            artifact::Error::Serialize { message } => CompileErrorKind::Serialize { message },
            artifact::Error::UnknownCodeHashName { name } => {
                InternalError::UnknownCodeHashName { name }.into()
            }
            artifact::Error::UnassignedTapscriptGroups => {
                CompileErrorKind::UnassignedTapscriptGroups
            }
        }
    }
}

impl From<artifact::Error> for CompileError {
    fn from(error: artifact::Error) -> Self {
        CompileErrorKind::from(error).into()
    }
}

impl From<InternalError> for CompileErrorKind {
    fn from(error: InternalError) -> Self {
        CompileErrorKind::Internal(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::Span;

    #[test]
    fn compile_errors_keep_the_narrowest_span_and_mark_internal_ones() {
        let narrow = Span { start: 4, end: 9 };
        let error =
            CompileError::from(CompileErrorKind::MultisigThresholdRange { value: "0".into() })
                .at(narrow)
                .at(Span { start: 0, end: 20 });
        assert_eq!(error.span, Some(narrow));
        assert_eq!(
            error.diagnostic("main.ark").code.as_deref(),
            Some("emission")
        );
        let internal = CompileError::from(InternalError::ContractNotLoaded { name: "C".into() });
        assert!(internal
            .to_string()
            .starts_with("internal compiler error: "));
        assert_eq!(
            internal.diagnostic("main.ark").code.as_deref(),
            Some("internal")
        );
    }
}
