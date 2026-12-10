//! Errors raised while emitting Arkade Script and artifacts.

use std::{error, fmt};

use crate::diagnostics::{Diagnostic, Span};
use crate::front::rules::ValidationError;
use crate::front::sources::LoadError;
use crate::front::syntax::ast::{LayoutError, LoopRangeError};
use crate::front::syntax::parser::ParseError;
use crate::language::constants::ConstantError;
use crate::vm::limits::{MAX_ELEMENT_SIZE, MAX_SCRIPT_SIZE, MAX_STACK_ITEMS};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CompileErrorKind {
    Parse(ParseError),
    Load(Box<LoadError>),
    Constant(ConstantError),
    Internal(InternalError),
    MultisigThresholdRange,
    LoopRange(LoopRangeError),
    IndexOutOfRange { index: String, array: String },
    Layout(LayoutError),
    StackLimit { function: String, peak: usize },
    StackOverflow { function: String },
    ScriptSizeLimit { function: String, size: usize },
    ElementSizeLimit { function: String },
    OutputValidation { errors: Vec<ValidationError> },
    UnassignedTapscriptGroups,
    Serialize { message: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InternalError {
    UnknownCodeHashName { name: String },
    LeavesMismatch,
    ContractNotLoaded { name: String },
    Ir { message: String },
}

impl fmt::Display for CompileErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompileErrorKind::Parse(error) => error.fmt(f),
            CompileErrorKind::Load(error) => error.fmt(f),
            CompileErrorKind::Constant(error) => error.fmt(f),
            CompileErrorKind::Internal(error) => write!(f, "internal compiler error: {error}"),
            CompileErrorKind::MultisigThresholdRange => f.write_str(
                "checkMultisig threshold must be between 1 and the number of public keys",
            ),
            CompileErrorKind::LoopRange(error) => error.fmt(f),
            CompileErrorKind::IndexOutOfRange { index, array } => {
                write!(f, "array index '{index}' is out of range for '{array}'")
            }
            CompileErrorKind::Layout(error) => error.fmt(f),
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
            CompileErrorKind::OutputValidation { errors } => {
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
            InternalError::LeavesMismatch => {
                f.write_str("checked leaves do not match the tapscripts")
            }
            InternalError::ContractNotLoaded { name } => {
                write!(f, "contract '{name}' is not loaded")
            }
            InternalError::Ir { message } => write!(f, "{message}"),
        }
    }
}

impl error::Error for CompileErrorKind {}

impl error::Error for InternalError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompileError {
    pub kind: CompileErrorKind,
    pub span: Option<Span>,
    /// The file `span` is in, when another than the one being compiled wrote it: an inherited
    /// member's.
    pub file: Option<String>,
}

impl CompileError {
    /// Locates the error at `span` unless a narrower span already does.
    pub(crate) fn at(mut self, span: Span) -> Self {
        self.span.get_or_insert(span);
        self
    }

    pub(crate) fn is_internal(&self) -> bool {
        matches!(self.kind, CompileErrorKind::Internal(_))
    }

    pub(crate) fn diagnostic(&self, file: &str) -> Diagnostic {
        Diagnostic::error(self.file.as_deref().unwrap_or(file), self.to_string())
            .with_code(if self.is_internal() {
                "internal"
            } else {
                "emission"
            })
            .with_span(self.span)
    }
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(f)
    }
}

impl error::Error for CompileError {}

impl From<CompileErrorKind> for CompileError {
    fn from(kind: CompileErrorKind) -> Self {
        Self {
            kind,
            span: None,
            file: None,
        }
    }
}

impl From<InternalError> for CompileError {
    fn from(error: InternalError) -> Self {
        CompileErrorKind::Internal(error).into()
    }
}

impl From<ParseError> for CompileError {
    fn from(error: ParseError) -> Self {
        CompileErrorKind::Parse(error).into()
    }
}

impl From<LoadError> for CompileError {
    fn from(error: LoadError) -> Self {
        CompileErrorKind::Load(Box::new(error)).into()
    }
}

impl From<ConstantError> for CompileError {
    fn from(error: ConstantError) -> Self {
        CompileErrorKind::Constant(error).into()
    }
}

impl From<LayoutError> for CompileErrorKind {
    fn from(error: LayoutError) -> Self {
        CompileErrorKind::Layout(error)
    }
}

impl From<LayoutError> for CompileError {
    fn from(error: LayoutError) -> Self {
        CompileErrorKind::Layout(error).into()
    }
}

impl From<LoopRangeError> for CompileError {
    fn from(error: LoopRangeError) -> Self {
        CompileErrorKind::LoopRange(error).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compile_errors_keep_the_narrowest_span_and_mark_internal_ones() {
        let narrow = Span { start: 4, end: 9 };
        let error = CompileError::from(CompileErrorKind::MultisigThresholdRange)
            .at(narrow)
            .at(Span { start: 0, end: 20 });
        assert_eq!(error.span, Some(narrow));
        assert_eq!(
            error.diagnostic("main.ark").code.as_deref(),
            Some("emission")
        );
        let internal = CompileError::from(InternalError::LeavesMismatch);
        assert!(internal
            .to_string()
            .starts_with("internal compiler error: "));
        assert_eq!(
            internal.diagnostic("main.ark").code.as_deref(),
            Some("internal")
        );
    }
}
