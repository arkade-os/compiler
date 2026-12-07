//! Errors raised while emitting Arkade Script and artifacts.

use std::{error, fmt};

use super::constants::ConstantError;
use super::{MAX_ELEMENT_SIZE, MAX_SCRIPT_SIZE, MAX_STACK_ITEMS};
use crate::imports::LoadError;
use crate::models::{LoopRangeError, TypeName};
use crate::parser::ParseError;
use crate::validator::ValidationError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CompileErrorKind {
    Parse(ParseError),
    Load(Box<LoadError>),
    Constant(ConstantError),
    Internal(InternalError),
    MultisigThresholdRange,
    LoopRange(LoopRangeError),
    IndexOutOfRange { index: String, array: String },
    UnknownType { declared_type: TypeName },
    RecursiveStruct { declared_type: TypeName },
    StackLimit { function: String, peak: usize },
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
            CompileErrorKind::UnknownType { declared_type } => {
                write!(f, "unknown type '{declared_type}'")
            }
            CompileErrorKind::RecursiveStruct { declared_type } => {
                write!(f, "recursive struct layout: {declared_type}")
            }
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
