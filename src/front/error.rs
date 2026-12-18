//! The errors of reading sources, before any checks: parsing, loading files and imports, and
//! evaluating constants.

use std::fmt;

use crate::diagnostics::Located;
use crate::front::rules::error::LoopRangeError;
use crate::front::sources::LoadError;
use crate::front::syntax::ast::LayoutError;
use crate::front::syntax::parser::ParseError;
use crate::language::constants::ConstantError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ErrorKind {
    Parse(ParseError),
    Load(Box<LoadError>),
    Constant(ConstantError),
    LoopRange(LoopRangeError),
    Layout(LayoutError),
}

pub(crate) type Error = Located<ErrorKind>;

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrorKind::Parse(error) => error.fmt(f),
            ErrorKind::Load(error) => error.fmt(f),
            ErrorKind::Constant(error) => error.fmt(f),
            ErrorKind::LoopRange(error) => error.fmt(f),
            ErrorKind::Layout(error) => error.fmt(f),
        }
    }
}

macro_rules! from {
    ($($variant:ident($error:ty)),* $(,)?) => {$(
        impl From<$error> for ErrorKind {
            fn from(error: $error) -> Self {
                ErrorKind::$variant(error)
            }
        }

        impl From<$error> for Error {
            fn from(error: $error) -> Self {
                ErrorKind::$variant(error).into()
            }
        }
    )*};
}

from! {
    Parse(ParseError),
    Constant(ConstantError),
    LoopRange(LoopRangeError),
    Layout(LayoutError),
}

impl From<LoadError> for ErrorKind {
    fn from(error: LoadError) -> Self {
        ErrorKind::Load(Box::new(error))
    }
}

impl From<LoadError> for Error {
    fn from(error: LoadError) -> Self {
        ErrorKind::from(error).into()
    }
}
