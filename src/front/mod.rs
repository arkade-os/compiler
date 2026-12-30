//! The front end: source text into a checked program, with the diagnostics on the way.

pub(crate) mod check;
pub(crate) mod constants;
mod error;
pub mod lints;
pub(crate) mod program;
pub(crate) mod rules;
pub(crate) mod sources;
pub mod syntax;
pub(crate) mod tapscript;
pub(crate) mod types;

pub(crate) use error::{Error, ErrorKind};
pub(crate) use syntax::parser::{ParseError, Selection};
