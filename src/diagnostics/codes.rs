//! Error codes: an id and an explanation for the errors an author most often meets, set as the
//! diagnostic `code` and printed by `arkadec --explain`, as lints are.

use std::str::FromStr;
use std::{error, fmt};

macro_rules! error_codes {
    ($($variant:ident: $id:literal, $summary:literal;)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum ErrorCode {
            $($variant),*
        }

        impl ErrorCode {
            pub const ALL: &'static [ErrorCode] = &[$(ErrorCode::$variant),*];

            /// The id the diagnostic `code` and `--explain` use.
            pub fn id(self) -> &'static str {
                match self {
                    $(ErrorCode::$variant => $id),*
                }
            }

            pub fn summary(self) -> &'static str {
                match self {
                    $(ErrorCode::$variant => $summary),*
                }
            }

            /// What the error means and how to fix it, in Markdown.
            pub fn explanation(self) -> &'static str {
                match self {
                    $(ErrorCode::$variant => include_str!(concat!("explanations/", $id, ".md"))),*
                }
            }
        }
    };
}

error_codes! {
    UnknownName: "unknown-name", "a name no binding in scope declares";
    UnknownFunction: "unknown-function", "a call to no builtin and no function of the contract";
    RequireAlwaysFails: "require-always-fails", "a require that no spend can pass";
    OperandDomain: "operand-domain", "a builtin operand that may take a value the builtin rejects";
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownErrorCode {
    id: String,
}

impl fmt::Display for UnknownErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown error code '{}'", self.id)
    }
}

impl error::Error for UnknownErrorCode {}

impl FromStr for ErrorCode {
    type Err = UnknownErrorCode;

    fn from_str(id: &str) -> Result<Self, UnknownErrorCode> {
        ErrorCode::ALL
            .iter()
            .copied()
            .find(|code| code.id() == id)
            .ok_or_else(|| UnknownErrorCode { id: id.to_string() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_has_a_unique_id_and_an_explanation() {
        for (index, code) in ErrorCode::ALL.iter().enumerate() {
            assert!(ErrorCode::ALL[..index].iter().all(|c| c.id() != code.id()));
            assert_eq!(code.id().parse::<ErrorCode>(), Ok(*code));
            assert!(!code.explanation().trim().is_empty(), "{}", code.id());
        }
    }
}
