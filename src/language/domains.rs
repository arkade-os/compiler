//! The values a builtin's operands may take, checked wherever a value an operand takes is known:
//! a literal in the front end, or a value the IR knows along a path.

use std::fmt;

use crate::vm::assembly::Op;

/// Builtin, operand index, operand name, and the inclusive ranges the VM accepts.
type Domain = (&'static str, usize, &'static str, &'static [(i128, i128)]);

/// The values the VM accepts for an operand.
pub(crate) const CONSTANT_DOMAINS: &[Domain] = &[
    ("digest", 1, "hashType", &[(1, 5)]),
    ("sighash", 0, "hashType", &[(0, 3), (0x81, 0x83)]),
    ("ecAdd", 2, "curveId", &[(0, 2)]),
    ("ecMul", 2, "curveId", &[(0, 2)]),
    ("ecPairing", 2, "curveId", &[(2, 2)]),
    ("int2bytes", 1, "size", &[(0, 520)]),
    ("checkTime", 0, "timestamp", &[(0, i128::MAX)]),
    ("modExp", 1, "exponent", &[(0, i128::MAX)]),
    ("modExp", 2, "modulus", &[(1, i128::MAX)]),
    ("tx.packet", 0, "packet type", &[(0, 255)]),
    ("tx.inputs[].packet", 1, "packet type", &[(0, 255)]),
    // The VM takes any window, but one below 1 never opens before expiry.
    ("requireRenewal", 0, "window", &[(1, i128::MAX)]),
];

/// The error of the constant `value` as operand `index` of `name`, if outside its domain.
pub(crate) fn domain_error(name: &str, index: usize, value: String) -> Option<OperandError> {
    let &(builtin, _, operand_name, ranges) = CONSTANT_DOMAINS
        .iter()
        .find(|(builtin, at, ..)| *builtin == name && *at == index)?;
    let accepted = value.parse::<i128>().map_or_else(
        |_| {
            // An i128::MAX upper bound denotes an unbounded domain.
            !value.starts_with('-') && ranges.iter().any(|(_, high)| *high == i128::MAX)
        },
        |value| {
            ranges
                .iter()
                .any(|(low, high)| (*low..=*high).contains(&value))
        },
    );
    (!accepted).then_some(OperandError::Domain(OperandDomainError {
        builtin,
        operand: operand_name,
        ranges,
        value,
    }))
}

/// The error of the number `value` as operand `index` of `modExp`, if wider than OP_MODEXP takes.
pub(crate) fn size_error(name: &str, index: usize, value: &str) -> Option<OperandError> {
    let operand = ["base", "exponent", "modulus"]
        .get(index)
        .filter(|_| name == "modExp")?;
    Op::Push(value.to_string())
        .pushes_more_than(64)
        .then_some(OperandError::ModExpSize { operand })
}

/// The error of a byte string `width` bytes long as operand `index` of `name`, if it has none.
pub(crate) fn width_error(name: &'static str, index: usize, width: usize) -> Option<OperandError> {
    match (name, index) {
        ("checkSigFromStack" | "checkSigFromStackVerify", 2) if width != 32 => {
            Some(OperandError::MessageWidth {
                builtin: name,
                width,
            })
        }
        ("merkleRoot", 2) if !width.is_multiple_of(32) => Some(OperandError::ProofWidth {
            builtin: name,
            width,
        }),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OperandError {
    Domain(OperandDomainError),
    ModExpSize { operand: &'static str },
    MessageWidth { builtin: &'static str, width: usize },
    ProofWidth { builtin: &'static str, width: usize },
}

impl fmt::Display for OperandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OperandError::Domain(error) => error.fmt(f),
            OperandError::ModExpSize { operand } => {
                write!(f, "modExp {operand} must fit in 64 Script-number bytes")
            }
            OperandError::MessageWidth { builtin, width } => {
                write!(f, "{builtin} message must be 32 bytes, got {width}")
            }
            OperandError::ProofWidth { builtin, width } => write!(
                f,
                "{builtin} proof must be a multiple of 32 bytes, got {width}"
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OperandDomainError {
    pub(crate) builtin: &'static str,
    pub(crate) operand: &'static str,
    pub(crate) ranges: &'static [(i128, i128)],
    pub(crate) value: String,
}

impl fmt::Display for OperandDomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} must be ", self.builtin, self.operand)?;
        for (index, range) in self.ranges.iter().enumerate() {
            if index > 0 {
                f.write_str(" or ")?;
            }
            match *range {
                (low, i128::MAX) => write!(f, "at least {low}")?,
                (low, high) if low == high => write!(f, "{low}")?,
                (low, high) => write!(f, "{low} to {high}")?,
            }
        }
        write!(f, ", got {}", self.value)
    }
}
