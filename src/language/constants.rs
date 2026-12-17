//! Constant arithmetic: the kinds and values of operators applied to literal constants.

use std::{error, fmt, result};

use crate::language::operators::{BinaryOperator, OperatorClass, UnaryOperator};
use crate::language::types::TypeName;

type Result<T, E = ConstantError> = result::Result<T, E>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConstantError {
    ReservedName {
        name: String,
    },
    Duplicate {
        name: String,
    },
    CollidesWithParameter {
        name: String,
    },
    CollidesWithFunction {
        name: String,
    },
    UnsupportedType {
        name: String,
    },
    UnknownConstant {
        name: String,
    },
    Cyclic {
        name: String,
    },
    TooDeep,
    InConstant {
        name: String,
        error: Box<ConstantError>,
    },
    InvalidLiteral {
        name: String,
        ty: TypeName,
    },
    ExpectedIntegerGot {
        value: String,
    },
    ExpectedInteger,
    IntegerTooWide {
        value: String,
    },
    UnsupportedOperator {
        op: &'static str,
    },
    LogicalNotRequiresBool,
    RequiresBool {
        op: BinaryOperator,
    },
    RequiresSameType {
        op: BinaryOperator,
    },
    NotConstantExpression,
    Overflow,
    DivisionByZero,
    RemainderByZero,
    NegativeShift,
    ShiftTooWide,
    ArraySizeNotPositive {
        written: String,
    },
}

impl fmt::Display for ConstantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConstantError::ReservedName { name } => write!(f, "constant name '{name}' is reserved"),
            ConstantError::Duplicate { name } => write!(f, "duplicate constant '{name}'"),
            ConstantError::CollidesWithParameter { name } => write!(
                f,
                "constant '{name}' collides with constructor parameter '{name}'"
            ),
            ConstantError::CollidesWithFunction { name } => {
                write!(f, "constant '{name}' collides with function '{name}'")
            }
            ConstantError::UnsupportedType { name } => write!(
                f,
                "constant '{name}' must be int, bool, bytes, bytes20, bytes32 or pubkey"
            ),
            ConstantError::UnknownConstant { name } => write!(f, "unknown constant '{name}'"),
            ConstantError::Cyclic { name } => write!(f, "cyclic constant reference '{name}'"),
            ConstantError::TooDeep => f.write_str("constant dependency depth exceeds 128"),
            ConstantError::InConstant { name, error } => write!(f, "constant '{name}': {error}"),
            ConstantError::InvalidLiteral { name, ty } => {
                write!(f, "constant '{name}' is not a valid '{ty}' literal")
            }
            ConstantError::ExpectedIntegerGot { value } => {
                write!(f, "expected an integer, got '{value}'")
            }
            ConstantError::ExpectedInteger => f.write_str("expected an integer"),
            ConstantError::IntegerTooWide { value } => {
                write!(f, "constant arithmetic exceeds 128 bits, got '{value}'")
            }
            ConstantError::UnsupportedOperator { op } => {
                write!(
                    f,
                    "operator '{op}' is not supported in constant expressions"
                )
            }
            ConstantError::LogicalNotRequiresBool => {
                f.write_str("operator '!' requires a bool constant")
            }
            ConstantError::RequiresBool { op } => {
                write!(f, "operator '{op}' requires bool constants")
            }
            ConstantError::RequiresSameType { op } => {
                write!(f, "operator '{op}' requires constants of the same type")
            }
            ConstantError::NotConstantExpression => {
                f.write_str("initializer must be a constant expression")
            }
            ConstantError::Overflow => f.write_str("integer overflow in constant expression"),
            ConstantError::DivisionByZero => f.write_str("division by zero in constant expression"),
            ConstantError::RemainderByZero => f.write_str("modulo by zero in constant expression"),
            ConstantError::NegativeShift => {
                f.write_str("negative shift count in constant expression")
            }
            ConstantError::ShiftTooWide => f.write_str("shift count exceeds 4-byte script number"),
            ConstantError::ArraySizeNotPositive { written } => write!(
                f,
                "array size '{written}' must be a positive integer literal or int constant"
            ),
        }
    }
}

impl error::Error for ConstantError {}

impl ConstantError {
    /// Whether the error is in a `const` declaration, which reports it, rather than in the
    /// expression reading that constant.
    pub(crate) fn in_declaration(&self) -> bool {
        matches!(
            self,
            ConstantError::InConstant { .. } | ConstantError::InvalidLiteral { .. }
        )
    }
}

/// Whether `value` is a literal of the type a constant declares as `declared`.
pub(crate) fn fits(declared: Option<&str>, value: &str) -> bool {
    let width = value.strip_prefix("0x").map(|hex| hex.len() / 2);
    match declared {
        Some("bytes20") => width == Some(20),
        Some("bytes32") => width == Some(32),
        Some("pubkey") => width.is_some_and(|width| width > 0),
        declared => declared == Some(literal_type(value)),
    }
}

/// The declared type a folded value belongs to.
pub(crate) fn literal_type(value: &str) -> &'static str {
    match value {
        "true" | "false" => "bool",
        _ if value.starts_with("0x") => "bytes",
        _ => "int",
    }
}

// LIMITATION: literals, negation and equality are unbounded like BigNum, but arithmetic and
// ordering fold in i128, so larger operands are rejected; use a bignum if contracts need them.
fn integer(text: &str) -> Result<i128> {
    if literal_type(text) != "int" {
        return Err(ConstantError::ExpectedIntegerGot {
            value: text.to_string(),
        });
    }
    text.parse().map_err(|_| ConstantError::IntegerTooWide {
        value: text.to_string(),
    })
}

/// The kind of `op` applied to a constant of kind `operand`.
pub(crate) fn unary_type(op: UnaryOperator, operand: &str) -> Result<&'static str> {
    if op == UnaryOperator::Invert {
        return Err(ConstantError::UnsupportedOperator { op: op.symbol() });
    }
    let expected = op.operand_type();
    if operand != expected {
        return Err(if expected == "bool" {
            ConstantError::LogicalNotRequiresBool
        } else {
            ConstantError::ExpectedInteger
        });
    }
    Ok(expected)
}

/// The kind of `left op right`, constants of kinds `left` and `right`.
pub(crate) fn binary_type(left: &str, op: BinaryOperator, right: &str) -> Result<&'static str> {
    let valid = match op.class() {
        OperatorClass::Logical => left == "bool" && right == "bool",
        OperatorClass::Equality => left == right,
        OperatorClass::Bytewise => {
            return Err(ConstantError::UnsupportedOperator { op: op.symbol() })
        }
        OperatorClass::Arithmetic | OperatorClass::Shift | OperatorClass::Ordering => {
            left == "int" && right == "int"
        }
    };
    if !valid {
        return Err(match op.class() {
            OperatorClass::Logical => ConstantError::RequiresBool { op },
            OperatorClass::Equality => ConstantError::RequiresSameType { op },
            _ => ConstantError::ExpectedInteger,
        });
    }
    Ok(
        if matches!(op.class(), OperatorClass::Arithmetic | OperatorClass::Shift) {
            "int"
        } else {
            "bool"
        },
    )
}

/// `op` applied to the constant `value`.
pub(crate) fn fold_unary(op: UnaryOperator, value: String) -> Result<String> {
    match op {
        UnaryOperator::Neg => {
            if literal_type(&value) != "int" {
                return Err(ConstantError::ExpectedIntegerGot { value });
            }
            Ok(match value.strip_prefix('-') {
                Some(magnitude) => magnitude.to_string(),
                None if value == "0" => value,
                None => format!("-{value}"),
            })
        }
        UnaryOperator::Not => match value.as_str() {
            "true" => Ok("false".to_string()),
            "false" => Ok("true".to_string()),
            _ => Err(ConstantError::LogicalNotRequiresBool),
        },
        UnaryOperator::Invert => Err(ConstantError::NotConstantExpression),
    }
}

/// The value of a logical `left op right` when `left` decides it alone.
pub(crate) fn short_circuit(left: &str, op: BinaryOperator) -> Option<Result<String>> {
    let decided = (op == BinaryOperator::And && left == "false")
        || (op == BinaryOperator::Or && left == "true");
    decided.then(|| Ok(left.to_string()))
}

/// `left op right`, two constants; a logical `op` gives the right operand.
pub(crate) fn fold_binary(left: String, op: BinaryOperator, right: String) -> Result<String> {
    if op.class() == OperatorClass::Logical {
        if literal_type(&left) != "bool" || literal_type(&right) != "bool" {
            return Err(ConstantError::RequiresBool { op });
        }
        return Ok(right);
    }
    if op.class() == OperatorClass::Equality {
        if literal_type(&left) != literal_type(&right) {
            return Err(ConstantError::RequiresSameType { op });
        }
        return Ok(((left == right) == (op == BinaryOperator::Eq)).to_string());
    }
    let (left, right) = (integer(&left)?, integer(&right)?);
    let value = match op {
        BinaryOperator::Add => left.checked_add(right),
        BinaryOperator::Sub => left.checked_sub(right),
        BinaryOperator::Mul => left.checked_mul(right),
        BinaryOperator::Div if right == 0 => return Err(ConstantError::DivisionByZero),
        BinaryOperator::Div => left.checked_div(right),
        BinaryOperator::Rem if right == 0 => return Err(ConstantError::RemainderByZero),
        BinaryOperator::Rem => Some(left.wrapping_rem(right)),
        BinaryOperator::Shl | BinaryOperator::Shr if right < 0 => {
            return Err(ConstantError::NegativeShift)
        }
        // OP_LSHIFT and OP_RSHIFT read the count as a 4-byte script number.
        BinaryOperator::Shl | BinaryOperator::Shr if right > i128::from(i32::MAX) => {
            return Err(ConstantError::ShiftTooWide)
        }
        // OP_LSHIFT leaves zero as zero for any count.
        BinaryOperator::Shl if left == 0 => Some(0),
        // The shift overflowed if shifting back does not restore the operand.
        BinaryOperator::Shl => u32::try_from(right).ok().and_then(|count| {
            left.checked_shl(count)
                .filter(|value| value >> count == left)
        }),
        // Arithmetic shift rounds toward negative infinity, as OP_RSHIFT does.
        BinaryOperator::Shr => Some(left >> right.min(127)),
        BinaryOperator::Lt => return Ok((left < right).to_string()),
        BinaryOperator::Le => return Ok((left <= right).to_string()),
        BinaryOperator::Gt => return Ok((left > right).to_string()),
        BinaryOperator::Ge => return Ok((left >= right).to_string()),
        _ => return Err(ConstantError::UnsupportedOperator { op: op.symbol() }),
    };
    Ok(value.ok_or(ConstantError::Overflow)?.to_string())
}
