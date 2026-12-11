//! The language's operators. Each one is described once here; the type
//! checks, constant folding and code generation read these properties
//! instead of matching operator text.

use std::fmt;

use crate::vm::Opcode;

/// What an operator takes and gives, which decides how it is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorClass {
    /// `int` operands and result. `+` with a bytes operand is concatenation instead.
    Arithmetic,
    /// An `int` value and a non-negative `int` count.
    Shift,
    /// Bytes of equal length; the result has their length.
    Bytewise,
    /// `int` operands, `bool` result.
    Ordering,
    /// Operands of one type, `bool` result.
    Equality,
    /// `bool` operands; the right one is evaluated only when it decides the result.
    Logical,
}

/// Declares an operator enum, `ALL` its variants, and `describe`, which gives each variant's row.
macro_rules! operators {
    ($name:ident -> $row:ty { $($(#[$meta:meta])* $op:ident => $describe:expr,)+ }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $name {
            $($(#[$meta])* $op,)+
        }

        impl $name {
            #[allow(dead_code, reason = "only tests list the unary operators")]
            pub(crate) const ALL: &'static [Self] = &[$(Self::$op),+];

            fn describe(self) -> $row {
                match self {
                    $(Self::$op => $describe,)+
                }
            }
        }
    };
}

// Symbol, class, and the opcodes emitted after both operands. Logical operators emit none here:
// they lower to a branch.
operators! {
    BinaryOperator -> (&'static str, OperatorClass, &'static [Opcode]) {
        Mul => ("*", OperatorClass::Arithmetic, &[Opcode::Mul]),
        Div => ("/", OperatorClass::Arithmetic, &[Opcode::Div]),
        /// Truncated: the result takes the sign of the dividend.
        Rem => ("%", OperatorClass::Arithmetic, &[Opcode::Mod]),
        Add => ("+", OperatorClass::Arithmetic, &[Opcode::Add]),
        Sub => ("-", OperatorClass::Arithmetic, &[Opcode::Sub]),
        Shl => ("<<", OperatorClass::Shift, &[Opcode::LShift]),
        Shr => (">>", OperatorClass::Shift, &[Opcode::RShift]),
        BitAnd => ("&", OperatorClass::Bytewise, &[Opcode::And]),
        BitXor => ("^", OperatorClass::Bytewise, &[Opcode::Xor]),
        BitOr => ("|", OperatorClass::Bytewise, &[Opcode::Or]),
        Eq => ("==", OperatorClass::Equality, &[Opcode::Equal]),
        Ne => ("!=", OperatorClass::Equality, &[Opcode::Equal, Opcode::Not]),
        Lt => ("<", OperatorClass::Ordering, &[Opcode::LessThan]),
        Le => ("<=", OperatorClass::Ordering, &[Opcode::LessThanOrEqual]),
        Gt => (">", OperatorClass::Ordering, &[Opcode::GreaterThan]),
        Ge => (">=", OperatorClass::Ordering, &[Opcode::GreaterThanOrEqual]),
        And => ("&&", OperatorClass::Logical, &[]),
        Or => ("||", OperatorClass::Logical, &[]),
    }
}

// Symbol, operand and result type, and opcode.
operators! {
    UnaryOperator -> (&'static str, &'static str, Opcode) {
        Neg => ("-", "int", Opcode::Negate),
        Not => ("!", "bool", Opcode::Not),
        Invert => ("~", "bytes", Opcode::Invert),
    }
}

impl BinaryOperator {
    pub fn symbol(self) -> &'static str {
        self.describe().0
    }

    pub(crate) fn class(self) -> OperatorClass {
        self.describe().1
    }

    fn table_opcodes(self) -> &'static [Opcode] {
        self.describe().2
    }

    /// The opcodes applying the operator; `numeric` operands are compared as numbers, since
    /// `OP_EQUAL` compares bytes and so accepts a non-minimal encoding of an equal number.
    pub(crate) fn opcodes(self, numeric: bool) -> &'static [Opcode] {
        match self {
            Self::Eq if numeric => &[Opcode::NumEqual],
            Self::Ne if numeric => &[Opcode::NumNotEqual],
            _ => self.table_opcodes(),
        }
    }

    /// Whether the result is a `bool` comparing its operands.
    pub(crate) fn is_comparison(self) -> bool {
        matches!(
            self.class(),
            OperatorClass::Ordering | OperatorClass::Equality
        )
    }

    pub(crate) fn from_symbol(symbol: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|op| op.symbol() == symbol)
    }
}

impl fmt::Display for BinaryOperator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.symbol())
    }
}

impl UnaryOperator {
    pub fn symbol(self) -> &'static str {
        self.describe().0
    }

    pub(crate) fn operand_type(self) -> &'static str {
        self.describe().1
    }

    pub(crate) fn opcode(self) -> Opcode {
        self.describe().2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_operator_has_a_unique_symbol_that_round_trips() {
        for &op in BinaryOperator::ALL {
            assert_eq!(BinaryOperator::from_symbol(op.symbol()), Some(op));
            assert_eq!(
                op.table_opcodes().is_empty(),
                op.class() == OperatorClass::Logical,
                "{op}"
            );
        }
    }
}
