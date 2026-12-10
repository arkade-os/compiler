//! What the optimizers know about opcodes: which results are 0 or 1, and which operands commute.

use super::Opcode;

/// Opcodes that leave a minimal 0 or 1, which `NotEqual0` returns unchanged.
pub const BOOLEAN_RESULTS: [Opcode; 13] = [
    Opcode::Equal,
    Opcode::NumEqual,
    Opcode::NumNotEqual,
    Opcode::LessThan,
    Opcode::LessThanOrEqual,
    Opcode::GreaterThan,
    Opcode::GreaterThanOrEqual,
    Opcode::Not,
    Opcode::NotEqual0,
    Opcode::BoolAnd,
    Opcode::BoolOr,
    Opcode::CheckSig,
    Opcode::CheckSigFromStack,
];

/// Opcodes whose result does not depend on the order of their operands.
pub(crate) const COMMUTATIVE: [Opcode; 14] = [
    Opcode::Add,
    Opcode::Mul,
    Opcode::BoolAnd,
    Opcode::BoolOr,
    Opcode::Equal,
    Opcode::EqualVerify,
    Opcode::NumEqual,
    Opcode::NumEqualVerify,
    Opcode::NumNotEqual,
    Opcode::Min,
    Opcode::Max,
    Opcode::And,
    Opcode::Or,
    Opcode::Xor,
];
