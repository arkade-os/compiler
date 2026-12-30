//! Assembly instructions, as the stack backend spells an Arkade Script.

use super::limits::MAX_ELEMENT_SIZE;
use super::Opcode;
use crate::diagnostics::Span;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Op {
    /// An opcode; its stack effect comes from the opcode table.
    Opcode(Opcode),
    /// A constant: a number or `0x` bytes.
    Push(String),
    /// A constructor argument's placeholder, filled in when the contract is instantiated.
    Param(String),
    /// A child contract's witness program, resolved when it is instantiated; each
    /// argument is spelled from its own instructions.
    Contract { name: String, args: Vec<Vec<Op>> },
}

/// An instruction and the span of the statement it was emitted for.
pub(crate) type SpannedOp = (Op, Option<Span>);

impl From<Opcode> for Op {
    fn from(opcode: Opcode) -> Self {
        Op::Opcode(opcode)
    }
}

impl Op {
    /// The assembly token, as an artifact placeholder spells nested arguments.
    pub(crate) fn spell(&self) -> String {
        match self {
            Op::Opcode(opcode) => opcode.name().to_string(),
            Op::Push(value) => value.clone(),
            Op::Contract { name, args } => {
                let args = args
                    .iter()
                    .map(|arg| arg.iter().map(Op::spell).collect::<Vec<_>>().join(" "))
                    .collect::<Vec<_>>()
                    .join(",");
                format!("<CONTRACT:{name}({args})>")
            }
            Op::Param(name) => format!("<{name}>"),
        }
    }

    pub(crate) fn pushes_more_than(&self, limit: usize) -> bool {
        let Self::Push(value) = self else {
            return false;
        };
        if let Some(hex) = value.strip_prefix("0x") {
            return hex.len() / 2 > limit;
        }
        if let Ok(number) = value.parse::<i64>() {
            return scriptnum_len(number) > limit;
        }
        decimal_scriptnum_len(value, limit) > limit
    }

    /// The fewest bytes this takes once assembled with canonical pushes;
    /// `param_width` is the data width a parameter's type guarantees.
    pub(crate) fn min_size(&self, param_width: &dyn Fn(&str) -> usize) -> usize {
        match self {
            Op::Opcode(_) => 1,
            Op::Push(value) => push_min_size(value),
            Op::Param(name) => data_push_size(param_width(name)),
            Op::Contract { .. } => data_push_size(32),
        }
    }
}

/// The fewest bytes a push of `value`, a number or `0x` bytes, takes.
pub(crate) fn push_min_size(value: &str) -> usize {
    match value.strip_prefix("0x") {
        Some(hex) if hex.len() == 2 => match u8::from_str_radix(hex, 16) {
            Ok(byte) => bytes_push_size(&[byte]),
            Err(_) => 2,
        },
        Some(hex) => data_push_size(hex.len() / 2),
        None => match value.parse::<i64>() {
            Ok(-1..=16) => 1,
            Ok(number) => 1 + scriptnum_len(number),
            // The element limit rejects a longer push, so counting stops just past it.
            Err(_) => data_push_size(decimal_scriptnum_len(value, MAX_ELEMENT_SIZE)),
        },
    }
}

/// The fewest bytes a push of `bytes` takes.
pub(crate) fn bytes_push_size(bytes: &[u8]) -> usize {
    match bytes {
        // Of one-byte values, only 0x01…0x10 and 0x81 push as a single opcode.
        [0x01..=0x10 | 0x81] => 1,
        [_] => 2,
        _ => data_push_size(bytes.len()),
    }
}

/// A data push's size, counting a one-byte push as a possible `OP_1`…`OP_16`.
fn data_push_size(len: usize) -> usize {
    match len {
        0 | 1 => 1,
        2..=75 => 1 + len,
        76..=255 => 2 + len,
        256..=65535 => 3 + len,
        _ => 5 + len,
    }
}

/// A decimal literal's little-endian magnitude, or `None` once it exceeds `limit` bytes.
fn decimal_magnitude(value: &str, limit: usize) -> Option<Vec<u8>> {
    let mut bytes = vec![0u8];
    for digit in value.trim_start_matches('-').bytes() {
        let mut carry = digit - b'0';
        for byte in &mut bytes {
            let [low, high] = (u16::from(*byte) * 10 + u16::from(carry)).to_le_bytes();
            *byte = low;
            carry = high;
        }
        if carry != 0 {
            bytes.push(carry);
        }
        // Stop once the magnitude alone exceeds the limit, bounding conversion memory.
        if bytes.len() > limit {
            return None;
        }
    }
    Some(bytes)
}

/// A decimal literal's Script-number length, or `limit + 1` once it exceeds `limit`.
fn decimal_scriptnum_len(value: &str, limit: usize) -> usize {
    // A set top bit needs an extra byte for the sign.
    decimal_magnitude(value, limit).map_or(limit + 1, |bytes| {
        bytes.len() + usize::from(bytes.last().is_some_and(|top| top & 0x80 != 0))
    })
}

/// The item a push of the decimal `value` leaves: minimal sign-magnitude, little-endian. `None`
/// when it is no decimal or its magnitude exceeds `limit` bytes.
pub(crate) fn decimal_scriptnum(value: &str, limit: usize) -> Option<Vec<u8>> {
    let digits = value.strip_prefix('-').unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|digit| digit.is_ascii_digit()) {
        return None;
    }
    Some(scriptnum(
        decimal_magnitude(digits, limit)?,
        value.starts_with('-'),
    ))
}

/// A little-endian magnitude as a minimal sign-magnitude Script number.
pub(crate) fn scriptnum(mut magnitude: Vec<u8>, negative: bool) -> Vec<u8> {
    while magnitude.last() == Some(&0) {
        magnitude.pop();
    }
    let sign = if negative { 0x80 } else { 0 };
    match magnitude.last_mut() {
        None => {}
        Some(last) if *last & 0x80 == 0 => *last |= sign,
        Some(_) => magnitude.push(sign),
    }
    magnitude
}

fn scriptnum_len(number: i64) -> usize {
    let magnitude = number.unsigned_abs();
    if magnitude == 0 {
        return 0;
    }
    let bytes = usize::try_from((u64::BITS - magnitude.leading_zeros()).div_ceil(8))
        .expect("an i64 has at most 8 bytes");
    // A set top bit needs an extra byte for the sign.
    bytes + usize::from(magnitude >> (bytes * 8 - 1) & 1 == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_canonical_pushes() {
        let none = |_: &str| 0;
        let size = |value: &str| Op::Push(value.into()).min_size(&none);
        assert_eq!(scriptnum_len(0), 0);
        assert_eq!(size("16"), 1);
        assert_eq!(size("-1"), 1);
        assert_eq!(size("17"), 2);
        assert_eq!(size("127"), 2);
        assert_eq!(size("128"), 3);
        assert_eq!(size("-255"), 3);
        // 2^63 needs a sign byte after its eight magnitude bytes.
        assert_eq!(size("9223372036854775808"), 10);
        assert_eq!(size("-9223372036854775809"), 10);
        assert_eq!(
            size("14474011154664524427946373126085988481658748083205070504932198000989141204997"),
            33
        );
        assert_eq!(size("0x"), 1);
        assert_eq!(size("0x10"), 1);
        assert_eq!(size("0x81"), 1);
        assert_eq!(size("0x00"), 2);
        assert_eq!(size(&format!("0x{}", "ab".repeat(76))), 78);
        assert_eq!(Op::Param("key".into()).min_size(&|_| 32), 33);
        assert_eq!(Op::Opcode(Opcode::Equal).min_size(&none), 1);
    }
}
