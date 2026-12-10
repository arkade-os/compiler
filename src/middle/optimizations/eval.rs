//! Opcodes on literals, as the VM runs them. `None` when the result is not certain: the opcode
//! may fail (division by zero, a non-minimal number), reads the transaction, or is not modelled.
// LIMITATION: numbers outside i128 are not folded, though the VM allows 520-byte numbers; widen
// to a bignum if contracts fold such constants.

use crate::middle::ir::Literal;
use crate::vm::assembly::Op;
use crate::vm::Opcode;

pub(crate) fn eval(opcode: Opcode, args: &[Literal]) -> Option<Literal> {
    use Opcode::{
        Abs, Add, Add1, BoolAnd, BoolOr, Cat, Div, Equal, GreaterThan, GreaterThanOrEqual, LShift,
        LessThan, LessThanOrEqual, Max, Min, Mod, Mul, Negate, Not, NotEqual0, Num2Bin, NumEqual,
        NumNotEqual, RShift, Size, Sub, Sub1, Within,
    };
    if let ([left, right], Equal) = (args, opcode) {
        return Some(boolean(bytes(left)? == bytes(right)?));
    }
    if let ([item], Size) = (args, opcode) {
        return Some(Literal::Int(bytes(item)?.len().to_string()));
    }
    if let ([left, right], Cat) = (args, opcode) {
        let joined = [bytes(left)?, bytes(right)?].concat();
        return (joined.len() <= MAX_ELEMENT).then_some(Literal::Bytes(joined));
    }
    if let ([value, size], Num2Bin) = (args, opcode) {
        return num2bin(number(value)?, usize::try_from(number(size)?).ok()?);
    }
    let numbers = args.iter().map(number).collect::<Option<Vec<i128>>>()?;
    let result = match (opcode, &numbers[..]) {
        (Add1, &[n]) => n.checked_add(1)?,
        (Sub1, &[n]) => n.checked_sub(1)?,
        (Negate, &[n]) => n.checked_neg()?,
        (Abs, &[n]) => n.checked_abs()?,
        (Not, &[n]) => i128::from(n == 0),
        (NotEqual0, &[n]) => i128::from(n != 0),
        (Add, &[a, b]) => a.checked_add(b)?,
        (Sub, &[a, b]) => a.checked_sub(b)?,
        (Mul, &[a, b]) => a.checked_mul(b)?,
        (Div, &[a, b]) => a.checked_div(b)?,
        (Mod, &[a, b]) => a.checked_rem(b)?,
        (Min, &[a, b]) => a.min(b),
        (Max, &[a, b]) => a.max(b),
        (BoolAnd, &[a, b]) => i128::from(a != 0 && b != 0),
        (BoolOr, &[a, b]) => i128::from(a != 0 || b != 0),
        (NumEqual, &[a, b]) => i128::from(a == b),
        (NumNotEqual, &[a, b]) => i128::from(a != b),
        (LessThan, &[a, b]) => i128::from(a < b),
        (LessThanOrEqual, &[a, b]) => i128::from(a <= b),
        (GreaterThan, &[a, b]) => i128::from(a > b),
        (GreaterThanOrEqual, &[a, b]) => i128::from(a >= b),
        (Within, &[n, min, max]) => i128::from(min <= n && n < max),
        // The count is a 4-byte number; a left shift that loses bits overflows.
        (LShift | RShift, &[_, count]) if !(0..=i128::from(i32::MAX)).contains(&count) => {
            return None
        }
        (LShift, &[0, _]) => 0,
        (LShift, &[a, count]) => {
            let shifted = a.checked_shl(u32::try_from(count).ok()?)?;
            (shifted >> count == a).then_some(shifted)?
        }
        // Arithmetic, rounding toward negative infinity.
        (RShift, &[a, count]) => a >> count.min(127),
        _ => return None,
    };
    Some(Literal::Int(result.to_string()))
}

const MAX_ELEMENT: usize = 520;

/// `n` padded to `size` bytes with its sign moved to the last.
fn num2bin(n: i128, size: usize) -> Option<Literal> {
    if size > MAX_ELEMENT {
        return None;
    }
    let mut padded = bytes(&Literal::Int(n.to_string()))?;
    if padded.len() > size {
        return None;
    }
    let negative = padded.last().is_some_and(|last| last & 0x80 != 0);
    if let Some(last) = padded.last_mut() {
        *last &= 0x7f;
    }
    padded.resize(size, 0);
    if let (true, Some(last)) = (negative, padded.last_mut()) {
        *last |= 0x80;
    }
    Some(Literal::Bytes(padded))
}

/// Whether `literal` is the 0 or 1 an `OP_IF` or `OP_VERIFY` takes without question.
pub(crate) fn truth(literal: &Literal) -> Option<bool> {
    match number(literal)? {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

fn boolean(value: bool) -> Literal {
    Literal::Int(i128::from(value).to_string())
}

/// The bytes a push of `literal` takes in a script.
pub(crate) fn push_size(literal: &Literal) -> usize {
    let op = match literal {
        Literal::Int(number) => Op::Push(number.clone()),
        Literal::Bytes(bytes) if bytes.is_empty() => return 1,
        Literal::Bytes(bytes) => {
            let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            Op::Push(format!("0x{hex}"))
        }
    };
    op.min_size(&|_| 0)
}

fn number(literal: &Literal) -> Option<i128> {
    match literal {
        Literal::Int(number) => number.parse().ok(),
        Literal::Bytes(bytes) => decode(bytes),
    }
}

/// The literal spelling of the item a push of `literal` leaves: a number where the item is one.
pub(crate) fn canonical(literal: &Literal) -> Literal {
    match bytes(literal) {
        Some(item) => match decode(&item) {
            Some(n) => Literal::Int(n.to_string()),
            None => Literal::Bytes(item),
        },
        None => literal.clone(),
    }
}

/// The item a push of `literal` leaves: a number in minimal sign-magnitude form.
fn bytes(literal: &Literal) -> Option<Vec<u8>> {
    let n = match literal {
        Literal::Bytes(bytes) => return Some(bytes.clone()),
        Literal::Int(number) => number.parse::<i128>().ok()?,
    };
    let mut magnitude = n.unsigned_abs().to_le_bytes().to_vec();
    while magnitude.last() == Some(&0) {
        magnitude.pop();
    }
    let sign = if n < 0 { 0x80 } else { 0 };
    match magnitude.last_mut() {
        None => {}
        Some(last) if *last & 0x80 == 0 => *last |= sign,
        Some(_) => magnitude.push(sign),
    }
    Some(magnitude)
}

/// A minimally encoded number of at most 16 bytes.
fn decode(bytes: &[u8]) -> Option<i128> {
    let Some((&last, rest)) = bytes.split_last() else {
        return Some(0);
    };
    if bytes.len() > 16 || (last & 0x7f == 0 && rest.last().is_none_or(|byte| byte & 0x80 == 0)) {
        return None;
    }
    let mut magnitude = [0; 16];
    magnitude[..bytes.len()].copy_from_slice(bytes);
    magnitude[rest.len()] &= 0x7f;
    let magnitude = i128::try_from(u128::from_le_bytes(magnitude)).ok()?;
    Some(if last & 0x80 == 0 {
        magnitude
    } else {
        -magnitude
    })
}
