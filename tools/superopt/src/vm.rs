//! The pure subset of Arkade Script: stack shuffles, BigNum arithmetic, comparisons and
//! verification, executed on the top items of a stack whose lower part is unknown.

use std::rc::Rc;

use arkade_compiler::opcodes::Opcode;
use num_bigint::{BigInt, Sign};

pub type Item = Rc<[u8]>;

pub const MAX_ELEMENT_SIZE: usize = 520;
const MAX_INDEX_SIZE: usize = 4;

pub const SMALL_INTS: [Opcode; 17] = [
    Opcode::Int0,
    Opcode::Int1,
    Opcode::Int2,
    Opcode::Int3,
    Opcode::Int4,
    Opcode::Int5,
    Opcode::Int6,
    Opcode::Int7,
    Opcode::Int8,
    Opcode::Int9,
    Opcode::Int10,
    Opcode::Int11,
    Opcode::Int12,
    Opcode::Int13,
    Opcode::Int14,
    Opcode::Int15,
    Opcode::Int16,
];

/// Every opcode `step` executes besides the constants `OP_1NEGATE` and `SMALL_INTS`.
pub const OPCODES: [Opcode; 47] = [
    Opcode::Drop,
    Opcode::Drop2,
    Opcode::Dup,
    Opcode::Dup2,
    Opcode::Dup3,
    Opcode::Over,
    Opcode::Over2,
    Opcode::Nip,
    Opcode::Swap,
    Opcode::Swap2,
    Opcode::Rot,
    Opcode::Rot2,
    Opcode::Tuck,
    Opcode::IfDup,
    Opcode::Pick,
    Opcode::Roll,
    Opcode::Put,
    Opcode::Size,
    Opcode::Cat,
    Opcode::Equal,
    Opcode::EqualVerify,
    Opcode::Verify,
    Opcode::Add1,
    Opcode::Sub1,
    Opcode::Mul2,
    Opcode::Div2,
    Opcode::Negate,
    Opcode::Abs,
    Opcode::Not,
    Opcode::NotEqual0,
    Opcode::Add,
    Opcode::Sub,
    Opcode::Mul,
    Opcode::Div,
    Opcode::Mod,
    Opcode::Min,
    Opcode::Max,
    Opcode::BoolAnd,
    Opcode::BoolOr,
    Opcode::NumEqual,
    Opcode::NumEqualVerify,
    Opcode::NumNotEqual,
    Opcode::LessThan,
    Opcode::LessThanOrEqual,
    Opcode::GreaterThan,
    Opcode::GreaterThanOrEqual,
    Opcode::Within,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Halt {
    /// The script fails whatever lies below the known items.
    Fail,
    /// The opcode reached below the known items, so the result depends on the rest of the stack.
    Deep,
}

pub fn is_true(item: &[u8]) -> bool {
    match item.split_last() {
        None => false,
        Some((&last, rest)) => rest.iter().any(|&byte| byte != 0) || last & 0x7f != 0,
    }
}

pub fn decode(item: &[u8]) -> Result<BigInt, Halt> {
    if item.len() > MAX_ELEMENT_SIZE {
        return Err(Halt::Fail);
    }
    let Some((&last, rest)) = item.split_last() else {
        return Ok(BigInt::ZERO);
    };
    // A zero top byte is minimal only when it carries the sign for a byte with its high bit set.
    if last & 0x7f == 0 && rest.last().is_none_or(|byte| byte & 0x80 == 0) {
        return Err(Halt::Fail);
    }
    let mut magnitude = item.to_vec();
    magnitude[rest.len()] &= 0x7f;
    let sign = if last & 0x80 == 0 {
        Sign::Plus
    } else {
        Sign::Minus
    };
    Ok(BigInt::from_bytes_le(sign, &magnitude))
}

pub fn encode(number: &BigInt) -> Result<Item, Halt> {
    let (sign, mut bytes) = number.to_bytes_le();
    if sign == Sign::NoSign {
        return Ok(Rc::from([]));
    }
    let sign_bit = if sign == Sign::Minus { 0x80 } else { 0 };
    let last = bytes.len() - 1;
    if bytes[last] & 0x80 == 0 {
        bytes[last] |= sign_bit;
    } else {
        bytes.push(sign_bit);
    }
    if bytes.len() > MAX_ELEMENT_SIZE {
        return Err(Halt::Fail);
    }
    Ok(bytes.into())
}

fn pop(stack: &mut Vec<Item>) -> Result<Item, Halt> {
    stack.pop().ok_or(Halt::Deep)
}

fn pop_number(stack: &mut Vec<Item>) -> Result<BigInt, Halt> {
    decode(&pop(stack)?)
}

/// The operand of `OP_PICK`, `OP_ROLL` and `OP_PUT`, which the VM reads as a 4-byte number.
fn pop_index(stack: &mut Vec<Item>) -> Result<usize, Halt> {
    let item = pop(stack)?;
    if item.len() > MAX_INDEX_SIZE {
        return Err(Halt::Fail);
    }
    usize::try_from(decode(&item)?).map_err(|_| Halt::Fail)
}

fn push_number(stack: &mut Vec<Item>, number: &BigInt) -> Result<(), Halt> {
    stack.push(encode(number)?);
    Ok(())
}

fn push_bool(stack: &mut Vec<Item>, value: bool) {
    stack.push(if value { Rc::from([1]) } else { Rc::from([]) });
}

fn peek(stack: &[Item], depth: usize) -> Result<Item, Halt> {
    let index = stack.len().checked_sub(depth + 1).ok_or(Halt::Deep)?;
    Ok(Rc::clone(&stack[index]))
}

fn copy(stack: &mut Vec<Item>, depth: usize, count: usize) -> Result<(), Halt> {
    for _ in 0..count {
        stack.push(peek(stack, depth)?);
    }
    Ok(())
}

fn raise(stack: &mut Vec<Item>, depth: usize, count: usize) -> Result<(), Halt> {
    let index = stack.len().checked_sub(depth + 1).ok_or(Halt::Deep)?;
    for _ in 0..count {
        let item = stack.remove(index);
        stack.push(item);
    }
    Ok(())
}

fn verify(stack: &mut Vec<Item>) -> Result<(), Halt> {
    if is_true(&pop(stack)?) {
        Ok(())
    } else {
        Err(Halt::Fail)
    }
}

pub fn step(op: Opcode, stack: &mut Vec<Item>) -> Result<(), Halt> {
    if let Some(value) = SMALL_INTS.iter().position(|&small| small == op) {
        return push_number(stack, &BigInt::from(value));
    }
    match op {
        Opcode::Negate1 => push_number(stack, &BigInt::from(-1))?,
        Opcode::Drop => drop(pop(stack)?),
        Opcode::Drop2 => {
            if stack.len() < 2 {
                return Err(Halt::Deep);
            }
            stack.truncate(stack.len() - 2);
        }
        Opcode::Dup => copy(stack, 0, 1)?,
        Opcode::Dup2 => copy(stack, 1, 2)?,
        Opcode::Dup3 => copy(stack, 2, 3)?,
        Opcode::Over => copy(stack, 1, 1)?,
        Opcode::Over2 => copy(stack, 3, 2)?,
        Opcode::Nip => {
            let top = pop(stack)?;
            pop(stack)?;
            stack.push(top);
        }
        Opcode::Swap => raise(stack, 1, 1)?,
        Opcode::Swap2 => raise(stack, 3, 2)?,
        Opcode::Rot => raise(stack, 2, 1)?,
        Opcode::Rot2 => raise(stack, 5, 2)?,
        Opcode::Tuck => {
            let top = pop(stack)?;
            let below = pop(stack)?;
            stack.extend([Rc::clone(&top), below, top]);
        }
        Opcode::IfDup => {
            let top = peek(stack, 0)?;
            if is_true(&top) {
                stack.push(top);
            }
        }
        Opcode::Pick => {
            let depth = pop_index(stack)?;
            copy(stack, depth, 1)?;
        }
        Opcode::Roll => {
            let depth = pop_index(stack)?;
            raise(stack, depth, 1)?;
        }
        Opcode::Put => {
            let depth = pop_index(stack)?;
            let item = pop(stack)?;
            let index = stack.len().checked_sub(depth + 1).ok_or(Halt::Deep)?;
            stack[index] = item;
        }
        Opcode::Size => {
            let size = peek(stack, 0)?.len();
            push_number(stack, &BigInt::from(size))?;
        }
        Opcode::Cat => {
            let right = pop(stack)?;
            let left = pop(stack)?;
            if left.len() + right.len() > MAX_ELEMENT_SIZE {
                return Err(Halt::Fail);
            }
            stack.push([&*left, &*right].concat().into());
        }
        Opcode::Equal | Opcode::EqualVerify => {
            let equal = pop(stack)? == pop(stack)?;
            push_bool(stack, equal);
            if op == Opcode::EqualVerify {
                verify(stack)?;
            }
        }
        Opcode::Verify => verify(stack)?,
        Opcode::Add1
        | Opcode::Sub1
        | Opcode::Mul2
        | Opcode::Div2
        | Opcode::Negate
        | Opcode::Abs
        | Opcode::Not
        | Opcode::NotEqual0 => {
            let value = pop_number(stack)?;
            let zero = value.sign() == Sign::NoSign;
            let result = match op {
                Opcode::Add1 => value + 1,
                Opcode::Sub1 => value - 1,
                Opcode::Mul2 => value * 2,
                Opcode::Div2 => value / 2,
                Opcode::Negate => -value,
                Opcode::Abs => value.magnitude().clone().into(),
                Opcode::Not => BigInt::from(zero),
                _ => BigInt::from(!zero),
            };
            push_number(stack, &result)?;
        }
        Opcode::Within => {
            let max = pop_number(stack)?;
            let min = pop_number(stack)?;
            let value = pop_number(stack)?;
            push_bool(stack, min <= value && value < max);
        }
        _ => {
            let right = pop_number(stack)?;
            let left = pop_number(stack)?;
            let zero = BigInt::ZERO;
            let result = match op {
                Opcode::Add => left + right,
                Opcode::Sub => left - right,
                Opcode::Mul => left * right,
                Opcode::Div | Opcode::Mod if right == zero => return Err(Halt::Fail),
                Opcode::Div => left / right,
                Opcode::Mod => left % right,
                Opcode::Min => left.min(right),
                Opcode::Max => left.max(right),
                Opcode::BoolAnd => BigInt::from(left != zero && right != zero),
                Opcode::BoolOr => BigInt::from(left != zero || right != zero),
                Opcode::NumEqual | Opcode::NumEqualVerify => BigInt::from(left == right),
                Opcode::NumNotEqual => BigInt::from(left != right),
                Opcode::LessThan => BigInt::from(left < right),
                Opcode::LessThanOrEqual => BigInt::from(left <= right),
                Opcode::GreaterThan => BigInt::from(left > right),
                Opcode::GreaterThanOrEqual => BigInt::from(left >= right),
                _ => unreachable!("{op} is not in OPCODES"),
            };
            push_number(stack, &result)?;
            if op == Opcode::NumEqualVerify {
                verify(stack)?;
            }
        }
    }
    Ok(())
}

/// The stack `script` leaves, or `None` when it fails, with the most items it held above
/// where it started.
pub fn run(script: &[Opcode], stack: &[Item]) -> Result<(Option<Vec<Item>>, usize), Halt> {
    let mut items = stack.to_vec();
    let mut peak = 0;
    for &op in script {
        match step(op, &mut items) {
            Ok(()) => peak = peak.max(items.len().saturating_sub(stack.len())),
            Err(Halt::Fail) => return Ok((None, peak)),
            Err(Halt::Deep) => return Err(Halt::Deep),
        }
    }
    Ok((Some(items), peak))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn number(value: i64) -> Item {
        encode(&BigInt::from(value)).unwrap()
    }

    fn eval(script: &[Opcode], stack: &[i64]) -> Result<Option<Vec<i64>>, Halt> {
        let stack: Vec<Item> = stack.iter().map(|&value| number(value)).collect();
        let (result, _) = run(script, &stack)?;
        Ok(result.map(|items| {
            items
                .iter()
                .map(|item| i64::try_from(decode(item).unwrap()).unwrap())
                .collect()
        }))
    }

    #[test]
    fn numbers_use_minimal_sign_magnitude() {
        for (value, bytes) in [
            (0, &[][..]),
            (127, &[0x7f]),
            (-127, &[0xff]),
            (128, &[0x80, 0x00]),
            (-128, &[0x80, 0x80]),
            (256, &[0x00, 0x01]),
            (-32768, &[0x00, 0x80, 0x80]),
        ] {
            assert_eq!(&*number(value), bytes);
            assert_eq!(decode(bytes), Ok(BigInt::from(value)));
        }
        for bytes in [&[0x00][..], &[0x80], &[0x01, 0x00], &[0x7f, 0x80]] {
            assert_eq!(decode(bytes), Err(Halt::Fail), "{bytes:?}");
        }
    }

    #[test]
    fn results_past_the_element_size_fail() {
        let max = [&[0xff; MAX_ELEMENT_SIZE - 1][..], &[0x7f]].concat();
        let stack = [Item::from(max)];
        assert_eq!(run(&[Opcode::Add1], &stack).unwrap().0, None);
        assert!(run(&[Opcode::Sub1], &stack).unwrap().0.is_some());
    }

    #[test]
    fn shuffles_match_the_vm() {
        use Opcode::*;
        let stack = [1, 2, 3, 4, 5, 6];
        for (script, expected) in [
            (&[Rot][..], vec![1, 2, 3, 5, 6, 4]),
            (&[Rot2], vec![3, 4, 5, 6, 1, 2]),
            (&[Swap2], vec![1, 2, 5, 6, 3, 4]),
            (&[Over2], vec![1, 2, 3, 4, 5, 6, 3, 4]),
            (&[Dup3], vec![1, 2, 3, 4, 5, 6, 4, 5, 6]),
            (&[Tuck], vec![1, 2, 3, 4, 6, 5, 6]),
            (&[Nip], vec![1, 2, 3, 4, 6]),
            (&[Int2, Pick], vec![1, 2, 3, 4, 5, 6, 4]),
            (&[Int2, Roll], vec![1, 2, 3, 5, 6, 4]),
            (&[Int2, Put], vec![1, 2, 6, 4, 5]),
        ] {
            assert_eq!(eval(script, &stack), Ok(Some(expected)), "{script:?}");
        }
    }

    #[test]
    fn arithmetic_matches_the_vm() {
        use Opcode::*;
        for (script, stack, expected) in [
            (&[Sub][..], &[7, 10][..], Some(vec![-3])),
            (&[Div], &[-7, 2], Some(vec![-3])),
            (&[Mod], &[-7, 2], Some(vec![-1])),
            (&[Div], &[7, 0], None),
            (&[Within], &[5, 5, 6], Some(vec![1])),
            (&[Within], &[6, 5, 6], Some(vec![0])),
            (&[NumEqualVerify], &[9, 4, 5], None),
            (&[Negate1, Pick], &[1], None),
        ] {
            assert_eq!(eval(script, stack), Ok(expected), "{script:?}");
        }
    }

    #[test]
    fn reaching_below_the_known_items_is_not_a_failure() {
        assert_eq!(eval(&[Opcode::Add], &[1]), Err(Halt::Deep));
        assert_eq!(eval(&[Opcode::Int5, Opcode::Pick], &[1]), Err(Halt::Deep));
    }
}
