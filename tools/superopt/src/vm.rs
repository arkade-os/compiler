//! The subset of Arkade Script without branches or signatures, executed on the top items of
//! a stack whose lower part is unknown.

use std::sync::Arc;
use std::sync::LazyLock;

use arkade_compiler::opcodes::Opcode;
use num_bigint::{BigInt, Sign};

use crate::assets::{self, AssetId, AssetInput, AssetOutput, Control, Group, Packet};

pub type Item = Arc<[u8]>;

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

const OPCODES: [Opcode; 75] = [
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
    Opcode::Substr,
    Opcode::Left,
    Opcode::Right,
    Opcode::ReverseBytes,
    Opcode::Invert,
    Opcode::And,
    Opcode::Or,
    Opcode::Xor,
    Opcode::Bin2Num,
    Opcode::Num2Bin,
    Opcode::Sha256,
    Opcode::Ripemd160,
    Opcode::Sha1,
    Opcode::Hash160,
    Opcode::Hash256,
    Opcode::Txid,
    Opcode::TxWeight,
    Opcode::InspectVersion,
    Opcode::InspectLockTime,
    Opcode::InspectNumInputs,
    Opcode::InspectNumOutputs,
    Opcode::PushCurrentInputIndex,
    Opcode::InspectInputOutpoint,
    Opcode::InspectInputSequence,
    Opcode::InspectInputValue,
    Opcode::InspectInputScriptPubKey,
    Opcode::InspectOutputValue,
    Opcode::InspectOutputScriptPubKey,
];

/// Every opcode `step` executes besides the constants `OP_1NEGATE` and `SMALL_INTS`.
pub fn opcodes() -> impl Iterator<Item = Opcode> {
    OPCODES.into_iter().chain(assets::OPCODES)
}

/// One instruction of a script: an opcode, a push of an item that no opcode pushes, or a
/// placeholder.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Token {
    Op(Opcode),
    Push(Item),
    /// A push of an item that is only known when the contract is instantiated. Placeholders
    /// of one number push the same item.
    Param(usize),
}

impl From<Opcode> for Token {
    fn from(op: Opcode) -> Self {
        Token::Op(op)
    }
}

impl Token {
    /// The token that pushes `item`. The VM rejects a data push of an item an opcode pushes.
    pub fn push(item: &[u8]) -> Token {
        match item {
            [] => Opcode::Int0.into(),
            [0x81] => Opcode::Negate1.into(),
            [value @ 1..=16] => SMALL_INTS[usize::from(*value)].into(),
            _ => Token::Push(item.into()),
        }
    }

    /// The item a push of a constant leaves on the stack.
    pub fn pushed(&self) -> Option<Item> {
        let small = |op| SMALL_INTS.iter().position(|small| small == op);
        match self {
            Token::Param(_) => None,
            Token::Push(item) => Some(Item::clone(item)),
            Token::Op(Opcode::Negate1) => Some(Arc::from([0x81])),
            Token::Op(op) => small(op).map(|value| encode(&value.into()).expect("small")),
        }
    }

    /// The bytes the token takes in a script, or the least a placeholder can take.
    pub fn size(&self) -> usize {
        match self {
            Token::Op(_) | Token::Param(_) => 1,
            Token::Push(item) => match item.len() {
                len @ ..=75 => 1 + len,
                len @ ..=255 => 2 + len,
                len => 3 + len,
            },
        }
    }
}

/// A number prints in decimal and other bytes in hex, as the compiler's assembly spells them.
impl std::fmt::Display for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Token::Op(op) => f.write_str(op.name()),
            Token::Param(number) => write!(f, "<{number}>"),
            Token::Push(item) => match decode(item) {
                Ok(number) => write!(f, "{number}"),
                Err(_) => {
                    f.write_str("0x")?;
                    item.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
                }
            },
        }
    }
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Token::Op(op) => write!(f, "{op:?}"),
            Token::Push(_) | Token::Param(_) => write!(f, "Push({self})"),
        }
    }
}

/// The bytes `script` takes, which is what a rewrite saves.
pub fn size(script: &[Token]) -> usize {
    script.iter().map(Token::size).sum()
}

#[cfg(test)]
pub fn script(ops: &[Opcode]) -> Vec<Token> {
    ops.iter().map(|&op| op.into()).collect()
}

#[derive(Default)]
pub struct Coin {
    pub value: u64,
    pub script: Vec<u8>,
}

#[derive(Default)]
pub struct Input {
    pub txid: [u8; 32],
    pub vout: u32,
    pub sequence: u32,
    pub coin: Coin,
    /// The packets of the Arkade transaction that made the coin, when the operator has it.
    pub packets: Option<Vec<Packet>>,
}

/// The transaction a script runs in, as far as the modelled opcodes read it.
#[derive(Default)]
pub struct Env {
    pub version: u32,
    pub locktime: u32,
    pub current: usize,
    pub inputs: Vec<Input>,
    pub outputs: Vec<Coin>,
    pub groups: Vec<Group>,
    /// The packets of the extension output, the asset groups among them.
    pub packets: Vec<Packet>,
}

pub(crate) fn sha256(bytes: &[u8]) -> Vec<u8> {
    <sha2::Sha256 as sha2::Digest>::digest(bytes).to_vec()
}

fn ripemd160(bytes: &[u8]) -> Vec<u8> {
    <ripemd::Ripemd160 as ripemd::Digest>::digest(bytes).to_vec()
}

pub const HASHES: [Opcode; 5] = [
    Opcode::Sha256,
    Opcode::Ripemd160,
    Opcode::Sha1,
    Opcode::Hash160,
    Opcode::Hash256,
];

pub fn hash(op: Opcode, bytes: &[u8]) -> Vec<u8> {
    match op {
        Opcode::Sha256 => sha256(bytes),
        Opcode::Ripemd160 => ripemd160(bytes),
        Opcode::Sha1 => <sha1::Sha1 as sha1::Digest>::digest(bytes).to_vec(),
        Opcode::Hash160 => ripemd160(&sha256(bytes)),
        _ => sha256(&sha256(bytes)),
    }
}

impl Env {
    /// The transaction with an output that carries `groups` and `packets`.
    pub fn carrying(mut self, groups: Vec<Group>, mut packets: Vec<Packet>) -> Env {
        if !groups.is_empty() {
            packets.insert(0, assets::packet(&groups));
        }
        if !packets.is_empty() {
            let script = assets::extension(&packets);
            self.outputs.push(Coin { value: 0, script });
        }
        Env {
            groups,
            packets,
            ..self
        }
    }

    pub fn txid(&self) -> [u8; 32] {
        let hash = sha256(&sha256(&self.serialized()));
        hash.try_into().expect("a hash is 32 bytes")
    }

    /// Every item a script can read from the transaction. A test stack that never holds
    /// one of them cannot tell a comparison with it from a constant.
    pub fn items(&self) -> Vec<Item> {
        let reads = [
            Opcode::Txid,
            Opcode::TxWeight,
            Opcode::InspectVersion,
            Opcode::InspectLockTime,
            Opcode::InspectNumInputs,
            Opcode::InspectNumOutputs,
            Opcode::PushCurrentInputIndex,
        ];
        let inputs = [
            Opcode::InspectInputOutpoint,
            Opcode::InspectInputSequence,
            Opcode::InspectInputValue,
            Opcode::InspectInputScriptPubKey,
        ];
        let outputs = [
            Opcode::InspectOutputValue,
            Opcode::InspectOutputScriptPubKey,
        ];
        let indexed = |ops: &[Opcode], count: usize| -> Vec<(Opcode, Vec<Item>)> {
            let index = |index: usize| vec![encode(&BigInt::from(index)).expect("small")];
            (0..count)
                .flat_map(|at| ops.iter().map(move |&op| (op, index(at))))
                .collect()
        };
        let mut scripts: Vec<(Opcode, Vec<Item>)> =
            reads.iter().map(|&op| (op, Vec::new())).collect();
        scripts.extend(indexed(&inputs, self.inputs.len()));
        scripts.extend(indexed(&outputs, self.outputs.len()));
        // Asset and packet reads pop up to three small numbers and leave the rest.
        let small = |value: usize| encode(&BigInt::from(value)).expect("small");
        for operands in 0..27 {
            let stack = vec![
                small(operands / 9),
                small(operands / 3 % 3),
                small(operands % 3),
            ];
            scripts.extend(assets::OPCODES.map(|op| (op, stack.clone())));
        }
        scripts
            .into_iter()
            .flat_map(|(op, stack)| execute(op, &stack, self))
            .flatten()
            .collect()
    }

    /// The serialization without witnesses, which the transaction id and weight are of.
    fn serialized(&self) -> Vec<u8> {
        let count = |len: usize| u8::try_from(len).expect("test transactions are small");
        let compact = |len: usize| match u8::try_from(len) {
            Ok(short @ ..=0xfc) => vec![short],
            _ => [
                &[0xfd][..],
                &u16::try_from(len).expect("small").to_le_bytes(),
            ]
            .concat(),
        };
        let mut bytes = self.version.to_le_bytes().to_vec();
        bytes.push(count(self.inputs.len()));
        for input in &self.inputs {
            bytes.extend(input.txid);
            bytes.extend(input.vout.to_le_bytes());
            bytes.push(0);
            bytes.extend(input.sequence.to_le_bytes());
        }
        bytes.push(count(self.outputs.len()));
        for output in &self.outputs {
            bytes.extend(output.value.to_le_bytes());
            bytes.extend(compact(output.script.len()));
            bytes.extend(&output.script);
        }
        bytes.extend(self.locktime.to_le_bytes());
        bytes
    }
}

/// Transactions built from edge values. Rewrites are only tested against these, so two
/// reads that agree on all of them look interchangeable.
static ENVS: LazyLock<Vec<Env>> = LazyLock::new(|| {
    let state = std::cell::Cell::new(0x2545_f491_4f6c_dd1d_u64);
    let below = |bound: usize| {
        let mut next = state.get();
        next ^= next << 13;
        next ^= next >> 7;
        next ^= next << 17;
        state.set(next);
        usize::try_from(next >> 33).expect("31 bits fit in usize") % bound
    };
    let words = [
        0,
        1,
        2,
        3,
        127,
        128,
        144,
        65_536,
        499_999_999,
        500_000_000,
        0x7fff_ffff,
    ];
    let values = [0, 1, 2, 127, 128, 330, 546, 32_768, 2_100_000_000_000_000];
    let word = || words[below(words.len())];
    let fill = std::cell::Cell::new(0);
    let next = || {
        fill.set(fill.get() % 250 + 1);
        fill.get()
    };
    let coin = || {
        let fill = next();
        let script = match below(5) {
            0 => vec![0x6a, 0x01, fill],
            1 => [&[0x00, 0x14][..], &[fill; 20]].concat(),
            2 => [&[0x00, 0x20][..], &[fill; 32]].concat(),
            _ => [&[0x51, 0x20][..], &[fill; 32]].concat(),
        };
        let value = values[below(values.len())];
        Coin { value, script }
    };
    let short = |bound: usize| u16::try_from(below(bound)).expect("small");
    let amounts = [1, 2, 127, 128, 1000, 1 << 32, u64::MAX];
    let amount = || amounts[below(amounts.len())];
    let id = || AssetId {
        txid: [next(); 32],
        index: short(3),
    };
    // A packet holds an index once, and its inputs are all of one kind.
    let group = |groups: usize| {
        let (first, issued, intent) = (short(3), below(3) == 0, below(2) == 0);
        let outputs = (first..first + short(3) + u16::from(issued))
            .map(|vout| AssetOutput {
                vout,
                amount: amount(),
            })
            .collect();
        let input = |vin| AssetInput {
            intent: intent.then(|| [next(); 32]),
            vin,
            amount: amount(),
        };
        let control = match below(3) {
            0 => None,
            1 => Some(Control::Id(id())),
            _ => Some(Control::Group(short(groups))),
        };
        Group {
            id: (!issued).then(id),
            control: control.filter(|_| issued),
            metadata: (0..below(3))
                .map(|_| (vec![next()], vec![next(); 2]))
                .collect(),
            inputs: (first..first + short(3) * u16::from(!issued))
                .map(input)
                .collect(),
            outputs,
        }
    };
    // The operator's parser rejects an extension that ends in an empty packet.
    let packets = || -> Vec<Packet> {
        (1..=3)
            .filter(|_| below(2) == 0)
            .map(|kind| (kind, vec![kind; 1 + below(3)]))
            .collect()
    };
    let env = || {
        let inputs: Vec<Input> = (0..=below(3))
            .map(|_| Input {
                txid: [fill.get() + 1; 32],
                vout: word(),
                sequence: word(),
                coin: coin(),
                packets: (below(3) > 0).then(packets),
            })
            .collect();
        let groups = below(4);
        Env {
            version: word(),
            locktime: word(),
            current: below(inputs.len()),
            inputs,
            outputs: (0..below(4)).map(|_| coin()).collect(),
            ..Env::default()
        }
        .carrying((0..groups).map(|_| group(groups)).collect(), packets())
    };
    (0..16).map(|_| env()).collect()
});

pub fn envs() -> &'static [Env] {
    &ENVS
}

/// The transaction for the `index`th test stack.
pub fn env(index: usize) -> &'static Env {
    &ENVS[index % ENVS.len()]
}

/// What a script runs in besides its stack: a transaction, and the test stack's number,
/// which decides the items its placeholders push.
#[derive(Clone, Copy)]
pub struct World<'a> {
    pub env: &'a Env,
    index: usize,
}

impl<'a> From<&'a Env> for World<'a> {
    fn from(env: &'a Env) -> Self {
        World { env, index: 0 }
    }
}

pub fn world(index: usize) -> World<'static> {
    World {
        env: env(index),
        index,
    }
}

impl World<'_> {
    /// The item a placeholder pushes. In the first world placeholders push different items
    /// that no test stack holds, which is what a proof by moves needs.
    fn param(&self, number: usize) -> Item {
        let tag = number.to_le_bytes();
        if self.index == 0 {
            return [b"<", &tag[..], b">"].concat().into();
        }
        let seed = u64::from_le_bytes(tag) ^ (self.index as u64).rotate_left(32);
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        state ^= state >> 29;
        state = state.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let (pick, fill) = ((state >> 40) % 12, state.to_le_bytes()[1]);
        match pick {
            0 => Arc::from([]),
            1 => Arc::from([1]),
            2 => Arc::from([2]),
            3 => Arc::from([0x81]),
            4 => Arc::from([0]),
            5 => Arc::from([0, 0x80]),
            6 => Arc::from([fill | 1]),
            7 => Arc::from([fill, 1]),
            8 => Arc::from([fill | 1; 20]),
            9 => Arc::from([fill | 1; 32]),
            10 => Arc::from([2; 33]),
            _ => Arc::from([fill | 1; MAX_ELEMENT_SIZE]),
        }
    }
}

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
        return Ok(Arc::from([]));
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

pub(crate) fn pop(stack: &mut Vec<Item>) -> Result<Item, Halt> {
    stack.pop().ok_or(Halt::Deep)
}

fn pop_number(stack: &mut Vec<Item>) -> Result<BigInt, Halt> {
    decode(&pop(stack)?)
}

/// An operand the VM reads as a 4-byte number, as it does every index.
pub(crate) fn pop_int(stack: &mut Vec<Item>) -> Result<i64, Halt> {
    let item = pop(stack)?;
    if item.len() > MAX_INDEX_SIZE {
        return Err(Halt::Fail);
    }
    Ok(i64::try_from(decode(&item)?).expect("4 bytes fit in 64 bits"))
}

fn pop_index(stack: &mut Vec<Item>) -> Result<usize, Halt> {
    usize::try_from(pop_int(stack)?).map_err(|_| Halt::Fail)
}

pub(crate) fn push_number(stack: &mut Vec<Item>, number: &BigInt) -> Result<(), Halt> {
    stack.push(encode(number)?);
    Ok(())
}

fn push_bool(stack: &mut Vec<Item>, value: bool) {
    stack.push(if value { Arc::from([1]) } else { Arc::from([]) });
}

fn peek(stack: &[Item], depth: usize) -> Result<Item, Halt> {
    let index = stack.len().checked_sub(depth + 1).ok_or(Halt::Deep)?;
    Ok(Arc::clone(&stack[index]))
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

/// The witness program and version of a script pubkey, or its hash and -1.
fn push_script(stack: &mut Vec<Item>, script: &[u8]) -> Result<(), Halt> {
    let version = match script {
        [0, len, program @ ..] | [0x51..=0x60, len, program @ ..]
            if (2..=40).contains(&program.len()) && usize::from(*len) == program.len() =>
        {
            stack.push(program.into());
            i32::from(script[0].saturating_sub(0x50))
        }
        _ => {
            stack.push(sha256(script).into());
            -1
        }
    };
    push_number(stack, &BigInt::from(version))
}

/// The number that `bytes` encode once redundant top bytes are dropped.
fn minimal(bytes: &[u8]) -> Result<Item, Halt> {
    let Some((&last, rest)) = bytes.split_last() else {
        return Ok(Arc::from([]));
    };
    let mut magnitude = [rest, &[last & 0x7f]].concat();
    magnitude.truncate(
        magnitude
            .iter()
            .rposition(|&byte| byte != 0)
            .map_or(0, |at| at + 1),
    );
    let magnitude = BigInt::from_bytes_le(Sign::Plus, &magnitude);
    encode(&if last & 0x80 == 0 {
        magnitude
    } else {
        -magnitude
    })
}

/// `number` in `size` bytes, with the sign in the top bit of the last.
fn fixed(number: &BigInt, size: usize) -> Result<Item, Halt> {
    let mut bytes = number.magnitude().to_bytes_le();
    bytes.truncate(
        bytes
            .iter()
            .rposition(|&byte| byte != 0)
            .map_or(0, |at| at + 1),
    );
    if size > MAX_ELEMENT_SIZE || encode(number)?.len() > size {
        return Err(Halt::Fail);
    }
    bytes.resize(size, 0);
    if number.sign() == Sign::Minus {
        bytes[size - 1] |= 0x80;
    }
    Ok(bytes.into())
}

pub fn step(token: &Token, stack: &mut Vec<Item>, world: World) -> Result<(), Halt> {
    match token {
        Token::Op(op) => return opcode(*op, stack, world.env),
        Token::Push(item) => stack.push(Item::clone(item)),
        Token::Param(number) => stack.push(world.param(*number)),
    }
    Ok(())
}

/// The items one opcode leaves in place of `stack`, when it succeeds on it.
fn execute(op: Opcode, stack: &[Item], env: &Env) -> Option<Vec<Item>> {
    let mut items = stack.to_vec();
    opcode(op, &mut items, env).ok().map(|()| items)
}

fn opcode(op: Opcode, stack: &mut Vec<Item>, env: &Env) -> Result<(), Halt> {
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
            stack.extend([Arc::clone(&top), below, top]);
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
        op if HASHES.contains(&op) => {
            let bytes = pop(stack)?;
            stack.push(hash(op, &bytes).into());
        }
        Opcode::Substr | Opcode::Left | Opcode::Right => {
            let count = pop_index(stack)?;
            let begin = if op == Opcode::Substr {
                pop_index(stack)?
            } else {
                0
            };
            let bytes = pop(stack)?;
            let end = begin.checked_add(count).filter(|&end| end <= bytes.len());
            let end = end.ok_or(Halt::Fail)?;
            stack.push(match op {
                Opcode::Right => bytes[bytes.len() - count..].into(),
                _ => bytes[begin..end].into(),
            });
        }
        Opcode::ReverseBytes => {
            let bytes = pop(stack)?;
            stack.push(bytes.iter().rev().copied().collect());
        }
        Opcode::Invert => {
            let bytes = pop(stack)?;
            stack.push(bytes.iter().map(|byte| !byte).collect());
        }
        Opcode::And | Opcode::Or | Opcode::Xor => {
            let (right, left) = (pop(stack)?, pop(stack)?);
            if left.len() != right.len() {
                return Err(Halt::Fail);
            }
            let bit = |(left, right): (&u8, &u8)| match op {
                Opcode::And => left & right,
                Opcode::Or => left | right,
                _ => left ^ right,
            };
            stack.push(left.iter().zip(right.iter()).map(bit).collect());
        }
        Opcode::Bin2Num => {
            let bytes = pop(stack)?;
            stack.push(minimal(&bytes)?);
        }
        Opcode::Num2Bin => {
            let size = pop_index(stack)?;
            let number = pop_number(stack)?;
            stack.push(fixed(&number, size)?);
        }
        Opcode::Txid => stack.push(env.txid().into()),
        Opcode::TxWeight => push_number(stack, &BigInt::from(env.serialized().len() * 4))?,
        Opcode::InspectVersion => push_number(stack, &BigInt::from(env.version))?,
        Opcode::InspectLockTime => push_number(stack, &BigInt::from(env.locktime))?,
        Opcode::InspectNumInputs => push_number(stack, &BigInt::from(env.inputs.len()))?,
        Opcode::InspectNumOutputs => push_number(stack, &BigInt::from(env.outputs.len()))?,
        Opcode::PushCurrentInputIndex => push_number(stack, &BigInt::from(env.current))?,
        Opcode::InspectInputOutpoint
        | Opcode::InspectInputSequence
        | Opcode::InspectInputValue
        | Opcode::InspectInputScriptPubKey => {
            let input = env.inputs.get(pop_index(stack)?).ok_or(Halt::Fail)?;
            match op {
                Opcode::InspectInputOutpoint => {
                    stack.push(input.txid.into());
                    push_number(stack, &BigInt::from(input.vout))?;
                }
                Opcode::InspectInputSequence => {
                    push_number(stack, &BigInt::from(input.sequence))?;
                }
                Opcode::InspectInputValue => push_number(stack, &BigInt::from(input.coin.value))?,
                _ => push_script(stack, &input.coin.script)?,
            }
        }
        Opcode::InspectOutputValue | Opcode::InspectOutputScriptPubKey => {
            let output = env.outputs.get(pop_index(stack)?).ok_or(Halt::Fail)?;
            if op == Opcode::InspectOutputValue {
                push_number(stack, &BigInt::from(output.value))?;
            } else {
                push_script(stack, &output.script)?;
            }
        }
        op if assets::OPCODES.contains(&op) => assets::step(op, stack, env)?,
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
pub fn run<'a>(
    script: &[Token],
    stack: &[Item],
    world: impl Into<World<'a>>,
) -> Result<(Option<Vec<Item>>, usize), Halt> {
    let world = world.into();
    let mut items = stack.to_vec();
    let mut peak = 0;
    for token in script {
        match step(token, &mut items, world) {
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
        let (result, _) = run(&super::script(script), &stack, env(0))?;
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
    fn a_push_is_an_opcode_where_one_pushes_the_item() {
        assert_eq!(Token::push(&[]), Opcode::Int0.into());
        assert_eq!(Token::push(&[16]), Opcode::Int16.into());
        assert_eq!(Token::push(&[0x81]), Opcode::Negate1.into());
        for (item, size, spelled) in [
            (&[17][..], 2, "17"),
            (&[0], 2, "0x00"),
            (&[0x80, 0], 3, "128"),
            (&[9; 75], 76, ""),
            (&[9; 76], 78, ""),
            (&[9; 256], 259, ""),
        ] {
            let token = Token::push(item);
            assert_eq!(token.size(), size);
            assert_eq!(token.pushed().as_deref(), Some(item));
            assert!(token.to_string().starts_with(spelled), "{token}");
            assert_eq!(run(&[token], &[], env(0)).unwrap().0.unwrap()[0][..], *item);
        }
    }

    #[test]
    fn results_past_the_element_size_fail() {
        let max = [&[0xff; MAX_ELEMENT_SIZE - 1][..], &[0x7f]].concat();
        let stack = [Item::from(max)];
        let run = |op: Opcode| run(&[op.into()], &stack, env(0)).unwrap().0;
        assert_eq!(run(Opcode::Add1), None);
        assert!(run(Opcode::Sub1).is_some());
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
    fn introspection_reads_the_transaction() {
        use Opcode::*;
        let coin = |value, script: &[u8]| Coin {
            value,
            script: script.to_vec(),
        };
        let env = Env {
            version: 3,
            locktime: 7,
            current: 0,
            inputs: vec![Input {
                txid: [9; 32],
                vout: 1,
                sequence: 2,
                coin: coin(5, &[0x6a]),
                packets: None,
            }],
            outputs: vec![coin(6, &[&[0x51, 0x20][..], &[4; 32]].concat())],
            ..Env::default()
        };
        let items = |script: &[Opcode]| run(&super::script(script), &[], &env).unwrap().0;
        let numbers = |script| -> Vec<Vec<u8>> {
            items(script)
                .unwrap()
                .iter()
                .map(|item| item.to_vec())
                .collect()
        };
        assert_eq!(numbers(&[InspectVersion, InspectLockTime]), [[3], [7]]);
        assert_eq!(
            numbers(&[InspectNumInputs, Int0, InspectInputValue]),
            [[1], [5]]
        );
        assert_eq!(
            numbers(&[Int0, InspectOutputScriptPubKey]),
            [vec![4; 32], vec![1]]
        );
        assert_eq!(numbers(&[Int0, InspectInputScriptPubKey])[1], [0x81]);
        assert_eq!(items(&[Int1, InspectInputValue]), None);
        assert_eq!(
            numbers(&[Int0, Sha256, Sha256, Int0, Hash256, Equal]),
            [[1]]
        );
    }

    #[test]
    fn byte_opcodes_slice_combine_and_convert() {
        use Opcode::*;
        let bytes = |script: &[Opcode], stack: &[&[u8]]| {
            let stack: Vec<Item> = stack.iter().map(|&item| item.into()).collect();
            let result = run(&super::script(script), &stack, env(0)).unwrap().0;
            result.map(|items| items.iter().map(|item| item.to_vec()).collect::<Vec<_>>())
        };
        assert_eq!(
            bytes(&[Int1, Int2, Substr], &[&[1, 2, 3, 4]]),
            Some(vec![vec![2, 3]])
        );
        assert_eq!(bytes(&[Int3, Int2, Substr], &[&[1, 2, 3, 4]]), None);
        assert_eq!(bytes(&[Int1, Left], &[&[1, 2, 3]]), Some(vec![vec![1]]));
        assert_eq!(bytes(&[Int1, Right], &[&[1, 2, 3]]), Some(vec![vec![3]]));
        assert_eq!(
            bytes(&[ReverseBytes, Invert], &[&[1, 2]]),
            Some(vec![vec![0xfd, 0xfe]])
        );
        assert_eq!(bytes(&[Xor], &[&[3, 5], &[1, 1]]), Some(vec![vec![2, 4]]));
        assert_eq!(bytes(&[And], &[&[3], &[1, 1]]), None);
        assert_eq!(bytes(&[Bin2Num], &[&[5, 0, 0x80]]), Some(vec![vec![0x85]]));
        assert_eq!(bytes(&[Bin2Num], &[&[0, 0x80]]), Some(vec![vec![]]));
        assert_eq!(
            bytes(&[Bin2Num], &[&[0x80, 0, 0]]),
            Some(vec![vec![0x80, 0]])
        );
        assert_eq!(
            bytes(&[Int3, Num2Bin], &[&[0x85]]),
            Some(vec![vec![5, 0, 0x80]])
        );
        assert_eq!(
            bytes(&[Int2, Num2Bin], &[&[0x80, 0]]),
            Some(vec![vec![0x80, 0]])
        );
        assert_eq!(bytes(&[Int1, Num2Bin], &[&[0x80, 0]]), None);
        assert_eq!(bytes(&[Int0, Num2Bin], &[&[]]), Some(vec![vec![]]));
    }

    #[test]
    fn reaching_below_the_known_items_is_not_a_failure() {
        assert_eq!(eval(&[Opcode::Add], &[1]), Err(Halt::Deep));
        assert_eq!(eval(&[Opcode::Int5, Opcode::Pick], &[1]), Err(Halt::Deep));
    }
}
