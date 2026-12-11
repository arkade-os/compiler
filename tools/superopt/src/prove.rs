//! Proves a rewrite with an SMT solver. Both sides run on symbolic items, and the solver is
//! asked for items on which one side fails and the other does not, or the stacks differ.
//!
//! Items are an uninterpreted sort. Numbers enter through `isnum` and `val`, and every fact
//! asserted about them holds in the VM, so `unsat` is a proof. `sat` is not a disproof: the
//! facts leave out most of what the VM knows about bytes.

use std::collections::BTreeSet;
use std::io::Write;
use std::process::{Command, Stdio};

use arkade_compiler::vm::Opcode;
use num_bigint::BigInt;

use crate::search::{Domain, MAX_DEPTH};
use crate::smt::{self, Bool, Int, Item};
use crate::vm::{self, Token, MAX_ELEMENT_SIZE, SMALL_INTS};

const PRELUDE: &str = "\
(set-option :timeout 5000)
(declare-sort Item 0)
(declare-fun isnum (Item) Bool)
(declare-fun val (Item) Int)
(declare-fun truthy (Item) Bool)
(declare-fun size (Item) Int)
(declare-fun nsize (Int) Int)
(declare-fun enc (Int) Item)
(declare-fun cat (Item Item) Item)
(declare-const MAX Int)
(declare-fun substr (Item Int Int) Item)
(declare-fun rev (Item) Item)
(declare-fun inv (Item) Item)
(declare-fun band (Item Item) Item)
(declare-fun bor (Item Item) Item)
(declare-fun bxor (Item Item) Item)
(declare-fun b2n (Item) Int)
(declare-fun n2b (Int Int) Item)
(declare-fun checksig_ok (Item Item) Bool)
(declare-fun checksig (Item Item) Bool)
(declare-fun checksigfromstack_ok (Item Item Item) Bool)
(declare-fun checksigfromstack (Item Item Item) Bool)
(declare-fun packet_ok (Item) Bool)
(declare-fun packet (Item) Item)
(declare-fun packet_found (Item) Bool)
(declare-fun inputpacket_ok (Item Item) Bool)
(declare-fun inputpacket (Item Item) Item)
(declare-fun inputpacket_found (Item Item) Bool)
(declare-fun param (Int) Item)
(declare-fun bytes (Int) Item)
(declare-fun code (Item) Int)
(declare-fun sha256 (Item) Item)
(declare-fun ripemd160 (Item) Item)
(declare-fun sha1 (Item) Item)
(declare-const txid Item)
(declare-const weight Int)
(declare-const version Int)
(declare-const locktime Int)
(declare-const inputs Int)
(declare-const outputs Int)
(declare-const current Int)
(declare-fun in_txid (Int) Item)
(declare-fun in_vout (Int) Int)
(declare-fun in_sequence (Int) Int)
(declare-fun in_value (Int) Int)
(declare-fun in_value_ok (Int) Bool)
(declare-fun in_program (Int) Item)
(declare-fun in_version (Int) Int)
(declare-fun in_script_ok (Int) Bool)
(declare-fun out_value (Int) Int)
(declare-fun out_value_ok (Int) Bool)
(declare-fun out_program (Int) Item)
(declare-fun out_version (Int) Int)
(declare-fun out_script_ok (Int) Bool)
(declare-const assets Bool)
(declare-const groups Int)
(declare-fun group_id_ok (Int) Bool)
(declare-fun group_txid (Int) Item)
(declare-fun group_gidx (Int) Int)
(declare-fun ctrl_ok (Int) Bool)
(declare-fun ctrl_txid (Int) Item)
(declare-fun ctrl_gidx (Int) Int)
(declare-fun ctrl_found (Int) Bool)
(declare-fun metadata_ok (Int) Bool)
(declare-fun metadata (Int) Item)
(declare-fun group_in_count (Int) Int)
(declare-fun group_out_count (Int) Int)
(declare-fun group_in_sum (Int) Int)
(declare-fun group_out_sum (Int) Int)
(declare-fun group_out_vout (Int Int) Int)
(declare-fun group_out_amount (Int Int) Int)
(declare-fun find_ok (Item Int) Bool)
(declare-fun find (Item Int) Int)
(declare-fun find_found (Item Int) Bool)
(declare-fun in_asset_count (Int) Int)
(declare-fun in_asset_ok (Int Int) Bool)
(declare-fun in_asset_txid (Int Int) Item)
(declare-fun in_asset_gidx (Int Int) Int)
(declare-fun in_asset_amount (Int Int) Int)
(declare-fun in_lookup_ok (Int Item Int) Bool)
(declare-fun in_lookup (Int Item Int) Int)
(declare-fun in_lookup_found (Int Item Int) Bool)
(declare-fun out_asset_count (Int) Int)
(declare-fun out_asset_ok (Int Int) Bool)
(declare-fun out_asset_txid (Int Int) Item)
(declare-fun out_asset_gidx (Int Int) Int)
(declare-fun out_asset_amount (Int Int) Int)
(declare-fun out_lookup_ok (Int Item Int) Bool)
(declare-fun out_lookup (Int Item Int) Int)
(declare-fun out_lookup_found (Int Item Int) Bool)
(define-fun tdiv ((a Int) (b Int)) Int
  (ite (>= a 0)
    (ite (> b 0) (div a b) (- (div a (- b))))
    (ite (> b 0) (- (div (- a) b)) (div (- a) (- b)))))
";

/// What a rewrite needs to know about one item it reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Bytes,
    Num,
    Bool,
}

/// What a rewrite assumes: a kind for each item it reads, bottom first, and whether every
/// result is taken to fit in an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assumption {
    pub kinds: Vec<Kind>,
    pub fits: bool,
}

impl Assumption {
    fn uniform(domain: Domain, depth: usize) -> Self {
        let (kind, fits) = match domain {
            Domain::Bytes => (Kind::Bytes, false),
            Domain::Num => (Kind::Num, false),
            Domain::Int => (Kind::Num, true),
            Domain::Bool => (Kind::Bool, true),
        };
        Assumption {
            kinds: vec![kind; depth],
            fits,
        }
    }
}

impl std::fmt::Display for Assumption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut needs = Vec::new();
        for (depth, kind) in self.kinds.iter().rev().enumerate() {
            let what = match kind {
                Kind::Bytes => continue,
                Kind::Num => "a number",
                Kind::Bool => "0 or 1",
            };
            needs.push(format!("item {depth} from the top is {what}"));
        }
        if self.fits {
            needs.push("no result outgrows an item".to_string());
        }
        f.write_str(&needs.join(", "))
    }
}

#[derive(Clone)]
enum Slot {
    Const(i64),
    /// A number that is known to fit in an item.
    Num(Int),
    /// An item about which nothing is known.
    Raw(Item),
}

enum Stop {
    Deep,
    Unsupported(Opcode),
}

const MAX_SATOSHI: u64 = 2_100_000_000_000_000;

fn literal(value: impl Into<BigInt>) -> Int {
    Int::literal(value)
}

/// `fact`, or nothing or its negation while a test mutates the fact `name`.
#[cfg_attr(not(test), allow(unused_variables))]
fn fact(name: &'static str, fact: Bool) -> Bool {
    #[cfg(test)]
    if let Some((mutant, negated)) = tests::MUTANT.get() {
        if mutant == name {
            return if negated {
                fact.not()
            } else {
                Bool::constant(true)
            };
        }
    }
    fact
}

/// How a number relates to the size of its encoding, as far as one and two bytes.
fn size_facts(number: &Int, size: &Int) -> Bool {
    let (one, two) = (literal(1), literal(2));
    Bool::and(&[
        fact("number size not negative", literal(0).le(size)),
        fact(
            "number size at most 520",
            size.le(&literal(MAX_ELEMENT_SIZE)),
        ),
        fact("only 0 is empty", number.is(0).iff(&size.is(0))),
        fact(
            "one byte",
            number.abs().le(&literal(127)).iff(&size.le(&one)),
        ),
        fact(
            "two bytes",
            number.abs().le(&literal(32767)).iff(&size.le(&two)),
        ),
    ])
}

struct Machine<'a> {
    /// Whether results are assumed to fit in an item.
    fits: bool,
    stack: Vec<Slot>,
    /// Conditions that all hold exactly when the script succeeds.
    ok: Vec<Bool>,
    facts: &'a mut BTreeSet<Bool>,
    /// Item terms, which are pairwise equal when they encode the same number.
    items: &'a mut BTreeSet<Item>,
}

impl Machine<'_> {
    fn bounded(&self) -> bool {
        !self.fits
    }

    fn in_range(&self, number: &Int) -> Bool {
        if !self.bounded() {
            return Bool::constant(true);
        }
        let max = Int::named("MAX");
        Bool::and(&[max.neg().le(number), number.le(&max)])
    }

    /// Asserts what holds for every item, for a term that is an item whenever `exists` holds.
    /// An unguarded fact about a term the VM never builds would rule out the inputs on which
    /// the script fails, and the solver would then prove anything about them.
    fn know(&mut self, item: &Item, exists: &Bool) {
        if !self.items.insert(item.clone()) {
            return;
        }
        let (value, size) = (item.val(), item.size());
        let number = Bool::and(&[
            fact("number in range", self.in_range(&value)),
            fact("number truth", item.truthy().iff(&value.is(0).not())),
            size_facts(&value, &size),
        ]);
        self.facts.insert(
            exists.implies(&Bool::and(&[
                fact("item size not negative", literal(0).le(&size)),
                fact("item size at most 520", size.le(&literal(MAX_ELEMENT_SIZE))),
                size.is(0)
                    .implies(&fact("empty item is a number", item.isnum())),
                item.isnum().implies(&number),
            ])),
        );
    }

    fn pop(&mut self) -> Result<Slot, Stop> {
        self.stack.pop().ok_or(Stop::Deep)
    }

    fn number(&mut self) -> Result<Int, Stop> {
        Ok(match self.pop()? {
            Slot::Const(value) => literal(value),
            Slot::Num(number) => number,
            Slot::Raw(item) => {
                self.ok.push(item.isnum());
                item.val()
            }
        })
    }

    /// The depth `op` reaches, which must be a constant for the stack's shape to be known.
    fn index(&mut self, op: Opcode) -> Result<usize, Stop> {
        match self.pop()? {
            Slot::Const(value) => usize::try_from(value).map_err(|_| Stop::Unsupported(op)),
            _ => Err(Stop::Unsupported(op)),
        }
    }

    fn item(&mut self, slot: &Slot) -> Item {
        let number = match slot {
            Slot::Raw(item) => return item.clone(),
            Slot::Const(value) => literal(*value),
            Slot::Num(number) => number.clone(),
        };
        let item = Item::enc(&number);
        let range = self.in_range(&number);
        self.know(&item, &range);
        let encodes = Bool::and(&[
            fact("encoding is a number", item.isnum()),
            fact("encoding value", item.val().equals(&number)),
        ]);
        self.facts.insert(range.implies(&encodes));
        item
    }

    fn size(&mut self, slot: &Slot) -> Int {
        let number = match slot {
            Slot::Raw(item) => return item.size(),
            Slot::Const(value) => {
                let encoded = vm::encode(&BigInt::from(*value)).expect("64 bits fit in an item");
                return literal(encoded.len());
            }
            Slot::Num(number) => number.clone(),
        };
        let size = smt::nsize(&number);
        self.facts.insert(size_facts(&number, &size));
        size
    }

    fn truthy(slot: &Slot) -> Bool {
        match slot {
            Slot::Const(value) => Bool::constant(*value != 0),
            Slot::Num(number) => number.is(0).not(),
            Slot::Raw(item) => item.truthy(),
        }
    }

    fn push_number(&mut self, number: Int) {
        self.ok.push(self.in_range(&number));
        self.stack.push(Slot::Num(number));
    }

    fn push_bool(&mut self, condition: &Bool) {
        self.stack.push(Slot::Num(condition.flag()));
    }

    fn verify(&mut self) -> Result<(), Stop> {
        let top = self.pop()?;
        self.ok.push(Self::truthy(&top));
        Ok(())
    }

    fn peek(&self, depth: usize) -> Result<Slot, Stop> {
        let index = self.stack.len().checked_sub(depth + 1).ok_or(Stop::Deep)?;
        Ok(self.stack[index].clone())
    }

    fn copy(&mut self, depth: usize, count: usize) -> Result<(), Stop> {
        for _ in 0..count {
            self.stack.push(self.peek(depth)?);
        }
        Ok(())
    }

    fn raise(&mut self, depth: usize, count: usize) -> Result<(), Stop> {
        let index = self.stack.len().checked_sub(depth + 1).ok_or(Stop::Deep)?;
        for _ in 0..count {
            let slot = self.stack.remove(index);
            self.stack.push(slot);
        }
        Ok(())
    }

    /// Pushes a number the transaction holds, which is between `least` and `most`.
    fn read(&mut self, number: Int, least: i64, most: u64) {
        let bounds = [
            fact("read least", literal(least).le(&number)),
            fact("read most", number.le(&literal(most))),
        ];
        self.facts.insert(Bool::and(&bounds));
        self.stack.push(Slot::Num(number));
    }

    /// Pushes an item of `size` bytes that is a function of other items or the transaction.
    fn derive(&mut self, item: Item, size: usize) {
        self.know(&item, &Bool::constant(true));
        let sized = item.size().equals(&literal(size));
        self.facts.insert(fact("derived size", sized));
        self.stack.push(Slot::Raw(item));
    }

    /// Pops the index of one of `count` inputs or outputs.
    fn position(&mut self, count: &str) -> Result<Int, Stop> {
        let index = self.number()?;
        self.ok.push(Bool::and(&[
            literal(0).le(&index),
            index.le(&literal(i32::MAX)),
            index.lt(&Int::named(count)),
        ]));
        Ok(index)
    }

    /// Pushes the witness program and version of a script pubkey, or its hash and -1.
    fn script(&mut self, side: &str, index: &Int) {
        self.ok.push(Bool::of(&format!("{side}_script_ok"), index));
        let program = Item::of(&format!("{side}_program"), index);
        let version = Int::of(&format!("{side}_version"), index);
        self.know(&program, &Bool::constant(true));
        let hashed = fact("hashed script size", program.size().is(32));
        self.facts.insert(version.is(-1).implies(&hashed));
        self.stack.push(Slot::Raw(program));
        self.read(version, -1, 16);
    }

    /// Pushes a constant: a number, or bytes that are known to be no number and to differ
    /// from every other constant.
    fn push(&mut self, bytes: &vm::Item) {
        let Ok(number) = vm::decode(bytes) else {
            let marked = [&bytes[..], &[1]].concat();
            let code = literal(BigInt::from_bytes_le(num_bigint::Sign::Plus, &marked));
            let item = Item::of("bytes", &code);
            self.know(&item, &Bool::constant(true));
            let truth = Bool::constant(vm::is_true(bytes));
            self.facts.insert(Bool::and(&[
                fact("constant code", Int::call("code", &[&item]).equals(&code)),
                fact("constant size", item.size().equals(&literal(bytes.len()))),
                fact("constant not a number", item.isnum().not()),
                fact("constant truth", item.truthy().iff(&truth)),
            ]));
            return self.stack.push(Slot::Raw(item));
        };
        let range = self.in_range(&literal(number.clone()));
        self.facts.insert(fact("constant in range", range));
        self.stack.push(match i64::try_from(&number) {
            Ok(value) => Slot::Const(value),
            Err(_) => Slot::Num(literal(number)),
        });
    }

    fn constant(&mut self, op: Opcode) -> bool {
        let value = match SMALL_INTS.iter().position(|&small| small == op) {
            Some(value) => i64::try_from(value).expect("small integers fit in i64"),
            None if op == Opcode::Negate1 => -1,
            None => return false,
        };
        self.stack.push(Slot::Const(value));
        true
    }

    /// Opcodes that move items without reading them. Each group returns whether `op` is its own.
    fn shuffle(&mut self, op: Opcode) -> Result<bool, Stop> {
        match op {
            Opcode::Drop => drop(self.pop()?),
            Opcode::Drop2 => {
                self.peek(1)?;
                self.stack.truncate(self.stack.len() - 2);
            }
            Opcode::Dup => self.copy(0, 1)?,
            Opcode::Dup2 => self.copy(1, 2)?,
            Opcode::Dup3 => self.copy(2, 3)?,
            Opcode::Over => self.copy(1, 1)?,
            Opcode::Over2 => self.copy(3, 2)?,
            Opcode::Nip => {
                let top = self.pop()?;
                self.pop()?;
                self.stack.push(top);
            }
            Opcode::Swap => self.raise(1, 1)?,
            Opcode::Swap2 => self.raise(3, 2)?,
            Opcode::Rot => self.raise(2, 1)?,
            Opcode::Rot2 => self.raise(5, 2)?,
            Opcode::Tuck => {
                let top = self.pop()?;
                let below = self.pop()?;
                self.stack.extend([top.clone(), below, top]);
            }
            Opcode::Pick => {
                let depth = self.index(op)?;
                self.copy(depth, 1)?;
            }
            Opcode::Roll => {
                let depth = self.index(op)?;
                self.raise(depth, 1)?;
            }
            Opcode::Put => {
                let depth = self.index(op)?;
                let slot = self.pop()?;
                let index = self.stack.len().checked_sub(depth + 1).ok_or(Stop::Deep)?;
                self.stack[index] = slot;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Sizes, concatenation, equality and verification.
    fn bytes(&mut self, op: Opcode) -> Result<bool, Stop> {
        match op {
            Opcode::Size => {
                let size = self.size(&self.peek(0)?);
                self.stack.push(Slot::Num(size));
            }
            Opcode::Cat => {
                let (right, left) = (self.pop()?, self.pop()?);
                let total = self.size(&left).add(&self.size(&right));
                let (left_size, right_size) = (self.size(&left), self.size(&right));
                let (left, right) = (self.item(&left), self.item(&right));
                let joined = left.cat(&right);
                let fits = match self.bounded() {
                    true => total.le(&literal(MAX_ELEMENT_SIZE)),
                    false => Bool::constant(true),
                };
                self.know(&joined, &fits);
                let (left_empty, right_empty) = (left_size.is(0), right_size.is(0));
                self.facts.insert(fits.implies(&Bool::and(&[
                    fact("cat size", joined.size().equals(&total)),
                    left_empty.implies(&fact("cat empty left", joined.equals(&right))),
                    right_empty.implies(&fact("cat empty right", joined.equals(&left))),
                ])));
                self.ok.push(fits);
                self.stack.push(Slot::Raw(joined));
            }
            Opcode::Equal | Opcode::EqualVerify => {
                let (right, left) = (self.pop()?, self.pop()?);
                let equal = self.equal(&left, &right);
                self.push_bool(&equal);
                if op == Opcode::EqualVerify {
                    self.verify()?;
                }
            }
            Opcode::Verify => self.verify()?,
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Pops a number the VM reads as four bytes.
    fn small(&mut self) -> Result<Int, Stop> {
        let number = self.number()?;
        let most = literal(i32::MAX);
        self.ok
            .push(Bool::and(&[most.neg().le(&number), number.le(&most)]));
        Ok(number)
    }

    /// Pops a number the VM reads as four bytes and rejects when negative.
    fn count(&mut self) -> Result<Int, Stop> {
        let count = self.small()?;
        self.ok.push(literal(0).le(&count));
        Ok(count)
    }

    /// Pushes an item the VM builds when every condition since `mark` holds. The facts are
    /// guarded by those conditions for the reason `know` gives.
    fn built(&mut self, mark: usize, item: Item, size: &Int, facts: &[Bool]) {
        let exists = Bool::all(&self.ok[mark..]);
        self.know(&item, &exists);
        let facts = [&[fact("built size", item.size().equals(size))], facts].concat();
        self.facts.insert(exists.implies(&Bool::and(&facts)));
        self.stack.push(Slot::Raw(item));
    }

    /// Slices, bitwise opcodes and conversions, as unknown functions of known size.
    fn slices(&mut self, op: Opcode) -> Result<bool, Stop> {
        let mark = self.ok.len();
        match op {
            Opcode::Substr | Opcode::Left | Opcode::Right => {
                let count = self.count()?;
                let begin = match op {
                    Opcode::Substr => Some(self.count()?),
                    _ => None,
                };
                let top = self.pop()?;
                let (size, item) = (self.size(&top), self.item(&top));
                let begin = begin.unwrap_or_else(|| match op {
                    Opcode::Right => size.sub(&count),
                    _ => literal(0),
                });
                let inside = [literal(0).le(&begin), begin.add(&count).le(&size)];
                self.ok.push(Bool::and(&inside));
                let whole = Bool::and(&[begin.is(0), count.equals(&size)]);
                let slice = item.substr(&begin, &count);
                let same = whole.implies(&fact("whole slice", slice.equals(&item)));
                self.built(mark, slice, &count, &[same]);
            }
            Opcode::ReverseBytes | Opcode::Invert => {
                let function = if op == Opcode::Invert { "inv" } else { "rev" };
                let top = self.pop()?;
                let (size, item) = (self.size(&top), self.item(&top));
                let mapped = item.map(function);
                let back = fact("involution", mapped.map(function).equals(&item));
                self.built(mark, mapped, &size, &[back]);
            }
            Opcode::And | Opcode::Or | Opcode::Xor => {
                let function = match op {
                    Opcode::And => "band",
                    Opcode::Or => "bor",
                    _ => "bxor",
                };
                let (right, left) = (self.pop()?, self.pop()?);
                let (size, other) = (self.size(&left), self.size(&right));
                let (left, right) = (self.item(&left), self.item(&right));
                self.ok.push(size.equals(&other));
                let joined = left.pair(function, &right);
                let swapped = right.pair(function, &left);
                let mut facts = vec![fact("bitwise commutes", joined.equals(&swapped))];
                if op != Opcode::Xor {
                    let same = fact("bitwise idempotent", joined.equals(&left));
                    facts.push(left.equals(&right).implies(&same));
                }
                self.built(mark, joined, &size, &facts);
            }
            Opcode::Bin2Num => {
                let top = self.pop()?;
                let (size, item) = (self.size(&top), self.item(&top));
                let number = item.number();
                let encoded = smt::nsize(&number);
                let kept = fact("bin2num keeps a number", number.equals(&item.val()));
                self.facts.insert(Bool::and(&[
                    fact("bin2num in range", self.in_range(&number)),
                    size_facts(&number, &encoded),
                    fact("bin2num shrinks", encoded.le(&size)),
                    item.isnum().implies(&kept),
                ]));
                self.stack.push(Slot::Num(number));
            }
            Opcode::Num2Bin => {
                let size = self.count()?;
                let top = self.pop()?;
                let encoded = self.size(&top);
                let item = self.item(&top);
                self.ok.push(item.isnum());
                let number = item.val();
                let limits = [encoded.le(&size), size.le(&literal(MAX_ELEMENT_SIZE))];
                self.ok.push(Bool::and(&limits));
                let fixed = Item::fixed(&number, &size);
                let own = fact("num2bin own size", fixed.equals(&item));
                let facts = [
                    size.equals(&encoded).implies(&own),
                    fact("num2bin value", fixed.number().equals(&number)),
                ];
                self.built(mark, fixed, &size, &facts);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Signature checks and packet reads, as unknown functions of the items they pop and of
    /// the transaction, which a signature check is as long as the signature budget is not
    /// counted. The interpreter does not run the signature checks, so rewrites over them are
    /// proven and never learned.
    fn opaque(&mut self, op: Opcode) -> Result<bool, Stop> {
        let (name, pops, pushes_item) = match op {
            Opcode::CheckSig | Opcode::CheckSigVerify => ("checksig", 2, false),
            Opcode::CheckSigFromStack => ("checksigfromstack", 3, false),
            Opcode::InspectPacket => ("packet", 1, true),
            Opcode::InspectInputPacket => ("inputpacket", 2, true),
            _ => return Ok(false),
        };
        let mut arguments = Vec::new();
        for _ in 0..pops {
            let slot = self.pop()?;
            arguments.push(self.item(&slot));
        }
        let ok = Bool::over(&format!("{name}_ok"), &arguments);
        self.ok.push(ok.clone());
        if pushes_item {
            let item = Item::over(name, &arguments);
            self.know(&item, &ok);
            self.stack.push(Slot::Raw(item));
            self.push_bool(&Bool::over(&format!("{name}_found"), &arguments));
        } else {
            self.push_bool(&Bool::over(name, &arguments));
        }
        if op == Opcode::CheckSigVerify {
            self.verify()?;
        }
        Ok(true)
    }

    /// The hashes, as unknown functions of known size.
    fn hash(&mut self, op: Opcode) -> Result<bool, Stop> {
        if !crate::vm::HASHES.contains(&op) {
            return Ok(false);
        }
        let top = self.pop()?;
        let item = self.item(&top);
        let inner = item.map("sha256");
        match op {
            Opcode::Sha256 => self.derive(inner, 32),
            Opcode::Ripemd160 => self.derive(item.map("ripemd160"), 20),
            Opcode::Sha1 => self.derive(item.map("sha1"), 20),
            Opcode::Hash160 => self.derive(inner.map("ripemd160"), 20),
            _ => self.derive(inner.map("sha256"), 32),
        }
        Ok(true)
    }

    /// Pops the transaction id and group index that name an asset.
    fn asset_id(&mut self) -> Result<(Item, Int), Stop> {
        let index = self.count()?;
        self.ok.push(index.le(&literal(u16::MAX)));
        let slot = self.pop()?;
        let (size, txid) = (self.size(&slot), self.item(&slot));
        self.ok.push(size.is(32));
        Ok((txid, index))
    }

    /// Reads of the asset groups, as unknown functions of the indexes they pop. Each fails
    /// in a transaction without assets.
    fn assets(&mut self, op: Opcode) -> Result<bool, Stop> {
        use Opcode::*;
        if !crate::assets::OPCODES.contains(&op) {
            return Ok(false);
        }
        self.ok.push(Bool::named("assets"));
        let (short, amount, count) = (u64::from(u16::MAX), u64::MAX, u64::MAX >> 1);
        let side = match op {
            InspectInAssetCount | InspectInAssetAt | InspectInAssetLookup => "in",
            _ => "out",
        };
        match op {
            InspectNumAssetGroups => self.read(Int::named("groups"), 0, count),
            InspectAssetGroupAssetId => {
                let group = self.position("groups")?;
                self.ok.push(Bool::of("group_id_ok", &group));
                self.derive(Item::of("group_txid", &group), 32);
                self.read(Int::of("group_gidx", &group), 0, short);
            }
            InspectAssetGroupCtrl => {
                let group = self.position("groups")?;
                self.ok.push(Bool::of("ctrl_ok", &group));
                let found = Bool::of("ctrl_found", &group);
                let (txid, index) = (Item::of("ctrl_txid", &group), Int::of("ctrl_gidx", &group));
                self.know(&txid, &Bool::constant(true));
                let size = txid.size().equals(&literal(32).mul(&found.flag()));
                self.facts.insert(Bool::and(&[
                    fact("control txid size", size),
                    found.not().implies(&fact("no control index", index.is(0))),
                ]));
                self.stack.push(Slot::Raw(txid));
                self.read(index, 0, short);
                self.push_bool(&found);
            }
            InspectAssetGroupMetadataHash => {
                let group = self.position("groups")?;
                self.ok.push(Bool::of("metadata_ok", &group));
                self.derive(Item::of("metadata", &group), 32);
            }
            InspectAssetGroupNum | InspectAssetGroupSum => {
                let source = self.index(op)?;
                let group = self.position("groups")?;
                let total = if op == InspectAssetGroupSum {
                    "sum"
                } else {
                    "count"
                };
                let sides: &[&str] = match source {
                    0 => &["in"],
                    1 => &["out"],
                    2 => &["in", "out"],
                    _ => &[],
                };
                self.ok.push(Bool::constant(!sides.is_empty()));
                for side in sides {
                    let total = Int::of(&format!("group_{side}_{total}"), &group);
                    let bounds = [
                        fact("group total not negative", literal(0).le(&total)),
                        fact("group total in range", self.in_range(&total)),
                    ];
                    self.facts.insert(Bool::and(&bounds));
                    self.stack.push(Slot::Num(total));
                }
            }
            InspectAssetGroup => {
                // An input pushes its intent only when it has one, so only an output leaves
                // a stack of known height.
                if self.index(op)? != 1 {
                    return Err(Stop::Unsupported(op));
                }
                let output = self.count()?;
                let group = self.position("groups")?;
                self.ok.push(output.lt(&Int::of("group_out_count", &group)));
                self.stack.push(Slot::Const(1));
                self.read(Int::call("group_out_vout", &[&group, &output]), 0, short);
                self.read(Int::call("group_out_amount", &[&group, &output]), 0, amount);
            }
            FindAssetGroupByAssetId => {
                let (txid, index) = self.asset_id()?;
                let id: [&dyn std::fmt::Display; 2] = [&txid, &index];
                self.ok.push(Bool::call("find_ok", &id));
                let (group, found) = (Int::call("find", &id), Bool::call("find_found", &id));
                let exists = fact("found group exists", group.lt(&Int::named("groups")));
                self.facts.insert(Bool::and(&[
                    found.implies(&exists),
                    found.not().implies(&fact("no group is 0", group.is(0))),
                ]));
                self.read(group, 0, count);
                self.push_bool(&found);
            }
            InspectInAssetCount | InspectOutAssetCount => {
                let index = self.small()?;
                self.read(Int::of(&format!("{side}_asset_count"), &index), 0, count);
            }
            InspectInAssetAt | InspectOutAssetAt => {
                let nth = self.count()?;
                let index = self.small()?;
                let at: [&dyn std::fmt::Display; 2] = [&index, &nth];
                let read = |field: &str| format!("{side}_asset_{field}");
                self.ok.push(Bool::and(&[
                    nth.lt(&Int::of(&read("count"), &index)),
                    Bool::call(&read("ok"), &at),
                ]));
                self.derive(Item::call(&read("txid"), &at), 32);
                self.read(Int::call(&read("gidx"), &at), 0, short);
                self.read(Int::call(&read("amount"), &at), 0, amount);
            }
            _ => {
                let (txid, group) = self.asset_id()?;
                let index = self.small()?;
                let at: [&dyn std::fmt::Display; 3] = [&index, &txid, &group];
                let read = |field: &str| format!("{side}_lookup{field}");
                self.ok.push(Bool::call(&read("_ok"), &at));
                let (held, found) = (Int::call(&read(""), &at), Bool::call(&read("_found"), &at));
                let none = fact("no lookup amount", held.is(0));
                self.facts.insert(found.not().implies(&none));
                self.read(held, 0, amount);
                self.push_bool(&found);
            }
        }
        Ok(true)
    }

    /// Reads of the transaction.
    fn inspect(&mut self, op: Opcode) -> Result<bool, Stop> {
        let (word, count) = (u64::from(u32::MAX), u64::MAX >> 1);
        match op {
            Opcode::Txid => self.derive(Item::named("txid"), 32),
            Opcode::TxWeight => self.read(Int::named("weight"), 0, count),
            Opcode::InspectVersion => self.read(Int::named("version"), 0, word),
            Opcode::InspectLockTime => self.read(Int::named("locktime"), 0, word),
            Opcode::InspectNumInputs => self.read(Int::named("inputs"), 1, count),
            Opcode::InspectNumOutputs => self.read(Int::named("outputs"), 0, count),
            Opcode::PushCurrentInputIndex => self.read(Int::named("current"), 0, count),
            Opcode::InspectInputOutpoint => {
                let index = self.position("inputs")?;
                self.derive(Item::of("in_txid", &index), 32);
                self.read(Int::of("in_vout", &index), 0, word);
            }
            Opcode::InspectInputSequence => {
                let index = self.position("inputs")?;
                self.read(Int::of("in_sequence", &index), 0, word);
            }
            Opcode::InspectInputValue | Opcode::InspectOutputValue => {
                let (side, count) = match op {
                    Opcode::InspectInputValue => ("in", "inputs"),
                    _ => ("out", "outputs"),
                };
                let index = self.position(count)?;
                self.ok.push(Bool::of(&format!("{side}_value_ok"), &index));
                self.read(Int::of(&format!("{side}_value"), &index), 0, MAX_SATOSHI);
            }
            Opcode::InspectInputScriptPubKey => {
                let index = self.position("inputs")?;
                self.script("in", &index);
            }
            Opcode::InspectOutputScriptPubKey => {
                let index = self.position("outputs")?;
                self.script("out", &index);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Opcodes of one number, which fail on an operand that is not a number.
    fn unary(&mut self, op: Opcode) -> Result<bool, Stop> {
        let (zero, one, two) = (literal(0), literal(1), literal(2));
        let result = |value: &Int| {
            Some(match op {
                Opcode::Add1 => value.add(&one),
                Opcode::Sub1 => value.sub(&one),
                Opcode::Mul2 => two.mul(value),
                Opcode::Div2 => value.tdiv(&two),
                Opcode::Negate => value.neg(),
                Opcode::Abs => value.abs(),
                Opcode::Not => Int::ite(&value.is(0), &one, &zero),
                Opcode::NotEqual0 => Int::ite(&value.is(0), &zero, &one),
                _ => return None,
            })
        };
        if result(&zero).is_none() {
            return Ok(false);
        }
        let value = self.number()?;
        self.push_number(result(&value).expect("the opcode is unary"));
        Ok(true)
    }

    /// Opcodes of two numbers.
    fn binary(&mut self, op: Opcode) -> Result<bool, Stop> {
        let (zero, one) = (literal(0), literal(1));
        let result = |left: &Int, right: &Int| {
            let both = [left.is(0).not(), right.is(0).not()];
            Some(match op {
                Opcode::Add => left.add(right),
                Opcode::Sub => left.sub(right),
                Opcode::Mul => left.mul(right),
                Opcode::Div => left.tdiv(right),
                Opcode::Mod => left.sub(&right.mul(&left.tdiv(right))),
                Opcode::Min => Int::ite(&left.lt(right), left, right),
                Opcode::Max => Int::ite(&left.gt(right), left, right),
                Opcode::BoolAnd => Bool::and(&both).flag(),
                Opcode::BoolOr => Bool::or(&both).flag(),
                Opcode::NumNotEqual => Int::ite(&left.equals(right), &zero, &one),
                Opcode::LessThan => left.lt(right).flag(),
                Opcode::LessThanOrEqual => left.le(right).flag(),
                Opcode::GreaterThan => left.gt(right).flag(),
                Opcode::GreaterThanOrEqual => left.ge(right).flag(),
                Opcode::NumEqual | Opcode::NumEqualVerify => left.equals(right).flag(),
                _ => return None,
            })
        };
        if result(&zero, &zero).is_none() {
            return Ok(false);
        }
        let (right, left) = (self.number()?, self.number()?);
        if matches!(op, Opcode::Div | Opcode::Mod) {
            self.ok.push(right.is(0).not());
        }
        self.push_number(result(&left, &right).expect("the opcode is binary"));
        if op == Opcode::NumEqualVerify {
            self.verify()?;
        }
        Ok(true)
    }

    fn within(&mut self, op: Opcode) -> Result<bool, Stop> {
        if op != Opcode::Within {
            return Ok(false);
        }
        let (max, min, value) = (self.number()?, self.number()?, self.number()?);
        self.push_bool(&Bool::and(&[min.le(&value), value.lt(&max)]));
        Ok(true)
    }

    fn step(&mut self, op: Opcode) -> Result<(), Stop> {
        let modelled = self.constant(op)
            || self.shuffle(op)?
            || self.bytes(op)?
            || self.slices(op)?
            || self.opaque(op)?
            || self.hash(op)?
            || self.assets(op)?
            || self.inspect(op)?
            || self.unary(op)?
            || self.within(op)?
            || self.binary(op)?;
        // OP_IFDUP leaves a stack whose height depends on an item.
        modelled.then_some(()).ok_or(Stop::Unsupported(op))
    }

    /// Whether two slots hold the same bytes. A number has one encoding, so an item equals
    /// a number exactly when it is that number.
    fn equal(&mut self, left: &Slot, right: &Slot) -> Bool {
        let number = |slot: &Slot| match slot {
            Slot::Const(value) => Some(literal(*value)),
            Slot::Num(number) => Some(number.clone()),
            Slot::Raw(_) => None,
        };
        match (number(left), number(right)) {
            (Some(left), Some(right)) => left.equals(&right),
            (None, None) => self.item(left).equals(&self.item(right)),
            (None, Some(_)) => self.item(left).equals(&self.item(right)),
            (Some(_), None) => self.item(right).equals(&self.item(left)),
        }
    }
}

struct Run {
    ok: Bool,
    stack: Vec<Slot>,
}

fn execute(
    script: &[Token],
    inputs: &[Item],
    fits: bool,
    facts: &mut BTreeSet<Bool>,
    items: &mut BTreeSet<Item>,
) -> Result<Run, Stop> {
    let mut machine = Machine {
        fits,
        stack: inputs.iter().cloned().map(Slot::Raw).collect(),
        ok: Vec::new(),
        facts,
        items,
    };
    for input in inputs {
        machine.know(input, &Bool::constant(true));
    }
    for token in script {
        match token {
            Token::Op(op) => machine.step(*op)?,
            Token::Push(item) => machine.push(item),
            Token::Param(number) => {
                let item = Item::of("param", &literal(*number));
                machine.know(&item, &Bool::constant(true));
                machine.stack.push(Slot::Raw(item));
            }
        }
    }
    Ok(Run {
        ok: Bool::all(&machine.ok),
        stack: machine.stack,
    })
}

fn names(depth: usize) -> Vec<Item> {
    (0..depth)
        .map(|index| Item::named(&format!("x{index}")))
        .collect()
}

/// The declarations, what is assumed about the inputs, and every fact gathered.
fn assumptions(kinds: &[Kind], facts: &BTreeSet<Bool>, items: &BTreeSet<Item>) -> String {
    let mut smt = PRELUDE.to_string();
    let (current, inputs) = (Int::named("current"), Int::named("inputs"));
    for fact in [
        fact("MAX", Int::named("MAX").ge(&literal(u64::MAX))),
        fact("current not negative", literal(0).le(&current)),
        fact("current input exists", current.lt(&inputs)),
        fact("inputs fit 4 bytes", inputs.le(&literal(i32::MAX))),
        fact(
            "outputs not negative",
            literal(0).le(&Int::named("outputs")),
        ),
    ] {
        smt += &fact.assert();
    }
    for (input, kind) in names(kinds.len()).iter().zip(kinds) {
        smt += &input.declare();
        let flag = Bool::or(&[input.val().is(0), input.val().is(1)]);
        smt += &match kind {
            Kind::Bytes => String::new(),
            Kind::Num => input.isnum().assert(),
            Kind::Bool => Bool::and(&[input.isnum(), flag]).assert(),
        };
    }
    for fact in facts {
        smt += &fact.assert();
    }
    let items: Vec<&Item> = items.iter().collect();
    for (index, left) in items.iter().enumerate() {
        for right in &items[index + 1..] {
            let same = [left.isnum(), right.isnum(), left.val().equals(&right.val())];
            let one = fact("equal numbers are one item", left.equals(right));
            smt += &Bool::and(&same).implies(&one).assert();
        }
    }
    smt
}

fn unmodelled(stop: Stop) -> String {
    match stop {
        Stop::Deep => "the right side reads deeper".to_string(),
        Stop::Unsupported(op) => format!("{op} is not modelled"),
    }
}

/// The items `script` reads.
fn depth(script: &[Token]) -> Result<usize, String> {
    for depth in 0..=MAX_DEPTH {
        let (mut facts, mut items) = (BTreeSet::new(), BTreeSet::new());
        match execute(script, &names(depth), false, &mut facts, &mut items) {
            Err(Stop::Deep) => {}
            Err(stop) => return Err(unmodelled(stop)),
            Ok(_) => return Ok(depth),
        }
    }
    Err(format!("the left side reads more than {MAX_DEPTH} items"))
}

/// The query whose second `check-sat` is `unsat` exactly when the solver proves `rhs` can
/// replace `lhs` under `assumed`, or why there is none.
fn query(lhs: &[Token], rhs: &[Token], assumed: &Assumption) -> Result<String, String> {
    let inputs = names(assumed.kinds.len());
    let (mut facts, mut items) = (BTreeSet::new(), BTreeSet::new());
    let mut run = |script| execute(script, &inputs, assumed.fits, &mut facts, &mut items);
    let left = run(lhs).map_err(unmodelled)?;
    let right = run(rhs).map_err(unmodelled)?;
    let mut machine = Machine {
        fits: assumed.fits,
        stack: Vec::new(),
        ok: Vec::new(),
        facts: &mut facts,
        items: &mut items,
    };
    let same = if left.stack.len() == right.stack.len() {
        let pairs = left.stack.iter().zip(&right.stack);
        Bool::all(
            &pairs
                .map(|(left, right)| machine.equal(left, right))
                .collect::<Vec<_>>(),
        )
    } else {
        Bool::constant(false)
    };

    let mut smt = assumptions(&assumed.kinds, &facts, &items);
    // The facts must have a model, or the proof below would hold for any two scripts.
    smt += "(check-sat)\n";
    let equivalent = Bool::and(&[left.ok.iff(&right.ok), left.ok.implies(&same)]);
    smt += &equivalent.not().assert();
    smt += "(check-sat)\n";
    Ok(smt)
}

/// Z3's answer to each `check-sat` in `smt`.
fn solve(smt: &str) -> Result<Vec<String>, String> {
    let mut solver = Command::new("z3")
        .arg("-in")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "z3 is not installed".to_string())?;
    let mut stdin = solver.stdin.take().expect("stdin is piped");
    stdin
        .write_all(smt.as_bytes())
        .map_err(|error| error.to_string())?;
    drop(stdin);
    let output = solver
        .wait_with_output()
        .map_err(|error| error.to_string())?;
    let answer = String::from_utf8_lossy(&output.stdout);
    Ok(answer.lines().map(str::to_string).collect())
}

/// Why Z3 did not prove a rewrite.
#[derive(Debug, Clone)]
pub enum Unproven {
    /// Z3 found items on which the two sides differ.
    Refuted,
    /// Z3 answered neither way.
    GaveUp,
    /// The rewrite or the solver could not be set up.
    Failed(String),
}

impl std::fmt::Display for Unproven {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unproven::Refuted => f.write_str("the solver found items it cannot tell apart"),
            Unproven::GaveUp => f.write_str("the solver gave up"),
            Unproven::Failed(why) => f.write_str(why),
        }
    }
}

impl From<Unproven> for String {
    fn from(unproven: Unproven) -> String {
        unproven.to_string()
    }
}

fn holds(lhs: &[Token], rhs: &[Token], assumed: &Assumption) -> Result<(), Unproven> {
    let query = query(lhs, rhs, assumed).map_err(Unproven::Failed)?;
    let answers = solve(&query).map_err(Unproven::Failed)?;
    match answers.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["sat", "unsat"] => Ok(()),
        ["sat", "sat"] => Err(Unproven::Refuted),
        _ => Err(Unproven::GaveUp),
    }
}

/// When Z3 proves that `rhs` can replace `lhs` in `domain`, the least it had to assume about
/// each item; else why the rewrite is not proven.
pub fn prove(lhs: &[Token], rhs: &[Token], domain: Domain) -> Result<Assumption, Unproven> {
    let mut assumed = Assumption::uniform(domain, depth(lhs).map_err(Unproven::Failed)?);
    holds(lhs, rhs, &assumed)?;
    let weaker = |assumed: &Assumption| holds(lhs, rhs, assumed).is_ok();
    if assumed.fits {
        assumed.fits = false;
        assumed.fits = !weaker(&assumed);
    }
    for index in 0..assumed.kinds.len() {
        let kind = assumed.kinds[index];
        for candidate in [Kind::Bytes, Kind::Num] {
            if candidate == kind {
                break;
            }
            assumed.kinds[index] = candidate;
            if weaker(&assumed) {
                break;
            }
            assumed.kinds[index] = kind;
        }
    }
    Ok(assumed)
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::search::{Outcome, Verdict};
    use crate::vm::script;
    use std::cell::Cell;
    use Opcode::*;

    thread_local! {
        pub(super) static MUTANT: Cell<Option<(&'static str, bool)>> = const { Cell::new(None) };
    }

    fn prove(lhs: &[Opcode], rhs: &[Opcode], domain: Domain) -> Result<Assumption, String> {
        super::prove(&script(lhs), &script(rhs), domain).map_err(String::from)
    }

    fn solver() -> bool {
        let found = Command::new("z3").arg("--version").output().is_ok();
        if !found {
            eprintln!("skipped: z3 is not installed");
        }
        found
    }

    #[test]
    fn proves_rewrites_with_arithmetic_and_failure() {
        if !solver() {
            return;
        }
        for (lhs, rhs, domain) in [
            (&[Int1, Add][..], &[Add1][..], Domain::Bytes),
            (&[Swap, Add], &[Add], Domain::Bytes),
            (&[Swap, NumEqualVerify], &[NumEqualVerify], Domain::Bytes),
            (
                &[Swap, LessThanOrEqual],
                &[GreaterThanOrEqual],
                Domain::Bytes,
            ),
            (&[Int0, Int2, Within], &[Size, NumEqual], Domain::Bytes),
            (
                &[Swap, Add1, NumEqualVerify],
                &[Sub1, EqualVerify],
                Domain::Bytes,
            ),
            (
                &[Add1, GreaterThanOrEqual, Verify],
                &[GreaterThan, Verify],
                Domain::Bytes,
            ),
            (
                &[Dup, NotEqual0, EqualVerify],
                &[Size, EqualVerify],
                Domain::Bytes,
            ),
            (
                &[Equal, Int1, NumEqualVerify],
                &[EqualVerify],
                Domain::Bytes,
            ),
            (&[Int0, Cat], &[], Domain::Bytes),
            (&[Int0, Add], &[], Domain::Num),
            (&[Add1, Sub1], &[], Domain::Int),
            (&[Cat, Drop], &[Drop2], Domain::Int),
            (&[NotEqual0], &[], Domain::Bool),
        ] {
            let proof = prove(lhs, rhs, domain);
            assert!(proof.is_ok(), "{lhs:?} => {rhs:?}: {proof:?}");
        }
    }

    #[test]
    fn proves_rewrites_that_read_the_transaction_or_hash() {
        if !solver() {
            return;
        }
        for (lhs, rhs) in [
            (&[Sha256, Sha256][..], &[Hash256][..]),
            (&[Sha256, Ripemd160], &[Hash160]),
            (&[Txid, Txid], &[Txid, Dup]),
            (
                &[Dup, InspectInputValue, Swap, InspectInputValue],
                &[InspectInputValue, Dup],
            ),
            (&[InspectNumInputs, Verify], &[]),
            (&[InspectLockTime, Int0, LessThan], &[Int0]),
            (&[PushCurrentInputIndex, InspectInputSequence, Drop], &[]),
            (&[Sha256, Size, Nip, Add1, Sub1], &[Sha256, Size, Nip]),
        ] {
            let proof = prove(lhs, rhs, Domain::Bytes);
            assert!(proof.is_ok(), "{lhs:?} => {rhs:?}: {proof:?}");
        }
        for (lhs, rhs) in [
            (&[Sha256, Sha256][..], &[Sha256][..]),
            (&[Sha1][..], &[Ripemd160][..]),
            (&[InspectNumOutputs, Verify], &[]),
            (&[InspectInputValue, Drop], &[Drop]),
            (&[PushCurrentInputIndex, InspectInputValue, Drop], &[]),
            (&[Int0, InspectInputSequence], &[Int0, InspectOutputValue]),
        ] {
            let proof = prove(lhs, rhs, Domain::Bytes);
            assert!(proof.is_err(), "{lhs:?} => {rhs:?}");
        }
    }

    #[test]
    fn proves_rewrites_with_pushes() {
        if !solver() {
            return;
        }
        let push = |item: &[u8]| Token::push(item);
        let ops = |ops: &[Opcode]| script(ops);
        let (raw, other, big) = (push(&[1, 0]), push(&[2, 0]), push(&[1; 9]));
        for (lhs, rhs) in [
            (vec![Int16.into(), Add1.into()], vec![push(&[17])]),
            (vec![push(&[17]), Drop.into()], vec![]),
            (
                vec![Int0.into(), push(&[32]), Substr.into()],
                vec![push(&[32]), Left.into()],
            ),
            (vec![raw.clone(), Size.into(), Nip.into()], ops(&[Int2])),
            (vec![raw.clone(), other.clone(), Equal.into()], ops(&[Int0])),
            (vec![raw.clone(), raw.clone(), Equal.into()], ops(&[Int1])),
            (vec![raw.clone(), Verify.into()], vec![]),
            (
                vec![big.clone(), Int0.into(), Add.into()],
                vec![big.clone()],
            ),
        ] {
            let proof = super::prove(&lhs, &rhs, Domain::Bytes);
            assert!(proof.is_ok(), "{lhs:?} => {rhs:?}: {proof:?}");
        }
        for (lhs, rhs) in [
            (
                vec![raw.clone(), Int0.into(), Add.into()],
                vec![raw.clone()],
            ),
            (vec![raw.clone(), Equal.into()], vec![other, Equal.into()]),
            (vec![push(&[0, 0]), Verify.into()], vec![]),
            (
                vec![push(&[17]), Equal.into()],
                vec![push(&[18]), Equal.into()],
            ),
        ] {
            let proof = super::prove(&lhs, &rhs, Domain::Bytes);
            assert!(proof.is_err(), "{lhs:?} => {rhs:?}");
        }
    }

    #[test]
    fn proves_rewrites_that_read_assets() {
        if !solver() {
            return;
        }
        let sum = InspectAssetGroupSum;
        for (lhs, rhs) in [
            (
                &[Dup, Int1, sum, Swap, Int0, sum, Sub][..],
                &[Int2, sum, Swap, Sub][..],
            ),
            (&[Dup, Int0, sum, Swap, Int1, sum], &[Int2, sum]),
            (
                &[InspectAssetGroupCtrl, Nip, Nip, NotEqual0],
                &[InspectAssetGroupCtrl, Nip, Nip],
            ),
            (
                &[InspectNumAssetGroups, Int0, LessThan],
                &[InspectNumAssetGroups, Drop, Int0],
            ),
            (
                &[InspectOutAssetLookup, Dup, Verify, Verify],
                &[InspectOutAssetLookup, Verify],
            ),
            (
                &[InspectAssetGroupMetadataHash, Size, Nip],
                &[InspectAssetGroupMetadataHash, Size, Nip, Abs],
            ),
            (
                &[Int1, InspectAssetGroup, Drop2],
                &[Int1, InspectAssetGroup, Drop2, Verify, Int1],
            ),
        ] {
            let proof = prove(lhs, rhs, Domain::Bytes);
            assert!(proof.is_ok(), "{lhs:?} => {rhs:?}: {proof:?}");
        }
        for (lhs, rhs) in [
            (&[InspectNumAssetGroups, Drop][..], &[][..]),
            (&[InspectInAssetLookup], &[InspectOutAssetLookup]),
            (&[InspectOutAssetLookup, Verify, Drop], &[Drop2, Drop]),
            (&[Int0, sum], &[Int1, sum]),
            (
                &[InspectAssetGroupCtrl, Drop, Size, Nip, Int0, GreaterThan],
                &[InspectAssetGroupCtrl, Drop2, Int1],
            ),
            (&[InspectOutAssetCount, Drop], &[Drop]),
        ] {
            let proof = prove(lhs, rhs, Domain::Bytes);
            assert!(proof.is_err(), "{lhs:?} => {rhs:?}");
        }
    }

    #[test]
    fn proves_rewrites_over_slices_and_conversions() {
        if !solver() {
            return;
        }
        for (lhs, rhs) in [
            (&[ReverseBytes, ReverseBytes][..], &[][..]),
            (&[Invert, Invert], &[]),
            (&[Swap, Xor], &[Xor]),
            (&[Dup, And], &[]),
            (&[Size, Left], &[]),
            (&[Size, Right], &[]),
            (&[Int0, Swap, Substr], &[Left]),
            (&[Int0, Left, Size, Nip], &[Drop, Int0]),
            (&[Invert, Size, Nip], &[Size, Nip]),
            (&[Add1, Bin2Num], &[Add1]),
            (&[Bin2Num, Bin2Num], &[Bin2Num]),
            (&[Size, Num2Bin, Bin2Num], &[Int0, Add]),
        ] {
            let proof = prove(lhs, rhs, Domain::Bytes);
            assert!(proof.is_ok(), "{lhs:?} => {rhs:?}: {proof:?}");
        }
        for (lhs, rhs) in [
            (&[ReverseBytes][..], &[][..]),
            (&[Dup, Xor], &[]),
            (&[Bin2Num], &[]),
            (&[Int1, Left], &[Int1, Right]),
            (&[Int0, Num2Bin], &[Drop, Int0]),
            (&[Size, Num2Bin], &[]),
            (&[Swap, Substr], &[Substr]),
        ] {
            let proof = prove(lhs, rhs, Domain::Bytes);
            assert!(proof.is_err(), "{lhs:?} => {rhs:?}");
        }
    }

    #[test]
    fn opaque_opcodes_are_functions_of_what_they_pop() {
        if !solver() {
            return;
        }
        for (lhs, rhs, holds) in [
            (
                &[Dup2, CheckSig, Rot, Rot, CheckSig][..],
                &[CheckSig, Dup][..],
                true,
            ),
            (&[CheckSig, Drop], &[Drop2], false),
            (&[Swap, CheckSig], &[CheckSig], false),
            (&[CheckSigFromStack, Verify], &[CheckSig, Verify], false),
            (&[InspectPacket, Drop2], &[Drop], false),
            (&[InspectPacket, NotEqual0], &[InspectPacket], true),
            (
                &[Int0, InspectPacket, Int0, InspectInputPacket],
                &[Int0, InspectPacket, Dup2],
                false,
            ),
        ] {
            let proof = prove(lhs, rhs, Domain::Bytes);
            assert_eq!(proof.is_ok(), holds, "{lhs:?} => {rhs:?}: {proof:?}");
        }
    }

    #[test]
    fn a_proof_assumes_no_more_than_it_needs() {
        if !solver() {
            return;
        }
        for (lhs, rhs, domain, needs) in [
            (&[Swap, Add][..], &[Add][..], Domain::Bytes, ""),
            (&[Swap, Add], &[Add], Domain::Bool, ""),
            (
                &[Int0, Add],
                &[],
                Domain::Num,
                "item 0 from the top is a number",
            ),
            (
                &[Equal, BoolAnd, Verify],
                &[EqualVerify, Verify],
                Domain::Num,
                "item 2 from the top is a number",
            ),
            (
                &[Add1, Sub1],
                &[],
                Domain::Int,
                "item 0 from the top is a number, no result outgrows an item",
            ),
            (
                &[NotEqual0],
                &[],
                Domain::Bool,
                "item 0 from the top is 0 or 1",
            ),
        ] {
            let assumed = prove(lhs, rhs, domain).unwrap();
            assert_eq!(assumed.to_string(), needs, "{lhs:?} => {rhs:?}");
        }
    }

    #[test]
    fn does_not_prove_what_does_not_hold() {
        if !solver() {
            return;
        }
        for (lhs, rhs, domain) in [
            (&[Int0, Add][..], &[][..], Domain::Bytes),
            (&[Add1, Sub1], &[], Domain::Num),
            (&[Cat, Drop], &[Drop2], Domain::Num),
            (&[Swap, Sub], &[Sub], Domain::Int),
            (&[NotEqual0], &[], Domain::Int),
            (&[Swap, LessThan], &[LessThan], Domain::Int),
            (&[Int0, Int3, Within], &[Size, NumEqual], Domain::Bytes),
            (&[Dup], &[], Domain::Bytes),
            (&[Int0, Verify], &[Int1, Verify], Domain::Bytes),
        ] {
            assert!(prove(lhs, rhs, domain).is_err(), "{lhs:?} => {rhs:?}");
        }
    }

    #[test]
    fn proves_the_rewrites_the_compiler_applies() {
        if !solver() {
            return;
        }
        let dropped = Opcode::ALL.iter().filter(|op| op.pushes_bool()).map(|&op| {
            (
                vec![op, NotEqual0],
                vec![op],
                arkade_compiler::Domain::Bytes,
            )
        });
        let table = arkade_compiler::TABLES
            .iter()
            .copied()
            .flatten()
            .map(|rule| (rule.from.to_vec(), rule.to.to_vec(), rule.domain));
        for (from, to, domain) in table.chain(dropped) {
            let domain = match domain {
                arkade_compiler::Domain::Bytes => Domain::Bytes,
                arkade_compiler::Domain::Num => Domain::Num,
                arkade_compiler::Domain::Int => Domain::Int,
                arkade_compiler::Domain::Bool => Domain::Bool,
            };
            let assumed = prove(&from, &to, domain);
            assert_eq!(
                assumed.map(|assumed| assumed.to_string()),
                Ok(String::new()),
                "{from:?}"
            );
        }
    }

    /// What the VM knows about an item of these bytes.
    fn pin(term: &Item, bytes: &[u8]) -> String {
        let number = match vm::decode(bytes) {
            Ok(number) => Bool::and(&[term.isnum(), term.val().equals(&literal(number))]),
            Err(_) => term.isnum().not(),
        };
        let truthy = Bool::constant(vm::is_true(bytes));
        Bool::and(&[
            term.size().equals(&literal(bytes.len())),
            term.truthy().iff(&truthy),
            number,
        ])
        .assert()
    }

    /// Whether the facts allow `script` to do to `stack` what the VM did, with every item
    /// and the size limit pinned to their real values. `None` when the model or the solver
    /// cannot say.
    fn admits(
        script: &[Token],
        stack: &[vm::Item],
        env: &vm::Env,
        outcome: &Outcome,
    ) -> Option<bool> {
        let inputs = names(stack.len());
        let (mut facts, mut items) = (BTreeSet::new(), BTreeSet::new());
        let run = execute(script, &inputs, false, &mut facts, &mut items).ok()?;
        let mut smt = assumptions(&vec![Kind::Bytes; stack.len()], &facts, &items);
        let max: BigInt = (BigInt::from(1) << (8 * MAX_ELEMENT_SIZE - 1)) - 1;
        let pinned = |name: &str, value: usize| Int::named(name).equals(&literal(value));
        smt += &Bool::and(&[
            Int::named("MAX").equals(&literal(max)),
            pinned("inputs", env.inputs.len()),
            pinned("outputs", env.outputs.len()),
            pinned("current", env.current),
            pinned("groups", env.groups.len()),
            Bool::named("assets").iff(&Bool::constant(!env.groups.is_empty())),
        ])
        .assert();
        // Equal bytes are one item, and different bytes are different items.
        let same = |term: &Item, bytes: &[u8]| -> String {
            let pairs = inputs.iter().zip(stack).map(|(input, item)| {
                let equal = term.equals(input);
                if **item == *bytes {
                    equal
                } else {
                    equal.not()
                }
            });
            Bool::all(&pairs.collect::<Vec<_>>()).assert()
        };
        for (input, item) in inputs.iter().zip(stack) {
            smt += &pin(input, item);
            smt += &same(input, item);
        }
        match outcome {
            None => smt += &run.ok.not().assert(),
            Some(result) => {
                if result.len() != run.stack.len() {
                    return Some(false);
                }
                smt += &run.ok.assert();
                for (slot, item) in run.stack.iter().zip(result) {
                    let number = match slot {
                        Slot::Raw(term) => {
                            smt += &pin(term, item);
                            smt += &same(term, item);
                            continue;
                        }
                        Slot::Const(value) => literal(*value),
                        Slot::Num(number) => number.clone(),
                    };
                    let Ok(value) = vm::decode(item) else {
                        return Some(false);
                    };
                    smt += &number.equals(&literal(value)).assert();
                }
            }
        }
        smt += "(check-sat)\n";
        match solve(&smt).ok()?.first().map(String::as_str) {
            Some("sat") => Some(true),
            Some("unsat") => Some(false),
            _ => None,
        }
    }

    /// `tools/superopt/check.sh` checks vectors made the same way against the VM, so a vector
    /// the facts rule out is a fact that does not hold in the VM.
    #[test]
    fn the_model_admits_what_the_vm_does() {
        if !solver() {
            return;
        }
        let every = std::env::var("SUPEROPT_AUDIT_EVERY").map_or(100, |n| n.parse().unwrap());
        let ops = [Negate1].into_iter().chain(SMALL_INTS).chain(vm::opcodes());
        let pushes = [&[17][..], &[0x80, 0], &[0], &[0xde, 0xad]].map(Token::push);
        let alphabet: Vec<Token> = ops.map(Token::from).chain(pushes).collect();
        let (mut seen, mut checked, mut undecided) = (0, 0, 0);
        crate::search::vectors(&alphabet, |script, stack, env, outcome| {
            seen += 1;
            if seen % every != 0 {
                return;
            }
            match admits(script, stack, &vm::envs()[env], outcome) {
                Some(admitted) => {
                    assert!(admitted, "{script:?} on {stack:?} gives {outcome:?}");
                    checked += 1;
                }
                None => undecided += 1,
            }
        });
        eprintln!("{checked} vectors admitted, {undecided} undecided");
        assert!(checked > undecided);
    }

    /// The near misses: scripts that agree on the fingerprint stacks and differ on another.
    #[test]
    fn does_not_prove_a_candidate_the_tests_refuted() {
        if !solver() {
            return;
        }
        let len = std::env::var("SUPEROPT_AUDIT_LEN").map_or(2, |len| len.parse().unwrap());
        let ops = [Negate1, Int0, Int1, Int2].into_iter().chain(vm::opcodes());
        let pushes = [&[17][..], &[0]].map(Token::push);
        let pushes = pushes.into_iter().chain([Token::Param(0), Token::Param(1)]);
        let alphabet: Vec<Token> = ops.map(Token::from).chain(pushes).collect();
        let refuted = crate::search::learn(&alphabet, len, 1).refuted;
        assert!(!refuted.is_empty());
        for (domain, lhs, rhs) in refuted {
            assert!(
                super::prove(&lhs, &rhs, domain).is_err(),
                "{domain:?}: {lhs:?} => {rhs:?}"
            );
        }
    }

    #[test]
    fn a_placeholder_is_an_unknown_item() {
        if !solver() {
            return;
        }
        let (a, b) = (Token::Param(0), Token::Param(1));
        let with = |param: &Token, ops: &[Opcode]| [vec![param.clone()], script(ops)].concat();
        let proven = [
            (with(&a, &[Equal, Verify]), with(&a, &[EqualVerify])),
            (with(&a, &[Dup, Add]), with(&a, &[Mul2])),
            (
                vec![a.clone(), b.clone(), Swap.into()],
                vec![b.clone(), a.clone()],
            ),
        ];
        for (lhs, rhs) in proven {
            let result = super::prove(&lhs, &rhs, Domain::Bytes);
            assert!(result.is_ok(), "{lhs:?} => {rhs:?}: {result:?}");
        }
        let refuted = [
            (vec![a.clone()], vec![b]),
            (with(&a, &[Size, Nip]), script(&[Int1])),
            (with(&a, &[Int0, Add]), vec![a]),
        ];
        for (lhs, rhs) in refuted {
            assert!(
                super::prove(&lhs, &rhs, Domain::Int).is_err(),
                "{lhs:?} => {rhs:?}"
            );
        }
    }

    #[test]
    fn reports_what_it_cannot_model() {
        assert_eq!(
            prove(&[IfDup], &[], Domain::Bytes),
            Err("OP_IFDUP is not modelled".to_string())
        );
        assert_eq!(
            prove(&[], &[Swap, Swap], Domain::Bytes),
            Err("the right side reads deeper".to_string())
        );
    }

    type Law = (Vec<Token>, Vec<Token>, Domain, Option<Domain>);

    /// The laws `src/back/stack_machine/validation.rs` normalizes terms by: each holds in its domain and,
    /// when it has a side condition, the VM breaks it in the weaker domain given.
    fn validator_laws() -> Vec<Law> {
        let ops = |ops: &[Opcode]| script(ops);
        let n = |value: i64| Token::push(&vm::encode(&BigInt::from(value)).unwrap());
        // The arms of an `OP_IF` under minimal if, which takes only 1 or the empty item.
        let (first, second) = (ops(&[Int1, EqualVerify]), ops(&[Int0, EqualVerify]));
        let check = [ops(&[Dup, Int0]), vec![n(1 << 15)], ops(&[Within, Verify])].concat();
        let sum = [
            ops(&[Dup]),
            vec![n(1 << 15), Mul.into(), n(1 << 30)],
            ops(&[Add, Drop]),
        ];
        let sum = sum.concat();
        let (bytes, num, flag) = (Domain::Bytes, Domain::Num, Domain::Bool);
        let mut laws = vec![
            (ops(&[Add1]), ops(&[Int1, Add]), bytes, None),
            (ops(&[Sub1]), ops(&[Int1, Sub]), bytes, None),
            (ops(&[NotEqual0]), ops(&[Not, Not]), bytes, None),
            (ops(&[EqualVerify]), ops(&[Equal, Verify]), bytes, None),
            (
                ops(&[NumEqualVerify]),
                ops(&[NumEqual, Verify]),
                bytes,
                None,
            ),
            (
                ops(&[CheckSigVerify]),
                ops(&[CheckSig, Verify]),
                bytes,
                None,
            ),
            (ops(&[Equal, Drop]), ops(&[Drop2]), bytes, None),
            (ops(&[Int1, Verify]), vec![], bytes, None),
            (ops(&[Not, Drop]), ops(&[Drop]), flag, Some(bytes)),
            (
                ops(&[InspectPacket, NotEqual0]),
                ops(&[InspectPacket]),
                bytes,
                None,
            ),
            (
                ops(&[InspectInputPacket, NotEqual0]),
                ops(&[InspectInputPacket]),
                bytes,
                None,
            ),
            (ops(&[Not, Not]), vec![], flag, Some(num)),
            (ops(&[Dup, Equal]), ops(&[Drop, Int1]), bytes, None),
            (
                ops(&[InspectPacket, Int1, Equal]),
                ops(&[InspectPacket]),
                bytes,
                None,
            ),
            (
                ops(&[InspectInputPacket, Int1, Equal]),
                ops(&[InspectInputPacket]),
                bytes,
                None,
            ),
            (ops(&[Int1, Equal]), vec![], flag, Some(num)),
            (ops(&[BoolAnd, Drop]), ops(&[Drop2]), flag, Some(bytes)),
            (
                ops(&[BoolAnd, Verify]),
                ops(&[Dup2, BoolAnd, Drop, Verify, Verify]),
                bytes,
                None,
            ),
            (
                ops(&[BoolAnd, Verify]),
                ops(&[Verify, Verify]),
                flag,
                Some(bytes),
            ),
            (
                [ops(&[Not]), first.clone()].concat(),
                second.clone(),
                bytes,
                None,
            ),
            (
                [ops(&[Not]), second.clone()].concat(),
                first.clone(),
                flag,
                Some(num),
            ),
            (
                [ops(&[Dup]), first.clone()].concat(),
                [first, ops(&[Int1])].concat(),
                bytes,
                None,
            ),
            (
                [ops(&[Dup]), second.clone()].concat(),
                [second, ops(&[Int0])].concat(),
                bytes,
                None,
            ),
            (ops(&[Dup, Verify]), ops(&[Verify, Int1]), flag, Some(num)),
            (
                [check.clone(), sum.clone()].concat(),
                check.clone(),
                bytes,
                None,
            ),
            ([sum.clone(), check.clone()].concat(), check, bytes, None),
            (sum, vec![], Domain::Int, Some(bytes)),
            (
                vec![n(3), Add.into(), n(5), Add.into()],
                vec![n(8), Add.into()],
                bytes,
                None,
            ),
            (
                vec![n(3), Mul.into(), n(5), Mul.into()],
                vec![n(15), Mul.into()],
                bytes,
                None,
            ),
            (ops(&[Dup2, Div, Drop, Div]), ops(&[Div]), bytes, None),
            (
                ops(&[Dup2, CheckSig, Drop, CheckSig]),
                ops(&[CheckSig]),
                bytes,
                None,
            ),
            (
                ops(&[Dup, InspectInputValue, Drop, InspectInputValue]),
                ops(&[InspectInputValue]),
                bytes,
                None,
            ),
        ];
        let commutative = [
            Add,
            Mul,
            BoolAnd,
            BoolOr,
            Equal,
            EqualVerify,
            NumEqual,
            NumEqualVerify,
            NumNotEqual,
            Min,
            Max,
            And,
            Or,
            Xor,
        ];
        laws.extend(commutative.map(|op| (ops(&[Swap, op]), ops(&[op]), bytes, None)));
        laws
    }

    #[test]
    fn proves_the_laws_the_translation_validator_normalizes_by() {
        if !solver() {
            return;
        }
        for (lhs, rhs, holds, breaks) in validator_laws() {
            let proof = super::prove(&lhs, &rhs, holds);
            assert!(proof.is_ok(), "{lhs:?} => {rhs:?}: {proof:?}");
            if let Some(weaker) = breaks {
                let proof = super::prove(&lhs, &rhs, weaker);
                assert!(proof.is_err(), "{lhs:?} => {rhs:?} in {weaker:?}");
                let verdict = crate::search::check(&lhs, &rhs, weaker);
                let differs = matches!(verdict, Verdict::Differs { .. });
                assert!(differs, "{lhs:?} => {rhs:?} in {weaker:?}: {verdict:?}");
            }
        }
    }

    /// Mutants of `fact`, dropped or negated, that no test tells from the model. A solver
    /// timeout under load can still catch one, so only a mutant missing here must be caught.
    const UNDETECTED: &[(&str, bool)] = &[
        ("bin2num shrinks", false),
        ("cat empty left", false),
        ("cat empty left", true),
        ("cat size", false),
        ("constant not a number", false),
        ("control txid size", false),
        ("current not negative", false),
        ("derived size", false),
        ("empty item is a number", false),
        ("found group exists", false),
        ("group total in range", false),
        ("group total in range", true),
        ("group total not negative", false),
        ("group total not negative", true),
        ("hashed script size", false),
        ("hashed script size", true),
        ("no control index", false),
        ("no group is 0", false),
        ("no group is 0", true),
        ("no lookup amount", false),
        ("no lookup amount", true),
        ("num2bin own size", false),
        ("num2bin own size", true),
        ("num2bin value", false),
        ("num2bin value", true),
        ("number size at most 520", false),
        ("number size not negative", false),
        ("outputs not negative", false),
        ("read most", false),
    ];

    #[test]
    fn every_fact_is_needed() {
        if !solver() {
            return;
        }
        let names: BTreeSet<&str> = include_str!("prove.rs")
            .split("fact(\"")
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
            .collect();
        let ops = [Negate1, Int0, Int1, Int2].into_iter().chain(vm::opcodes());
        let pushes = [&[17][..], &[0]].map(Token::push);
        let pushes = pushes.into_iter().chain([Token::Param(0), Token::Param(1)]);
        let alphabet: Vec<Token> = ops.map(Token::from).chain(pushes).collect();
        let refuted = crate::search::learn(&alphabet, 2, 1).refuted;
        let detectors: [fn(); 12] = [
            proves_the_laws_the_translation_validator_normalizes_by,
            proves_the_rewrites_the_compiler_applies,
            proves_rewrites_with_arithmetic_and_failure,
            proves_rewrites_that_read_the_transaction_or_hash,
            proves_rewrites_with_pushes,
            proves_rewrites_that_read_assets,
            proves_rewrites_over_slices_and_conversions,
            opaque_opcodes_are_functions_of_what_they_pop,
            a_proof_assumes_no_more_than_it_needs,
            does_not_prove_what_does_not_hold,
            a_placeholder_is_an_unknown_item,
            the_model_admits_what_the_vm_does,
        ];
        let mutants = names.iter().flat_map(|&name| [(name, false), (name, true)]);
        let mutants: Vec<_> = mutants.collect();
        let detected = |&(name, negated): &(&'static str, bool)| {
            MUTANT.set(Some((name, negated)));
            let caught = detectors
                .iter()
                .any(|&test| std::panic::catch_unwind(test).is_err())
                || (refuted.iter())
                    .any(|(domain, lhs, rhs)| super::prove(lhs, rhs, *domain).is_ok());
            MUTANT.set(None);
            caught
        };
        let caught = crate::jobs::each(4, &mutants, detected);
        let missed: Vec<_> = (mutants.iter().zip(caught))
            .filter(|(mutant, caught)| !caught && !UNDETECTED.contains(mutant))
            .collect();
        assert!(missed.is_empty(), "{missed:?}");
    }
}
