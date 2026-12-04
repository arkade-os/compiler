//! Proves a rewrite with an SMT solver. Both sides run on symbolic items, and the solver is
//! asked for items on which one side fails and the other does not, or the stacks differ.
//!
//! Items are an uninterpreted sort. Numbers enter through `isnum` and `val`, and every fact
//! asserted about them holds in the VM, so `unsat` is a proof. `sat` is not a disproof: the
//! facts leave out most of what the VM knows about bytes.

use std::collections::BTreeSet;
use std::io::Write;
use std::process::{Command, Stdio};

use arkade_compiler::opcodes::Opcode;

use crate::search::{Domain, DEPTH};
use crate::vm::{MAX_ELEMENT_SIZE, SMALL_INTS};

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
(assert (>= MAX 9223372036854775807))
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
(assert (and (<= 0 current) (< current inputs) (<= inputs 2147483647) (<= 0 outputs)))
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
    /// An integer term that is known to fit in an item.
    Num(String),
    /// An item term about which nothing is known.
    Raw(String),
}

enum Stop {
    Deep,
    Unsupported(Opcode),
}

const MAX_SATOSHI: u64 = 2_100_000_000_000_000;

fn literal(value: i64) -> String {
    if value < 0 {
        format!("(- {})", value.unsigned_abs())
    } else {
        value.to_string()
    }
}

/// How a number relates to the size of its encoding, as far as one and two bytes.
fn size_facts(number: &str, size: &str) -> String {
    format!(
        "(and (<= 0 {size}) (<= {size} {MAX_ELEMENT_SIZE}) (= (= {number} 0) (= {size} 0)) \
         (= (<= (abs {number}) 127) (<= {size} 1)) (= (<= (abs {number}) 32767) (<= {size} 2)))"
    )
}

struct Machine<'a> {
    /// Whether results are assumed to fit in an item.
    fits: bool,
    stack: Vec<Slot>,
    /// Conditions that all hold exactly when the script succeeds.
    ok: Vec<String>,
    facts: &'a mut BTreeSet<String>,
    /// Item terms, which are pairwise equal when they encode the same number.
    items: &'a mut BTreeSet<String>,
}

impl Machine<'_> {
    fn bounded(&self) -> bool {
        !self.fits
    }

    fn in_range(&self, number: &str) -> String {
        if self.bounded() {
            format!("(and (<= (- MAX) {number}) (<= {number} MAX))")
        } else {
            "true".to_string()
        }
    }

    /// Asserts what holds for every item, for a term that is an item whenever `exists` holds.
    /// An unguarded fact about a term the VM never builds would rule out the inputs on which
    /// the script fails, and the solver would then prove anything about them.
    fn know(&mut self, item: &str, exists: &str) {
        if !self.items.insert(item.to_string()) {
            return;
        }
        let value = format!("(val {item})");
        let range = self.in_range(&value);
        self.facts.insert(format!(
            "(=> {exists} (and (<= 0 (size {item})) (<= (size {item}) {MAX_ELEMENT_SIZE}) \
             (=> (= (size {item}) 0) (isnum {item})) \
             (=> (isnum {item}) (and {range} (= (truthy {item}) (not (= {value} 0))) {}))))",
            size_facts(&value, &format!("(size {item})"))
        ));
    }

    fn pop(&mut self) -> Result<Slot, Stop> {
        self.stack.pop().ok_or(Stop::Deep)
    }

    fn number(&mut self) -> Result<String, Stop> {
        Ok(match self.pop()? {
            Slot::Const(value) => literal(value),
            Slot::Num(number) => number,
            Slot::Raw(item) => {
                self.ok.push(format!("(isnum {item})"));
                format!("(val {item})")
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

    fn item(&mut self, slot: &Slot) -> String {
        let number = match slot {
            Slot::Raw(item) => return item.clone(),
            Slot::Const(value) => literal(*value),
            Slot::Num(number) => number.clone(),
        };
        let item = format!("(enc {number})");
        let range = self.in_range(&number);
        self.know(&item, &range);
        self.facts.insert(format!(
            "(=> {range} (and (isnum {item}) (= (val {item}) {number})))"
        ));
        item
    }

    fn size(&mut self, slot: &Slot) -> String {
        match slot {
            Slot::Raw(item) => format!("(size {item})"),
            Slot::Const(value) => {
                let size = format!("(nsize {})", literal(*value));
                self.facts.insert(size_facts(&literal(*value), &size));
                size
            }
            Slot::Num(number) => {
                let size = format!("(nsize {number})");
                self.facts.insert(size_facts(number, &size));
                size
            }
        }
    }

    fn truthy(slot: &Slot) -> String {
        match slot {
            Slot::Const(value) => (*value != 0).to_string(),
            Slot::Num(number) => format!("(not (= {number} 0))"),
            Slot::Raw(item) => format!("(truthy {item})"),
        }
    }

    fn push_number(&mut self, number: String) {
        self.ok.push(self.in_range(&number));
        self.stack.push(Slot::Num(number));
    }

    fn push_bool(&mut self, condition: &str) {
        self.stack.push(Slot::Num(format!("(ite {condition} 1 0)")));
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
    fn read(&mut self, number: String, least: i64, most: u64) {
        self.facts.insert(format!(
            "(and (<= {} {number}) (<= {number} {most}))",
            literal(least)
        ));
        self.stack.push(Slot::Num(number));
    }

    /// Pushes an item of `size` bytes that is a function of other items or the transaction.
    fn derive(&mut self, item: String, size: usize) {
        self.know(&item, "true");
        self.facts.insert(format!("(= (size {item}) {size})"));
        self.stack.push(Slot::Raw(item));
    }

    /// Pops the index of one of `count` inputs or outputs.
    fn position(&mut self, count: &str) -> Result<String, Stop> {
        let index = self.number()?;
        self.ok.push(format!(
            "(and (<= 0 {index}) (<= {index} 2147483647) (< {index} {count}))"
        ));
        Ok(index)
    }

    /// Pushes the witness program and version of a script pubkey, or its hash and -1.
    fn script(&mut self, side: &str, index: &str) {
        self.ok.push(format!("({side}_script_ok {index})"));
        let program = format!("({side}_program {index})");
        self.know(&program, "true");
        self.facts.insert(format!(
            "(=> (= ({side}_version {index}) (- 1)) (= (size {program}) 32))"
        ));
        self.stack.push(Slot::Raw(program));
        self.read(format!("({side}_version {index})"), -1, 16);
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
                let (left_size, right_size) = (self.size(&left), self.size(&right));
                let (left, right) = (self.item(&left), self.item(&right));
                let joined = format!("(cat {left} {right})");
                let fits = if self.bounded() {
                    format!("(<= (+ {left_size} {right_size}) {MAX_ELEMENT_SIZE})")
                } else {
                    "true".to_string()
                };
                self.know(&joined, &fits);
                self.facts.insert(format!(
                    "(=> {fits} (and (= (size {joined}) (+ {left_size} {right_size})) \
                     (=> (= {left_size} 0) (= {joined} {right})) \
                     (=> (= {right_size} 0) (= {joined} {left}))))"
                ));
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

    /// The hashes, as unknown functions of known size.
    fn hash(&mut self, op: Opcode) -> Result<bool, Stop> {
        match op {
            Opcode::Sha256
            | Opcode::Ripemd160
            | Opcode::Sha1
            | Opcode::Hash160
            | Opcode::Hash256 => {
                let top = self.pop()?;
                let item = self.item(&top);
                let inner = format!("(sha256 {item})");
                match op {
                    Opcode::Sha256 => self.derive(inner, 32),
                    Opcode::Ripemd160 => self.derive(format!("(ripemd160 {item})"), 20),
                    Opcode::Sha1 => self.derive(format!("(sha1 {item})"), 20),
                    Opcode::Hash160 => self.derive(format!("(ripemd160 {inner})"), 20),
                    _ => self.derive(format!("(sha256 {inner})"), 32),
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Reads of the transaction.
    fn inspect(&mut self, op: Opcode) -> Result<bool, Stop> {
        match op {
            Opcode::Txid => self.derive("txid".to_string(), 32),
            Opcode::TxWeight => self.read("weight".to_string(), 0, u64::MAX >> 1),
            Opcode::InspectVersion => self.read("version".to_string(), 0, u32::MAX.into()),
            Opcode::InspectLockTime => self.read("locktime".to_string(), 0, u32::MAX.into()),
            Opcode::InspectNumInputs => self.read("inputs".to_string(), 1, u64::MAX >> 1),
            Opcode::InspectNumOutputs => self.read("outputs".to_string(), 0, u64::MAX >> 1),
            Opcode::PushCurrentInputIndex => self.read("current".to_string(), 0, u64::MAX >> 1),
            Opcode::InspectInputOutpoint => {
                let index = self.position("inputs")?;
                self.derive(format!("(in_txid {index})"), 32);
                self.read(format!("(in_vout {index})"), 0, u32::MAX.into());
            }
            Opcode::InspectInputSequence => {
                let index = self.position("inputs")?;
                self.read(format!("(in_sequence {index})"), 0, u32::MAX.into());
            }
            Opcode::InspectInputValue | Opcode::InspectOutputValue => {
                let (side, count) = match op {
                    Opcode::InspectInputValue => ("in", "inputs"),
                    _ => ("out", "outputs"),
                };
                let index = self.position(count)?;
                self.ok.push(format!("({side}_value_ok {index})"));
                self.read(format!("({side}_value {index})"), 0, MAX_SATOSHI);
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

    /// Numeric opcodes, which fail on an operand that is not a number.
    fn arithmetic(&mut self, op: Opcode) -> Result<bool, Stop> {
        match op {
            Opcode::Add1
            | Opcode::Sub1
            | Opcode::Mul2
            | Opcode::Div2
            | Opcode::Negate
            | Opcode::Abs
            | Opcode::Not
            | Opcode::NotEqual0 => {
                let value = self.number()?;
                self.push_number(match op {
                    Opcode::Add1 => format!("(+ {value} 1)"),
                    Opcode::Sub1 => format!("(- {value} 1)"),
                    Opcode::Mul2 => format!("(* 2 {value})"),
                    Opcode::Div2 => format!("(tdiv {value} 2)"),
                    Opcode::Negate => format!("(- {value})"),
                    Opcode::Abs => format!("(abs {value})"),
                    Opcode::Not => format!("(ite (= {value} 0) 1 0)"),
                    _ => format!("(ite (= {value} 0) 0 1)"),
                });
            }
            Opcode::Within => {
                let (max, min, value) = (self.number()?, self.number()?, self.number()?);
                self.push_bool(&format!("(and (<= {min} {value}) (< {value} {max}))"));
            }
            Opcode::Add
            | Opcode::Sub
            | Opcode::Mul
            | Opcode::Div
            | Opcode::Mod
            | Opcode::Min
            | Opcode::Max
            | Opcode::BoolAnd
            | Opcode::BoolOr
            | Opcode::NumEqual
            | Opcode::NumEqualVerify
            | Opcode::NumNotEqual
            | Opcode::LessThan
            | Opcode::LessThanOrEqual
            | Opcode::GreaterThan
            | Opcode::GreaterThanOrEqual => {
                let (right, left) = (self.number()?, self.number()?);
                if matches!(op, Opcode::Div | Opcode::Mod) {
                    self.ok.push(format!("(not (= {right} 0))"));
                }
                let compare = |sign: &str| format!("(ite ({sign} {left} {right}) 1 0)");
                self.push_number(match op {
                    Opcode::Add => format!("(+ {left} {right})"),
                    Opcode::Sub => format!("(- {left} {right})"),
                    Opcode::Mul => format!("(* {left} {right})"),
                    Opcode::Div => format!("(tdiv {left} {right})"),
                    Opcode::Mod => format!("(- {left} (* {right} (tdiv {left} {right})))"),
                    Opcode::Min => format!("(ite (< {left} {right}) {left} {right})"),
                    Opcode::Max => format!("(ite (> {left} {right}) {left} {right})"),
                    Opcode::BoolAnd => {
                        format!("(ite (and (not (= {left} 0)) (not (= {right} 0))) 1 0)")
                    }
                    Opcode::BoolOr => {
                        format!("(ite (or (not (= {left} 0)) (not (= {right} 0))) 1 0)")
                    }
                    Opcode::NumNotEqual => format!("(ite (= {left} {right}) 0 1)"),
                    Opcode::LessThan => compare("<"),
                    Opcode::LessThanOrEqual => compare("<="),
                    Opcode::GreaterThan => compare(">"),
                    Opcode::GreaterThanOrEqual => compare(">="),
                    _ => compare("="),
                });
                if op == Opcode::NumEqualVerify {
                    self.verify()?;
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn step(&mut self, op: Opcode) -> Result<(), Stop> {
        let modelled = self.constant(op)
            || self.shuffle(op)?
            || self.bytes(op)?
            || self.hash(op)?
            || self.inspect(op)?
            || self.arithmetic(op)?;
        // OP_IFDUP leaves a stack whose height depends on an item.
        modelled.then_some(()).ok_or(Stop::Unsupported(op))
    }

    /// Whether two slots hold the same bytes. A number has one encoding, so an item equals
    /// a number exactly when it is that number.
    fn equal(&mut self, left: &Slot, right: &Slot) -> String {
        match (left, right) {
            (Slot::Raw(left), Slot::Raw(right)) => format!("(= {left} {right})"),
            (Slot::Raw(item), number) | (number, Slot::Raw(item)) => {
                let Slot::Raw(encoded) = Slot::Raw(self.item(number)) else {
                    unreachable!()
                };
                format!("(= {item} {encoded})")
            }
            (left, right) => {
                let number = |slot: &Slot| match slot {
                    Slot::Const(value) => literal(*value),
                    Slot::Num(number) | Slot::Raw(number) => number.clone(),
                };
                format!("(= {} {})", number(left), number(right))
            }
        }
    }
}

struct Run {
    ok: String,
    stack: Vec<Slot>,
}

fn all(conditions: &[String]) -> String {
    match conditions {
        [] => "true".to_string(),
        conditions => format!("(and {})", conditions.join(" ")),
    }
}

fn execute(
    script: &[Opcode],
    inputs: &[String],
    fits: bool,
    facts: &mut BTreeSet<String>,
    items: &mut BTreeSet<String>,
) -> Result<Run, Stop> {
    let mut machine = Machine {
        fits,
        stack: inputs.iter().cloned().map(Slot::Raw).collect(),
        ok: Vec::new(),
        facts,
        items,
    };
    for input in inputs {
        machine.know(input, "true");
    }
    for &op in script {
        machine.step(op)?;
    }
    Ok(Run {
        ok: all(&machine.ok),
        stack: machine.stack,
    })
}

fn names(depth: usize) -> Vec<String> {
    (0..depth).map(|index| format!("x{index}")).collect()
}

/// The declarations, what is assumed about the inputs, and every fact gathered.
fn assumptions(kinds: &[Kind], facts: &BTreeSet<String>, items: &BTreeSet<String>) -> String {
    let mut smt = PRELUDE.to_string();
    for (input, kind) in names(kinds.len()).iter().zip(kinds) {
        smt += &format!("(declare-const {input} Item)\n");
        smt += &match kind {
            Kind::Bytes => String::new(),
            Kind::Num => format!("(assert (isnum {input}))\n"),
            Kind::Bool => format!(
                "(assert (and (isnum {input}) (or (= (val {input}) 0) (= (val {input}) 1))))\n"
            ),
        };
    }
    for fact in facts {
        smt += &format!("(assert {fact})\n");
    }
    let items: Vec<&String> = items.iter().collect();
    for (index, left) in items.iter().enumerate() {
        for right in &items[index + 1..] {
            smt += &format!(
                "(assert (=> (and (isnum {left}) (isnum {right}) \
                 (= (val {left}) (val {right}))) (= {left} {right})))\n"
            );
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
fn depth(script: &[Opcode]) -> Result<usize, String> {
    for depth in 0..=DEPTH {
        let (mut facts, mut items) = (BTreeSet::new(), BTreeSet::new());
        match execute(script, &names(depth), false, &mut facts, &mut items) {
            Err(Stop::Deep) => {}
            Err(stop) => return Err(unmodelled(stop)),
            Ok(_) => return Ok(depth),
        }
    }
    Err(format!("the left side reads more than {DEPTH} items"))
}

/// The query whose second `check-sat` is `unsat` exactly when the solver proves `rhs` can
/// replace `lhs` under `assumed`, or why there is none.
fn query(lhs: &[Opcode], rhs: &[Opcode], assumed: &Assumption) -> Result<String, String> {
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
        all(&pairs
            .map(|(left, right)| machine.equal(left, right))
            .collect::<Vec<_>>())
    } else {
        "false".to_string()
    };

    let mut smt = assumptions(&assumed.kinds, &facts, &items);
    // The facts must have a model, or the proof below would hold for any two scripts.
    smt += "(check-sat)\n";
    smt += &format!(
        "(assert (not (and (= {} {}) (=> {} {same}))))\n(check-sat)\n",
        left.ok, right.ok, left.ok
    );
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

fn holds(lhs: &[Opcode], rhs: &[Opcode], assumed: &Assumption) -> Result<(), String> {
    let answers = solve(&query(lhs, rhs, assumed)?)?;
    match answers.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["sat", "unsat"] => Ok(()),
        ["sat", "sat"] => Err("the solver found items it cannot tell apart".to_string()),
        _ => Err("the solver gave up".to_string()),
    }
}

/// When Z3 proves that `rhs` can replace `lhs` in `domain`, the least it had to assume about
/// each item; else why the rewrite is not proven.
pub fn prove(lhs: &[Opcode], rhs: &[Opcode], domain: Domain) -> Result<Assumption, String> {
    let mut assumed = Assumption::uniform(domain, depth(lhs)?);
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
    use num_bigint::{BigInt, Sign};

    use super::*;
    use crate::search::Outcome;
    use crate::vm::{self, Item};
    use Opcode::*;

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
        let dropped = arkade_compiler::BOOLEAN_RESULTS.map(|op| (vec![op, NotEqual0], vec![op]));
        let table = arkade_compiler::REWRITES
            .iter()
            .map(|(from, to)| (from.to_vec(), to.to_vec()));
        let mut unmodelled = Vec::new();
        for (from, to) in table.chain(dropped) {
            match prove(&from, &to, Domain::Bytes) {
                Ok(assumed) => assert_eq!(assumed.to_string(), "", "{from:?}"),
                Err(reason) if reason.ends_with("is not modelled") => unmodelled.push(from),
                Err(reason) => panic!("{from:?} => {to:?}: {reason}"),
            }
        }
        assert_eq!(
            unmodelled,
            [
                vec![InspectPacket, Int1, EqualVerify],
                vec![InspectInputPacket, Int1, EqualVerify],
                vec![CheckSig, Verify],
                vec![CheckSig, NotEqual0],
                vec![CheckSigFromStack, NotEqual0],
            ]
        );
    }

    fn pin(term: &str, bytes: &[u8]) -> String {
        let number = match vm::decode(bytes) {
            Ok(number) if number.sign() == Sign::Minus => {
                format!("(isnum {term}) (= (val {term}) (- {}))", number.magnitude())
            }
            Ok(number) => format!("(isnum {term}) (= (val {term}) {number})"),
            Err(_) => format!("(not (isnum {term}))"),
        };
        format!(
            "(assert (and (= (size {term}) {}) (= (truthy {term}) {}) {number}))\n",
            bytes.len(),
            vm::is_true(bytes)
        )
    }

    /// Whether the facts allow `script` to do to `stack` what the VM did, with every item
    /// and the size limit pinned to their real values. `None` when the model or the solver
    /// cannot say.
    fn admits(script: &[Opcode], stack: &[Item], env: &vm::Env, outcome: &Outcome) -> Option<bool> {
        let inputs = names(stack.len());
        let (mut facts, mut items) = (BTreeSet::new(), BTreeSet::new());
        let run = execute(script, &inputs, false, &mut facts, &mut items).ok()?;
        let mut smt = assumptions(&vec![Kind::Bytes; stack.len()], &facts, &items);
        let max = (BigInt::from(1) << (8 * MAX_ELEMENT_SIZE - 1)) - 1;
        smt += &format!(
            "(assert (and (= MAX {max}) (= inputs {}) (= outputs {}) (= current {})))\n",
            env.inputs.len(),
            env.outputs.len(),
            env.current
        );
        let same = |term: &str, bytes: &[u8]| -> String {
            let pairs = inputs.iter().zip(stack).map(|(input, item)| {
                let equal = format!("(= {term} {input})");
                if **item == *bytes {
                    equal
                } else {
                    format!("(not {equal})")
                }
            });
            format!("(assert {})\n", all(&pairs.collect::<Vec<_>>()))
        };
        for (input, item) in inputs.iter().zip(stack) {
            smt += &pin(input, item);
            smt += &same(input, item);
        }
        match outcome {
            None => smt += &format!("(assert (not {}))\n", run.ok),
            Some(result) => {
                if result.len() != run.stack.len() {
                    return Some(false);
                }
                smt += &format!("(assert {})\n", run.ok);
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
                    let value = match value.sign() {
                        Sign::Minus => format!("(- {})", value.magnitude()),
                        _ => value.to_string(),
                    };
                    smt += &format!("(assert (= {number} {value}))\n");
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

    /// `scripts/e2e.sh` checks the same vectors against the VM, so a vector the facts rule
    /// out is a fact that does not hold in the VM.
    #[test]
    fn the_model_admits_what_the_vm_does() {
        if !solver() {
            return;
        }
        let every = std::env::var("SUPEROPT_AUDIT_EVERY").map_or(100, |n| n.parse().unwrap());
        let alphabet: Vec<Opcode> = [Negate1]
            .into_iter()
            .chain(SMALL_INTS)
            .chain(vm::OPCODES)
            .collect();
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
        let alphabet: Vec<Opcode> = [Negate1, Int0, Int1, Int2]
            .into_iter()
            .chain(crate::vm::OPCODES)
            .collect();
        let refuted = crate::search::learn(&alphabet, len).refuted;
        assert!(!refuted.is_empty());
        for (domain, lhs, rhs) in refuted {
            assert!(
                prove(&lhs, &rhs, domain).is_err(),
                "{domain:?}: {lhs:?} => {rhs:?}"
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
}
