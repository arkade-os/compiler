//! Exhaustive search for shorter equivalents: scripts are grouped by what they do to a fixed
//! set of stacks, and a script that lands in the group of a shorter one becomes a rewrite once
//! a larger set of stacks agrees.

use std::collections::hash_map::{DefaultHasher, Entry};
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::ops::ControlFlow;

use arkade_compiler::opcodes::Opcode;
use clap::ValueEnum;
use num_bigint::BigInt;

use crate::assets;
use crate::vm::{self, Halt, Item, MAX_ELEMENT_SIZE, SMALL_INTS};

/// Items of each test stack. A script that reaches deeper is out of scope.
pub const DEPTH: usize = 6;
const FINGERPRINTS: usize = 96;
const CHECKS: usize = 2048;

/// What a rewrite assumes about the items its left side reads, weakest first; each domain
/// contains the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Domain {
    /// Any items, including ones no numeric opcode accepts.
    Bytes,
    /// Minimally encoded numbers of any size the VM allows.
    Num,
    /// Numbers small enough that no result outgrows an item.
    Int,
    /// 0 or 1 in minimal encoding.
    Bool,
}

impl Domain {
    pub const ALL: [Domain; 4] = [Domain::Bytes, Domain::Num, Domain::Int, Domain::Bool];

    pub fn name(self) -> &'static str {
        match self {
            Domain::Bytes => "bytes",
            Domain::Num => "num",
            Domain::Int => "int",
            Domain::Bool => "bool",
        }
    }
}

/// The stack a script leaves, or `None` when it fails.
pub type Outcome = Option<Vec<Item>>;

fn number(value: impl Into<BigInt>) -> Item {
    vm::encode(&value.into()).expect("test numbers fit in an item")
}

fn pool(domain: Domain) -> Vec<Item> {
    let power = |bits: u32| BigInt::from(1) << bits;
    let mut pool = vec![number(0), number(1)];
    if domain == Domain::Bool {
        return pool;
    }
    let small = [
        -1,
        2,
        3,
        4,
        5,
        16,
        17,
        -2,
        127,
        128,
        -128,
        255,
        256,
        i64::from(i32::MAX),
        1 << 31,
        -(1 << 31),
        i64::MAX,
    ];
    pool.extend(small.map(number));
    pool.extend([power(64) + 1, power(255) - 19, 19 - power(255)].map(number));
    if domain == Domain::Int {
        return pool;
    }
    let max: BigInt = power(4159) - 1;
    pool.extend(
        [
            -max.clone(),
            max.clone() - 1,
            max.clone() >> 1,
            max,
            power(2080),
            -power(2080),
        ]
        .map(number),
    );
    if domain == Domain::Num {
        return pool;
    }
    let mut long = vec![0x11; MAX_ELEMENT_SIZE];
    long[MAX_ELEMENT_SIZE - 1] = 0;
    let raw: [&[u8]; 6] = [
        &[0x00],
        &[0x80],
        &[0x01, 0x00],
        &[0x00, 0x80],
        &[0xde, 0xad, 0x00],
        &long,
    ];
    pool.extend(raw.map(Item::from));
    pool
}

/// Pairwise different items: scripts that only move items agree on every stack once they
/// agree on this one.
fn distinct() -> Vec<Item> {
    (1001..)
        .take(DEPTH)
        .map(|value: i32| number(value))
        .collect()
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 33).expect("31 bits fit in usize") % bound
    }
}

/// An item from the pool, or when `fresh` sometimes a number that is not in it.
fn any(pool: &[Item], fresh: bool, rng: &mut Rng) -> Item {
    if !fresh || rng.below(5) >= 2 {
        return Item::clone(&pool[rng.below(pool.len())]);
    }
    let magnitude = BigInt::from(rng.0) >> rng.below(64);
    number(if rng.below(2) == 0 {
        magnitude
    } else {
        -magnitude
    })
}

fn belongs(item: &Item, domain: Domain, pool: &[Item]) -> bool {
    match domain {
        Domain::Bytes => true,
        Domain::Bool => pool.contains(item),
        Domain::Num | Domain::Int => vm::decode(item).is_ok(),
    }
}

/// `count` stacks of `DEPTH` items from the domain, top last. `fresh` mixes in numbers that
/// are not in the pool.
///
/// Chance rarely makes the two top items equal or the top three small enough to be the
/// indexes a read takes, and never makes one an item of the transaction or the other's
/// hash; each of those decides a comparison or a read. So a quarter of the stacks get equal
/// tops, and an eighth each get an item of their transaction, an asset of it under the
/// index that holds it, small tops, and in `bytes` a hash.
fn stacks(domain: Domain, count: usize, fresh: bool) -> Vec<Vec<Item>> {
    let pool = pool(domain);
    let (top, below) = (DEPTH - 1, DEPTH - 2);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut stacks = Vec::with_capacity(count);
    if domain == Domain::Bytes {
        stacks.push(distinct());
    }
    stacks.extend(pool.iter().map(|item| vec![Item::clone(item); DEPTH]));
    while stacks.len() < count {
        let fresh = fresh && domain != Domain::Bool;
        let mut stack: Vec<Item> = (0..DEPTH).map(|_| any(&pool, fresh, &mut rng)).collect();
        match rng.below(8) {
            0 | 1 => stack[below] = Item::clone(&stack[top]),
            2 => {
                let mut read = vm::env(stacks.len()).items();
                read.retain(|item| belongs(item, domain, &pool));
                if !read.is_empty() {
                    stack[top - rng.below(2)] = Item::clone(&read[rng.below(read.len())]);
                }
            }
            4 => {
                let mut held = assets::references(vm::env(stacks.len()));
                held.retain(|items| items.iter().all(|item| belongs(item, domain, &pool)));
                if !held.is_empty() {
                    stack[DEPTH - 3..].clone_from_slice(&held[rng.below(held.len())]);
                }
            }
            3 if domain == Domain::Bytes => {
                let hash = vm::HASHES[rng.below(vm::HASHES.len())];
                let (from, to) = [(top, below), (below, top)][rng.below(2)];
                stack[to] = vm::hash(hash, &stack[from]).into();
            }
            5 => {
                let bound = if domain == Domain::Bool { 2 } else { 3 };
                stack[DEPTH - 3..].fill_with(|| number(rng.below(bound)));
            }
            _ => {}
        }
        stacks.push(stack);
    }
    stacks
}

fn fingerprint(outcomes: &[Outcome]) -> u64 {
    let mut hasher = DefaultHasher::new();
    outcomes.hash(&mut hasher);
    hasher.finish()
}

/// Every state after `op`; the `index`th state runs in the `index`th transaction.
fn advance(states: &[Outcome], op: Opcode) -> Option<Vec<Outcome>> {
    states
        .iter()
        .enumerate()
        .map(|(index, state)| {
            let Some(stack) = state else {
                return Some(None);
            };
            let mut stack = stack.clone();
            match vm::step(op, &mut stack, vm::env(index)) {
                Ok(()) => Some(Some(stack)),
                Err(Halt::Fail) => Some(None),
                Err(Halt::Deep) => None,
            }
        })
        .collect()
}

type Pruned = HashSet<Vec<Opcode>>;

/// Calls `leaf` with every script that extends `script` by `remaining` opcodes, contains no
/// pruned window, and stays within the known items.
fn walk<F>(
    alphabet: &[Opcode],
    remaining: usize,
    script: &mut Vec<Opcode>,
    states: &[Outcome],
    pruned: &mut Pruned,
    leaf: &mut F,
) -> ControlFlow<()>
where
    F: FnMut(&[Opcode], &[Outcome], &mut Pruned) -> ControlFlow<()>,
{
    if remaining == 0 {
        return leaf(script, states, pruned);
    }
    for &op in alphabet {
        script.push(op);
        // Windows that end earlier were checked when their last opcode was pushed.
        let reducible = (0..script.len()).any(|start| pruned.contains(&script[start..]));
        if !reducible {
            if let Some(next) = advance(states, op) {
                walk(alphabet, remaining - 1, script, &next, pruned, leaf)?;
            }
        }
        script.pop();
    }
    ControlFlow::Continue(())
}

#[derive(Debug, PartialEq)]
pub enum Verdict {
    Equivalent {
        /// Items the left side reads; the rewrite assumes the stack holds them.
        depth: usize,
        /// Items the right side can add to the left side's stack peak.
        raise: usize,
        /// Both sides only move items, which makes agreement on one stack of different
        /// items a proof. Otherwise the rewrite is only tested.
        proven: bool,
    },
    Differs {
        stack: Vec<Item>,
        lhs: Outcome,
        rhs: Outcome,
    },
    /// A side reads an item the left side is not known to have.
    Deep,
}

fn moves_only(script: &[Opcode]) -> bool {
    use Opcode::{
        Drop, Drop2, Dup, Dup2, Dup3, Nip, Over, Over2, Pick, Put, Roll, Rot, Rot2, Swap, Swap2,
        Tuck,
    };
    let mut ops = script.iter();
    while let Some(op) = ops.next() {
        let moves = if SMALL_INTS.contains(op) {
            matches!(ops.next(), Some(Pick | Roll | Put))
        } else {
            matches!(
                op,
                Drop | Drop2
                    | Dup
                    | Dup2
                    | Dup3
                    | Nip
                    | Over
                    | Over2
                    | Rot
                    | Rot2
                    | Swap
                    | Swap2
                    | Tuck
            )
        };
        if !moves {
            return false;
        }
    }
    true
}

fn top(stack: &[Item], depth: usize) -> &[Item] {
    &stack[stack.len() - depth..]
}

fn compare(lhs: &[Opcode], rhs: &[Opcode], checks: &[Vec<Item>]) -> Verdict {
    let run =
        |script, index: usize, depth| vm::run(script, top(&checks[index], depth), vm::env(index));
    let reads = |depth: usize| {
        (0..FINGERPRINTS.min(checks.len())).all(|index| run(lhs, index, depth).is_ok())
    };
    let Some(depth) = (0..=DEPTH).find(|&depth| reads(depth)) else {
        return Verdict::Deep;
    };
    let mut raise = 0;
    for (index, stack) in checks.iter().enumerate() {
        let stack = top(stack, depth);
        let (Ok((left, left_peak)), Ok((right, right_peak))) =
            (run(lhs, index, depth), run(rhs, index, depth))
        else {
            return Verdict::Deep;
        };
        if left != right {
            return Verdict::Differs {
                stack: stack.to_vec(),
                lhs: left,
                rhs: right,
            };
        }
        raise = raise.max(right_peak.saturating_sub(left_peak));
    }
    let distinct = distinct();
    let result =
        |script| vm::run(script, top(&distinct, depth), vm::env(0)).map(|(outcome, _)| outcome);
    let proven = moves_only(lhs) && moves_only(rhs) && result(lhs) == result(rhs);
    Verdict::Equivalent {
        depth,
        raise,
        proven,
    }
}

/// Whether `rhs` can replace `lhs` when the items `lhs` reads are in `domain`.
pub fn check(lhs: &[Opcode], rhs: &[Opcode], domain: Domain) -> Verdict {
    compare(lhs, rhs, &stacks(domain, CHECKS, true))
}

#[derive(Debug)]
pub struct Rule {
    pub domain: Domain,
    pub lhs: Vec<Opcode>,
    pub rhs: Vec<Opcode>,
    pub verdict: Verdict,
}

#[derive(Debug, Default)]
pub struct Learned {
    pub rules: Vec<Rule>,
    /// Shortest scripts that fail on every stack of the domain.
    pub dead: Vec<(Domain, Vec<Opcode>)>,
    /// Candidates the fingerprint stacks matched and the larger set told apart.
    pub refuted: Vec<(Domain, Vec<Opcode>, Vec<Opcode>)>,
}

/// Rewrites from scripts of at most `max_len` opcodes over `alphabet` to shorter ones. No rule's
/// left side contains another's, and a rule is listed under the weakest domain it holds in.
pub fn learn(alphabet: &[Opcode], max_len: usize) -> Learned {
    let mut learned = Learned::default();
    let mut pruned = Pruned::new();
    for domain in Domain::ALL {
        let start: Vec<Outcome> = stacks(domain, FINGERPRINTS, false)
            .into_iter()
            .map(Some)
            .collect();
        let checks = stacks(domain, CHECKS, true);
        let mut shortest: HashMap<u64, Vec<Opcode>> = HashMap::new();
        for len in 0..=max_len {
            let mut leaf = |script: &[Opcode], outcomes: &[Outcome], pruned: &mut Pruned| {
                let fails = |(index, stack): (usize, &Vec<Item>)| {
                    matches!(vm::run(script, stack, vm::env(index)), Ok((None, _)))
                };
                if outcomes.iter().all(Option::is_none) && checks.iter().enumerate().all(fails) {
                    learned.dead.push((domain, script.to_vec()));
                    pruned.insert(script.to_vec());
                    return ControlFlow::Continue(());
                }
                match shortest.entry(fingerprint(outcomes)) {
                    Entry::Vacant(entry) => {
                        entry.insert(script.to_vec());
                    }
                    Entry::Occupied(entry) if entry.get().len() < script.len() => {
                        let verdict = compare(script, entry.get(), &checks);
                        if matches!(verdict, Verdict::Equivalent { .. }) {
                            pruned.insert(script.to_vec());
                            learned.rules.push(Rule {
                                domain,
                                lhs: script.to_vec(),
                                rhs: entry.get().clone(),
                                verdict,
                            });
                        } else if matches!(verdict, Verdict::Differs { .. }) {
                            let pair = (domain, script.to_vec(), entry.get().clone());
                            learned.refuted.push(pair);
                        }
                    }
                    Entry::Occupied(_) => {}
                }
                ControlFlow::Continue(())
            };
            let _ = walk(
                alphabet,
                len,
                &mut Vec::new(),
                &start,
                &mut pruned,
                &mut leaf,
            );
        }
    }
    learned
}

/// The shortest script over `alphabet` that can replace `script` in `domain` and is shorter
/// than `below` opcodes. `Err` when `script` reaches below `DEPTH` items.
pub fn optimize(
    script: &[Opcode],
    domain: Domain,
    alphabet: &[Opcode],
    below: usize,
) -> Result<Option<(Vec<Opcode>, Verdict)>, Halt> {
    let fingerprints = stacks(domain, FINGERPRINTS, false);
    let target = fingerprints
        .iter()
        .enumerate()
        .map(|(index, stack)| vm::run(script, stack, vm::env(index)).map(|(outcome, _)| outcome))
        .collect::<Result<Vec<Outcome>, Halt>>()?;
    let start: Vec<Outcome> = fingerprints.into_iter().map(Some).collect();
    let checks = stacks(domain, CHECKS, true);
    let mut found = None;
    for len in 0..below {
        let mut leaf = |candidate: &[Opcode], outcomes: &[Outcome], _: &mut Pruned| {
            if outcomes != target {
                return ControlFlow::Continue(());
            }
            let verdict = compare(script, candidate, &checks);
            if !matches!(verdict, Verdict::Equivalent { .. }) {
                return ControlFlow::Continue(());
            }
            found = Some((candidate.to_vec(), verdict));
            ControlFlow::Break(())
        };
        let mut none = Pruned::new();
        if walk(alphabet, len, &mut Vec::new(), &start, &mut none, &mut leaf).is_break() {
            break;
        }
    }
    Ok(found)
}

/// Every opcode alone and random scripts, each with stacks and the results `vm` computes.
pub fn vectors(alphabet: &[Opcode], mut emit: impl FnMut(&[Opcode], &[Item], usize, &Outcome)) {
    let checks = stacks(Domain::Bytes, CHECKS, true);
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let singles = alphabet.iter().map(|&op| (vec![op], 400));
    let random: Vec<_> = (0..3000)
        .map(|_| {
            let len = 2 + rng.below(4);
            let script = (0..len).map(|_| alphabet[rng.below(alphabet.len())]);
            (script.collect::<Vec<_>>(), 4)
        })
        .collect();
    for (script, count) in singles.chain(random) {
        for round in 0..count {
            let index = rng.below(checks.len());
            let mut stack = checks[index].clone();
            // Most reads reject any index that is not small, so an opcode alone gets them.
            if script.len() == 1 && round % 2 == 1 {
                stack[DEPTH - 3..].fill_with(|| number(rng.below(3)));
            }
            if let Ok((outcome, _)) = vm::run(&script, &stack, vm::env(index)) {
                emit(&script, &stack, index % vm::envs().len(), &outcome);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Opcode::*;

    fn alphabet() -> Vec<Opcode> {
        [Negate1, Int0, Int1, Int2]
            .into_iter()
            .chain(vm::opcodes())
            .collect()
    }

    fn rule(learned: &Learned, lhs: &[Opcode]) -> Option<(Domain, Vec<Opcode>)> {
        let rule = learned.rules.iter().find(|rule| rule.lhs == lhs)?;
        Some((rule.domain, rule.rhs.clone()))
    }

    #[test]
    fn learns_the_rewrites_the_compiler_already_applies() {
        let learned = learn(&alphabet(), 2);
        for (lhs, rhs) in [
            (&[Int0, Pick][..], &[Dup][..]),
            (&[Int1, Pick], &[Over]),
            (&[Int0, Put], &[Nip]),
            (&[Int0, Roll], &[]),
            (&[Swap, Swap], &[]),
            (&[Int1, Roll], &[Swap]),
            (&[Int2, Roll], &[Rot]),
            (&[Swap, Drop], &[Nip]),
            (&[Drop, Drop], &[Drop2]),
            (&[Over, Over], &[Dup2]),
            (&[Int1, Add], &[Add1]),
            (&[Int1, Add1], &[Int2]),
            (&[Int1, Verify], &[]),
            (&[Equal, Verify], &[EqualVerify]),
            (&[NumEqual, Verify], &[NumEqualVerify]),
            (&[Dup, EqualVerify], &[Drop]),
            (&[Not, Not], &[NotEqual0]),
            (&[NotEqual0, Not], &[Not]),
        ] {
            assert_eq!(
                rule(&learned, lhs),
                Some((Domain::Bytes, rhs.to_vec())),
                "{lhs:?}"
            );
        }
        assert!(learned.dead.contains(&(Domain::Bytes, vec![Int0, Verify])));
    }

    #[test]
    fn a_rewrite_is_listed_under_the_weakest_domain_it_holds_in() {
        let learned = learn(&alphabet(), 2);
        // Dropping the addition would accept an item that is not a number.
        assert_eq!(rule(&learned, &[Int0, Add]), Some((Domain::Num, vec![])));
        // At the largest number the increment fails.
        assert_eq!(rule(&learned, &[Add1, Sub1]), Some((Domain::Int, vec![])));
        assert_eq!(rule(&learned, &[NotEqual0]), Some((Domain::Bool, vec![])));
    }

    #[test]
    fn only_moves_are_proven() {
        let proven = |lhs: &[Opcode], rhs: &[Opcode]| match check(lhs, rhs, Domain::Bytes) {
            Verdict::Equivalent { proven, .. } => proven,
            verdict => panic!("{verdict:?}"),
        };
        assert!(proven(&[Rot, Rot, Rot], &[]));
        assert!(proven(&[Int2, Pick, Over], &[Dup3, Nip]));
        assert!(!proven(&[Int1, Add], &[Add1]));
    }

    #[test]
    fn check_reports_the_stack_that_tells_two_scripts_apart() {
        let Verdict::Differs { stack, lhs, rhs } = check(&[Int0, Add], &[], Domain::Bytes) else {
            panic!("an addition rejects items that are not numbers");
        };
        assert!(vm::decode(&stack[0]).is_err());
        assert_eq!((lhs, rhs), (None, Some(stack)));
    }

    #[test]
    fn test_stacks_hold_what_a_script_can_read_or_hash() {
        for (lhs, rhs) in [
            (&[Drop, Txid, Equal][..], &[Drop2, Int0][..]),
            (&[Sha256, Equal], &[Drop2, Int0]),
            (&[Swap, Hash160, Equal], &[Drop2, Int0]),
            (&[InspectNumInputs, NumEqual], &[Drop, Int0]),
            (
                &[PushCurrentInputIndex, InspectInputValue, GreaterThanOrEqual],
                &[Div2],
            ),
        ] {
            for domain in Domain::ALL {
                let verdict = check(lhs, rhs, domain);
                let read = matches!(lhs, [InspectNumInputs, ..] | [PushCurrentInputIndex, ..]);
                if domain == Domain::Bytes || read {
                    assert!(
                        matches!(verdict, Verdict::Differs { .. }),
                        "{lhs:?} in {domain:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_replacement_may_not_read_deeper_than_the_original() {
        assert_eq!(check(&[], &[Swap, Swap], Domain::Bytes), Verdict::Deep);
        assert!(matches!(
            check(&[Swap, Swap], &[], Domain::Bytes),
            Verdict::Equivalent {
                depth: 2,
                raise: 0,
                ..
            }
        ));
    }

    #[test]
    fn optimize_finds_the_shortest_replacement() {
        let script = [Int2, Pick, Int2, Pick];
        let (found, _) = optimize(&script, Domain::Bytes, &alphabet(), script.len())
            .unwrap()
            .unwrap();
        assert_eq!(found.len(), 2);
        assert!(matches!(
            check(&script, &found, Domain::Bytes),
            Verdict::Equivalent { proven: true, .. }
        ));
    }
}
