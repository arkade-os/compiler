//! Exhaustive search for shorter equivalents: scripts are grouped by what they do to a fixed
//! set of stacks, and a script that lands in the group of a shorter one becomes a rewrite once
//! a larger set of stacks agrees.

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::ops::ControlFlow;

use arkade_compiler::opcodes::Opcode;
use clap::ValueEnum;
use num_bigint::BigInt;

use crate::assets;
use crate::vm::{self, Halt, Item, Token, MAX_ELEMENT_SIZE};

/// Items of each test stack, unless the scripts can push a deeper `OP_PICK`, `OP_ROLL` or
/// `OP_PUT` depth. A script that reaches deeper is out of scope.
pub const DEPTH: usize = 6;
/// The deepest such depth a test stack is grown for.
const DEEPEST: usize = 64;
/// Items a script reaches besides the one at a pushed depth.
const BESIDE: usize = 3;
pub const MAX_DEPTH: usize = DEEPEST + BESIDE;

/// The items a test stack needs for scripts that push `tokens`.
fn reach<'a>(tokens: impl IntoIterator<Item = &'a Token>) -> usize {
    let depth = |token: &Token| {
        let pushed = vm::decode(&token.pushed()?).ok()?;
        usize::try_from(pushed)
            .ok()
            .filter(|&depth| depth <= DEEPEST)
    };
    let deepest = tokens.into_iter().filter_map(depth).max();
    deepest.map_or(DEPTH, |depth| DEPTH.max(depth + BESIDE))
}
const FINGERPRINTS: usize = 96;
const CHECKS: usize = 2048;

/// What a rewrite assumes about the items its left side reads, weakest first; each domain
/// contains the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ValueEnum)]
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
fn distinct(depth: usize) -> Vec<Item> {
    (1001..)
        .take(depth)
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

/// `count` stacks of `depth` items from the domain, top last. `fresh` mixes in numbers that
/// are not in the pool.
///
/// Chance rarely makes the two top items equal or the top three small enough to be the
/// indexes a read takes, and never makes one an item of the transaction or the other's
/// hash; each of those decides a comparison or a read. So a quarter of the stacks get equal
/// tops, and an eighth each get an item of their transaction, an asset of it under the
/// index that holds it, small tops, and in `bytes` a hash.
fn stacks(domain: Domain, count: usize, fresh: bool, depth: usize) -> Vec<Vec<Item>> {
    let pool = pool(domain);
    let (top, below) = (depth - 1, depth - 2);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut stacks = Vec::with_capacity(count);
    if domain == Domain::Bytes {
        stacks.push(distinct(depth));
    }
    stacks.extend(pool.iter().map(|item| vec![Item::clone(item); depth]));
    while stacks.len() < count {
        let fresh = fresh && domain != Domain::Bool;
        let mut stack: Vec<Item> = (0..depth).map(|_| any(&pool, fresh, &mut rng)).collect();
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
                    stack[depth - 3..].clone_from_slice(&held[rng.below(held.len())]);
                }
            }
            3 if domain == Domain::Bytes => {
                let hash = vm::HASHES[rng.below(vm::HASHES.len())];
                let (from, to) = [(top, below), (below, top)][rng.below(2)];
                stack[to] = vm::hash(hash, &stack[from]).into();
            }
            5 => {
                let bound = if domain == Domain::Bool { 2 } else { 3 };
                stack[depth - 3..].fill_with(|| number(rng.below(bound)));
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
fn advance(states: &[Outcome], token: &Token) -> Option<Vec<Outcome>> {
    states
        .iter()
        .enumerate()
        .map(|(index, state)| {
            let Some(stack) = state else {
                return Some(None);
            };
            let mut stack = stack.clone();
            match vm::step(token, &mut stack, vm::world(index)) {
                Ok(()) => Some(Some(stack)),
                Err(Halt::Fail) => Some(None),
                Err(Halt::Deep) => None,
            }
        })
        .collect()
}

type Pruned = HashSet<Vec<Token>>;

/// Whether `script` numbers its placeholders in the order they first appear. Scripts that
/// only differ in how they number them are one left side.
fn in_order(script: &[Token]) -> bool {
    let mut next = 0;
    script.iter().all(|token| match token {
        Token::Param(number) if *number == next => {
            next += 1;
            true
        }
        Token::Param(number) => *number < next,
        _ => true,
    })
}

/// Whether `rhs` pushes each placeholder no more often than `lhs`. A placeholder's size is
/// unknown, so another copy of one may cost more than the rewrite saves.
fn keeps_placeholders(lhs: &[Token], rhs: &[Token]) -> bool {
    let count = |script: &[Token], token| script.iter().filter(|other| *other == token).count();
    let params = rhs.iter().filter(|token| matches!(token, Token::Param(_)));
    params
        .into_iter()
        .all(|token| count(rhs, token) <= count(lhs, token))
}

/// Calls `leaf` with every script that extends `script` by `remaining` bytes, contains no
/// pruned window, and stays within the known items.
fn walk<F>(
    alphabet: &[Token],
    remaining: usize,
    script: &mut Vec<Token>,
    states: &[Outcome],
    pruned: &Pruned,
    leaf: &mut F,
) -> ControlFlow<()>
where
    F: FnMut(&[Token], &[Outcome]) -> ControlFlow<()>,
{
    if remaining == 0 {
        return leaf(script, states);
    }
    for token in alphabet.iter().filter(|token| token.size() <= remaining) {
        script.push(token.clone());
        // Windows that end earlier were checked when their last token was pushed.
        let reducible = (0..script.len()).any(|start| pruned.contains(&script[start..]));
        if !reducible {
            if let Some(next) = advance(states, token) {
                let remaining = remaining - token.size();
                walk(alphabet, remaining, script, &next, pruned, leaf)?;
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

fn moves_only(script: &[Token]) -> bool {
    use Opcode::{
        Drop, Drop2, Dup, Dup2, Dup3, Nip, Over, Over2, Pick, Put, Roll, Rot, Rot2, Swap, Swap2,
        Tuck,
    };
    let mut tokens = script.iter();
    while let Some(token) = tokens.next() {
        let moves = match token {
            Token::Op(
                Drop | Drop2 | Dup | Dup2 | Dup3 | Nip | Over | Over2 | Rot | Rot2 | Swap | Swap2
                | Tuck,
            ) => true,
            Token::Param(_) => true,
            // A pushed depth is not an item the script leaves.
            _ if token.pushed().is_some() => {
                matches!(tokens.next(), Some(Token::Op(Pick | Roll | Put)))
            }
            _ => false,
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

fn compare(lhs: &[Token], rhs: &[Token], checks: &[Vec<Item>]) -> Verdict {
    let run =
        |script, index: usize, depth| vm::run(script, top(&checks[index], depth), vm::world(index));
    let reads = |depth: usize| {
        (0..FINGERPRINTS.min(checks.len())).all(|index| run(lhs, index, depth).is_ok())
    };
    let Some(depth) = (0..=checks[0].len()).find(|&depth| reads(depth)) else {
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
    let distinct = distinct(checks[0].len());
    let result =
        |script| vm::run(script, top(&distinct, depth), vm::world(0)).map(|(outcome, _)| outcome);
    let proven = moves_only(lhs) && moves_only(rhs) && result(lhs) == result(rhs);
    Verdict::Equivalent {
        depth,
        raise,
        proven,
    }
}

/// Whether `rhs` can replace `lhs` when the items `lhs` reads are in `domain`.
pub fn check(lhs: &[Token], rhs: &[Token], domain: Domain) -> Verdict {
    let depth = reach(lhs.iter().chain(rhs));
    compare(lhs, rhs, &stacks(domain, CHECKS, true, depth))
}

#[derive(Debug)]
pub struct Rule {
    pub domain: Domain,
    pub lhs: Vec<Token>,
    pub rhs: Vec<Token>,
    pub verdict: Verdict,
}

#[derive(Debug, Default)]
pub struct Learned {
    pub rules: Vec<Rule>,
    /// Shortest scripts that fail on every stack of the domain.
    pub dead: Vec<(Domain, Vec<Token>)>,
    /// Candidates the fingerprint stacks matched and the larger set told apart.
    pub refuted: Vec<(Domain, Vec<Token>, Vec<Token>)>,
    /// For each domain, the first script with each fingerprint.
    shortest: Vec<HashMap<u64, Vec<Token>>>,
}

/// Rewrites from scripts of at most `max_len` bytes over `alphabet` to shorter ones. No rule's
/// left side contains another's, and a rule is listed under the weakest domain it holds in.
pub fn learn(alphabet: &[Token], max_len: usize, jobs: usize) -> Learned {
    let mut learned = Learned::default();
    let mut pruned = Pruned::new();
    let depth = reach(alphabet);
    for domain in Domain::ALL {
        let start: Vec<Outcome> = stacks(domain, FINGERPRINTS, false, depth)
            .into_iter()
            .map(Some)
            .collect();
        let checks = stacks(domain, CHECKS, true, depth);
        let mut shortest: HashMap<u64, Vec<Token>> = HashMap::new();
        for len in 0..=max_len {
            // A script of `len` bytes is judged by shorter scripts alone, so the scripts
            // that start with different tokens can be judged in any order.
            let firsts: Vec<&Token> = match len {
                0 => Vec::new(),
                _ => alphabet
                    .iter()
                    .filter(|token| token.size() <= len)
                    .collect(),
            };
            let branch = |first: &&Token| {
                let world = (alphabet, &start[..], &checks[..]);
                extend(domain, world, len, Some(*first), &shortest, &pruned)
            };
            let root = || {
                extend(
                    domain,
                    (alphabet, &start, &checks),
                    0,
                    None,
                    &shortest,
                    &pruned,
                )
            };
            let found = match len {
                0 => vec![root()],
                _ => crate::jobs::each(jobs, &firsts, branch),
            };
            for find in found.into_iter().flatten() {
                match find {
                    Find::Fresh(print, script) => {
                        shortest.entry(print).or_insert(script);
                    }
                    Find::Dead(script) => {
                        if in_order(&script) {
                            learned.dead.push((domain, script.clone()));
                        }
                        pruned.insert(script);
                    }
                    Find::Rule(rule) => {
                        pruned.insert(rule.lhs.clone());
                        learned.rules.push(rule);
                    }
                    Find::Refuted(lhs, rhs) => learned.refuted.push((domain, lhs, rhs)),
                }
            }
        }
        learned.shortest.push(shortest);
    }
    learned
}

/// Adds the rewrites of `windows`, scripts over `alphabet` one byte longer than the ones
/// `learned` covers, to shorter scripts. It finds what `learn` would for those scripts,
/// without judging every other script of their length. A longer window would miss the
/// replacements that `learned` does not hold.
pub fn widen(learned: &mut Learned, alphabet: &[Token], windows: &[Vec<Token>], jobs: usize) {
    let depth = reach(alphabet);
    for (index, domain) in Domain::ALL.into_iter().enumerate() {
        let weaker = |other: Domain| Domain::ALL[..=index].contains(&other);
        let rules = learned.rules.iter().filter(|rule| weaker(rule.domain));
        let dead = learned.dead.iter().filter(|(domain, _)| weaker(*domain));
        let reduced: HashSet<&[Token]> = rules
            .map(|rule| &rule.lhs[..])
            .chain(dead.map(|(_, script)| &script[..]))
            .collect();
        let reducible = |window: &&Vec<Token>| {
            let ends = |start: usize| (start + 1..=window.len()).map(move |end| (start, end));
            let mut parts = (0..window.len()).flat_map(ends);
            parts.any(|(start, end)| {
                let (part, _) = crate::harvest::schematic(&window[start..end]);
                reduced.contains(&part[..])
            })
        };
        let open: Vec<&Vec<Token>> = windows.iter().filter(|window| !reducible(window)).collect();
        let start = stacks(domain, FINGERPRINTS, false, depth);
        let checks = stacks(domain, CHECKS, true, depth);
        let shortest = &learned.shortest[index];
        let judge = |chunk: &&[&Vec<Token>]| {
            let (start, checks) = (own(&start), own(&checks));
            let mut found = Vec::new();
            for window in chunk.iter() {
                let run = |(index, stack): (usize, &Vec<Item>)| {
                    Ok(vm::run(window, stack, vm::world(index))?.0)
                };
                let outcomes: Result<Vec<Outcome>, Halt> =
                    start.iter().enumerate().map(run).collect();
                if let Ok(outcomes) = outcomes {
                    found.extend(judge(domain, window, &outcomes, &checks, shortest));
                }
            }
            found
        };
        let chunks: Vec<&[&Vec<Token>]> = open.chunks(32).collect();
        for find in crate::jobs::each(jobs, &chunks, judge)
            .into_iter()
            .flatten()
        {
            if let Find::Rule(rule) = find {
                learned.rules.push(rule);
            }
        }
    }
}

/// Stacks of items of their own, which keep a thread from sharing reference counts with
/// the others.
fn own(stacks: &[Vec<Item>]) -> Vec<Vec<Item>> {
    let stack = |stack: &Vec<Item>| stack.iter().map(|item| Item::from(&item[..])).collect();
    stacks.iter().map(stack).collect()
}

fn owned(token: &Token) -> Token {
    token
        .pushed()
        .map_or(token.clone(), |item| Token::push(&item))
}

/// What `script` with these `outcomes` on the fingerprint stacks is, given the first
/// shorter script with each fingerprint.
fn judge(
    domain: Domain,
    script: &[Token],
    outcomes: &[Outcome],
    checks: &[Vec<Item>],
    shortest: &HashMap<u64, Vec<Token>>,
) -> Option<Find> {
    let fails = |(index, stack): (usize, &Vec<Item>)| {
        matches!(vm::run(script, stack, vm::world(index)), Ok((None, _)))
    };
    if outcomes.iter().all(Option::is_none) && checks.iter().enumerate().all(fails) {
        return Some(Find::Dead(script.to_vec()));
    }
    let print = fingerprint(outcomes);
    let Some(shorter) = shortest.get(&print) else {
        return Some(Find::Fresh(print, script.to_vec()));
    };
    let rewrites = vm::size(shorter) < vm::size(script)
        && in_order(script)
        && keeps_placeholders(script, shorter);
    if !rewrites {
        return None;
    }
    let (lhs, rhs) = (
        script.to_vec(),
        shorter.iter().map(owned).collect::<Vec<Token>>(),
    );
    match compare(script, &rhs, checks) {
        Verdict::Deep => None,
        Verdict::Differs { .. } => Some(Find::Refuted(lhs, rhs)),
        verdict => Some(Find::Rule(Rule {
            domain,
            lhs,
            rhs,
            verdict,
        })),
    }
}

/// What `learn` finds out about one script.
enum Find {
    /// The script's fingerprint, when no shorter script has it.
    Fresh(u64, Vec<Token>),
    Dead(Vec<Token>),
    Rule(Rule),
    Refuted(Vec<Token>, Vec<Token>),
}

/// The finds for the scripts of `len` bytes that start with `first`, in the order `walk`
/// visits them.
fn extend(
    domain: Domain,
    (alphabet, start, checks): (&[Token], &[Outcome], &[Vec<Item>]),
    len: usize,
    first: Option<&Token>,
    shortest: &HashMap<u64, Vec<Token>>,
    pruned: &Pruned,
) -> Vec<Find> {
    let alphabet: Vec<Token> = alphabet.iter().map(owned).collect();
    let checks = own(checks);
    let stack = |stack: &Vec<Item>| own(std::slice::from_ref(stack)).remove(0);
    let mut states: Vec<Outcome> = start
        .iter()
        .map(|state| state.as_ref().map(stack))
        .collect();
    let mut script: Vec<Token> = first.map(owned).into_iter().collect();
    if let Some(first) = script.first() {
        match advance(&states, first) {
            Some(next) if !pruned.contains(&script) => states = next,
            _ => return Vec::new(),
        }
    }

    let mut found = Vec::new();
    let mut seen = HashSet::new();
    let mut leaf = |script: &[Token], outcomes: &[Outcome]| {
        let find = judge(domain, script, outcomes, &checks, shortest);
        let mut again = |find: &Find| matches!(find, Find::Fresh(print, _) if !seen.insert(*print));
        found.extend(find.filter(|find| !again(find)));
        ControlFlow::Continue(())
    };
    let remaining = len - vm::size(&script);
    let _ = walk(
        &alphabet,
        remaining,
        &mut script,
        &states,
        pruned,
        &mut leaf,
    );
    found
}

/// The shortest script over `alphabet` that can replace `script` in `domain` and is shorter
/// than `below` bytes. `Err` when `script` reaches below the test stacks.
pub fn optimize(
    script: &[Token],
    domain: Domain,
    alphabet: &[Token],
    below: usize,
) -> Result<Option<(Vec<Token>, Verdict)>, Halt> {
    let depth = reach(alphabet.iter().chain(script));
    let fingerprints = stacks(domain, FINGERPRINTS, false, depth);
    let target = fingerprints
        .iter()
        .enumerate()
        .map(|(index, stack)| vm::run(script, stack, vm::world(index)).map(|(outcome, _)| outcome))
        .collect::<Result<Vec<Outcome>, Halt>>()?;
    let start: Vec<Outcome> = fingerprints.into_iter().map(Some).collect();
    let checks = stacks(domain, CHECKS, true, depth);
    let mut found = None;
    for len in 0..below {
        let mut leaf = |candidate: &[Token], outcomes: &[Outcome]| {
            if outcomes != target || !keeps_placeholders(script, candidate) {
                return ControlFlow::Continue(());
            }
            let verdict = compare(script, candidate, &checks);
            if !matches!(verdict, Verdict::Equivalent { .. }) {
                return ControlFlow::Continue(());
            }
            found = Some((candidate.to_vec(), verdict));
            ControlFlow::Break(())
        };
        let none = Pruned::new();
        if walk(alphabet, len, &mut Vec::new(), &start, &none, &mut leaf).is_break() {
            break;
        }
    }
    Ok(found)
}

/// Every opcode alone and random scripts, each with stacks and the results `vm` computes.
pub fn vectors(alphabet: &[Token], mut emit: impl FnMut(&[Token], &[Item], usize, &Outcome)) {
    let checks = stacks(Domain::Bytes, CHECKS, true, DEPTH);
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let singles = alphabet.iter().map(|token| (vec![token.clone()], 400));
    let random: Vec<_> = (0..3000)
        .map(|_| {
            let len = 2 + rng.below(4);
            let script = (0..len).map(|_| alphabet[rng.below(alphabet.len())].clone());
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
            if let Ok((outcome, _)) = vm::run(&script, &stack, vm::world(index)) {
                emit(&script, &stack, index % vm::envs().len(), &outcome);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::script;
    use Opcode::*;

    fn alphabet() -> Vec<Token> {
        let ops = [Negate1, Int0, Int1, Int2].into_iter().chain(vm::opcodes());
        ops.map(Token::from).collect()
    }

    fn rule(learned: &Learned, lhs: &[Opcode]) -> Option<(Domain, Vec<Token>)> {
        let rule = learned.rules.iter().find(|rule| rule.lhs == script(lhs))?;
        Some((rule.domain, rule.rhs.clone()))
    }

    fn check(lhs: &[Opcode], rhs: &[Opcode], domain: Domain) -> Verdict {
        super::check(&script(lhs), &script(rhs), domain)
    }

    #[test]
    fn learns_the_rewrites_the_compiler_already_applies() {
        let learned = learn(&alphabet(), 2, 1);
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
                Some((Domain::Bytes, script(rhs))),
                "{lhs:?}"
            );
        }
        let dead = (Domain::Bytes, script(&[Int0, Verify]));
        assert!(learned.dead.contains(&dead));
    }

    #[test]
    fn a_rewrite_is_listed_under_the_weakest_domain_it_holds_in() {
        let learned = learn(&alphabet(), 2, 1);
        // Dropping the addition would accept an item that is not a number.
        assert_eq!(rule(&learned, &[Int0, Add]), Some((Domain::Num, vec![])));
        // At the largest number the increment fails.
        assert_eq!(rule(&learned, &[Add1, Sub1]), Some((Domain::Int, vec![])));
        assert_eq!(rule(&learned, &[NotEqual0]), Some((Domain::Bool, vec![])));
    }

    #[test]
    fn a_rewrite_saves_bytes_not_tokens() {
        let (seventeen, long) = (Token::push(&[17]), Token::push(&[1, 2]));
        let alphabet = [seventeen.clone(), long.clone(), Drop.into(), Dup.into()];
        let learned = learn(&alphabet, 6, 1);
        let rhs = |lhs: &[Token]| {
            let rule = learned.rules.iter().find(|rule| rule.lhs == lhs);
            rule.map(|rule| rule.rhs.clone())
        };
        assert_eq!(rhs(&[seventeen.clone(), Drop.into()]), Some(vec![]));
        assert_eq!(
            rhs(&[long.clone(), long.clone()]),
            Some(vec![long, Dup.into()])
        );
        let copied = vec![seventeen.clone(), Dup.into()];
        assert_eq!(rhs(&[seventeen.clone(), seventeen]), Some(copied));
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
    fn test_stacks_are_as_deep_as_a_pushed_depth_reaches() {
        let deep = |depth: u8, op: Opcode| vec![Token::push(&[depth]), op.into()];
        let lhs = [deep(40, Pick), vec![Nip.into()]].concat();
        let rhs = [vec![Drop.into()], deep(39, Pick)].concat();
        let moved = Verdict::Equivalent {
            depth: 41,
            raise: 0,
            proven: true,
        };
        assert_eq!(super::check(&lhs, &rhs, Domain::Bytes), moved);
        let wrong = [vec![Drop.into()], deep(40, Pick)].concat();
        let verdict = super::check(&lhs, &wrong, Domain::Bytes);
        assert!(matches!(verdict, Verdict::Deep), "{verdict:?}");
        assert_eq!(
            super::check(&deep(65, Pick), &[], Domain::Bytes),
            Verdict::Deep
        );
    }

    #[test]
    fn placeholders_are_learned_once_and_never_copied() {
        let (a, b) = (Token::Param(0), Token::Param(1));
        let alphabet = [a.clone(), b.clone(), Swap.into(), Dup.into(), Drop.into()];
        let rules = learn(&alphabet, 3, 1).rules;
        let rhs = |lhs: &[Token]| {
            let found = rules
                .iter()
                .find(|rule| rule.domain == Domain::Bytes && rule.lhs == lhs);
            found.map(|rule| rule.rhs.clone())
        };
        let swap = |first: &Token, second: &Token| vec![first.clone(), second.clone(), Swap.into()];
        assert_eq!(rhs(&swap(&a, &b)), Some(vec![b.clone(), a.clone()]));
        assert_eq!(rhs(&swap(&b, &a)), None);
        assert_eq!(rhs(&[a.clone(), Drop.into()]), Some(vec![]));
        let copied = [a.clone(), Dup.into(), Dup.into()];
        assert!(!keeps_placeholders(
            &copied,
            &[a.clone(), a.clone(), a.clone()]
        ));
        assert!(keeps_placeholders(&swap(&a, &b), &[b, a]));
    }

    #[test]
    fn threads_do_not_change_what_is_learned() {
        let alphabet = [
            script(&[Int0, Int1, Swap, Dup, Drop, Add, Not, Verify]),
            vec![Token::push(&[17]), Token::Param(0)],
        ]
        .concat();
        let (one, many) = (learn(&alphabet, 3, 1), learn(&alphabet, 3, 4));
        assert!(!one.rules.is_empty() && !one.dead.is_empty() && !one.refuted.is_empty());
        let found = |learned: &Learned| {
            let Learned {
                rules,
                dead,
                refuted,
                ..
            } = learned;
            format!("{rules:?} {dead:?} {refuted:?}")
        };
        assert_eq!(found(&one), found(&many));
    }

    #[test]
    fn widening_finds_what_learning_the_longer_scripts_would() {
        let alphabet = [
            script(&[Int0, Int1, Swap, Dup, Drop, Add, Not, Verify]),
            vec![Token::Param(0)],
        ]
        .concat();
        let full = learn(&alphabet, 3, 1);
        let long = |rule: &&Rule| vm::size(&rule.lhs) == 3;
        let windows: Vec<Vec<Token>> = full
            .rules
            .iter()
            .filter(long)
            .map(|rule| rule.lhs.clone())
            .collect();
        assert!(windows.len() > 10);
        let mut widened = learn(&alphabet, 2, 1);
        widen(&mut widened, &alphabet, &windows, 2);
        widen(&mut widened, &alphabet, &[script(&[Dup, Swap, Add])], 2);
        let rules = |learned: &Learned| {
            let mut rules: Vec<String> = learned
                .rules
                .iter()
                .map(|rule| format!("{rule:?}"))
                .collect();
            rules.sort();
            rules
        };
        assert_eq!(rules(&widened), rules(&full));
    }

    #[test]
    fn optimize_finds_the_shortest_replacement() {
        let script = script(&[Int2, Pick, Int2, Pick]);
        let (found, _) = optimize(&script, Domain::Bytes, &alphabet(), script.len())
            .unwrap()
            .unwrap();
        assert_eq!(found.len(), 2);
        assert!(matches!(
            super::check(&script, &found, Domain::Bytes),
            Verdict::Equivalent { proven: true, .. }
        ));
    }
}
