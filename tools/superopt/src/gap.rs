//! Measures how far each straight-line block of Arkade Script is from the fewest bytes that
//! leave the same stack and apply the same opcodes to the same items, every opcode that is not
//! a stack move being an unknown function of its operands.

use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, HashMap};
use std::rc::Rc;

use arkade_compiler::vm::Opcode;
use num_bigint::BigInt;

use crate::vm::{self, Token};

/// One instruction of a block. `OP_PICK`, `OP_ROLL` and `OP_PUT` take the depth pushed right
/// before them, which is one instruction with that push.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Step {
    Op(Opcode),
    Push(Token),
    Pick(usize),
    Roll(usize),
    Put(usize),
}

fn depth(n: usize) -> Token {
    Token::push(&vm::encode(&BigInt::from(n)).expect("a depth fits in an item"))
}

impl Step {
    pub fn size(&self) -> usize {
        match self {
            Step::Op(_) => 1,
            Step::Push(token) => token.size(),
            Step::Pick(n) | Step::Roll(n) | Step::Put(n) => depth(*n).size() + 1,
        }
    }

    fn spell(&self, names: &[String]) -> String {
        let indexed = |n: &usize, op: Opcode| format!("{} {}", depth(*n), op.name());
        match self {
            Step::Op(op) => op.name().to_string(),
            Step::Push(Token::Param(number)) => names[*number].clone(),
            Step::Push(token) => token.to_string(),
            Step::Pick(n) => indexed(n, Opcode::Pick),
            Step::Roll(n) => indexed(n, Opcode::Roll),
            Step::Put(n) => indexed(n, Opcode::Put),
        }
    }
}

pub fn size(steps: &[Step]) -> usize {
    steps.iter().map(Step::size).sum()
}

pub fn spell(steps: &[Step], names: &[String]) -> String {
    match steps.is_empty() {
        true => "(nothing)".to_string(),
        false => steps
            .iter()
            .map(|step| step.spell(names))
            .collect::<Vec<_>>()
            .join(" "),
    }
}

const MOVES: [Opcode; 13] = {
    use Opcode::*;
    [
        Dup, Over, Swap, Rot, Dup2, Dup3, Over2, Swap2, Rot2, Nip, Tuck, Drop, Drop2,
    ]
};

/// The compiler's commutative opcodes, whose flag `arkade_compiler` keeps to itself.
pub const COMMUTATIVE: [Opcode; 14] = {
    use Opcode::*;
    [
        Equal,
        NumEqual,
        NumNotEqual,
        BoolAnd,
        BoolOr,
        Add,
        Mul,
        Min,
        Max,
        EqualVerify,
        NumEqualVerify,
        And,
        Or,
        Xor,
    ]
};

/// Opcodes that leave their operands where they were and push their results above them.
const KEEPS: [Opcode; 3] = [
    Opcode::Size,
    Opcode::CheckLockTimeVerify,
    Opcode::CheckSequenceVerify,
];

/// The items an opcode pops and pushes, as the compiler's opcode table lists them, for the
/// opcodes a block applies as unknown functions. `OP_INSPECTASSETGROUP` is left out: it pushes
/// one item more for an input an intent spends.
pub fn effect(op: Opcode) -> Option<(usize, usize)> {
    use Opcode::*;
    Some(match op {
        Txid
        | TxWeight
        | InspectVersion
        | InspectLockTime
        | InspectNumInputs
        | InspectNumOutputs
        | PushCurrentInputIndex
        | PushExpiry
        | InspectNumAssetGroups => (0, 1),
        Verify => (1, 0),
        CheckLockTimeVerify
        | CheckSequenceVerify
        | SigHash
        | Sha256
        | Sha256Initialize
        | Hash160
        | Hash256
        | Ripemd160
        | Sha1
        | Not
        | Add1
        | Sub1
        | Negate
        | Abs
        | NotEqual0
        | Mul2
        | Div2
        | Invert
        | Bin2Num
        | ReverseBytes
        | CheckTime
        | InspectInputValue
        | InspectInputSequence
        | InspectInputArkadeScriptHash
        | InspectInputArkadeWitnessHash
        | InspectOutputValue
        | InspectInAssetCount
        | InspectOutAssetCount
        | InspectAssetGroupMetadataHash => (1, 1),
        Size
        | InspectInputOutpoint
        | InspectInputScriptPubKey
        | InspectOutputScriptPubKey
        | InspectPacket
        | InspectIntentMessage
        | InspectAssetGroupAssetId => (1, 2),
        InspectAssetGroupCtrl => (1, 3),
        CheckSigVerify | EqualVerify | NumEqualVerify => (2, 0),
        CheckSig | Sha256Update | Sha256Finalize | Digest | Cat | Equal | NumEqual
        | NumNotEqual | GreaterThanOrEqual | LessThanOrEqual | GreaterThan | LessThan | BoolAnd
        | BoolOr | Add | Sub | Mul | Div | Mod | LShift | RShift | Min | Max | Left | Right
        | Num2Bin | And | Or | Xor | InspectAssetGroupNum | InspectAssetGroupSum => (2, 1),
        InspectInputPacket | FindAssetGroupByAssetId => (2, 2),
        InspectInAssetAt | InspectOutAssetAt => (2, 3),
        EcMulScalarVerify | TweakVerify => (3, 0),
        CheckSigFromStack | CheckSigAdd | Within | ModExp | Substr => (3, 1),
        InspectInAssetLookup | InspectOutAssetLookup => (3, 2),
        MerkleBranchRoot => (4, 1),
        EcMul => (4, 2),
        EcAdd => (5, 2),
        _ => return None,
    })
}

/// `text` as a step: an opcode, a number, `0x` and hex digits, or a placeholder, which gets the
/// number of its name in `names`. None for an opcode a block cannot hold.
fn token(text: &str, names: &mut Vec<String>) -> Option<Result<Token, Opcode>> {
    if text.len() > 2 && text.starts_with('<') && text.ends_with('>') {
        let known = names.iter().position(|name| name == text);
        return Some(Ok(Token::Param(known.unwrap_or_else(|| {
            names.push(text.to_string());
            names.len() - 1
        }))));
    }
    let Some(&op) = Opcode::ALL.iter().find(|op| op.name() == text) else {
        return crate::constant(text).map(Ok);
    };
    let small = op == Opcode::Negate1 || vm::SMALL_INTS.contains(&op);
    match op {
        Opcode::False => Some(Ok(Opcode::Int0.into())),
        op if small => Some(Ok(op.into())),
        op => Some(Err(op)),
    }
}

/// The steps `asm` spells, or the first token they cannot model.
pub fn steps(asm: &[String], names: &mut Vec<String>) -> Result<Vec<Step>, String> {
    let mut steps: Vec<Step> = Vec::new();
    for text in asm {
        let indexed = [Opcode::Pick, Opcode::Roll, Opcode::Put];
        let step = match token(text, names) {
            None => return Err(text.clone()),
            Some(Ok(token)) => Step::Push(token),
            Some(Err(op)) if indexed.contains(&op) => {
                let pushed = match steps.last() {
                    Some(Step::Push(token)) => {
                        token.pushed().and_then(|item| vm::decode(&item).ok())
                    }
                    _ => None,
                };
                let n = pushed.and_then(|n| usize::try_from(n).ok());
                let n = n.ok_or_else(|| format!("{text} of a computed depth"))?;
                steps.pop();
                match op {
                    Opcode::Pick => Step::Pick(n),
                    Opcode::Roll => Step::Roll(n),
                    _ => Step::Put(n),
                }
            }
            Some(Err(op)) if MOVES.contains(&op) || effect(op).is_some() => Step::Op(op),
            Some(Err(_)) => return Err(text.clone()),
        };
        steps.push(step);
    }
    Ok(steps)
}

/// The straight-line blocks of a script, split where it branches.
pub fn blocks(asm: &[String]) -> Vec<&[String]> {
    let branch = |text: &String| ["OP_IF", "OP_NOTIF", "OP_ELSE", "OP_ENDIF"].contains(&&**text);
    asm.split(branch)
        .filter(|block| !block.is_empty())
        .collect()
}

enum Raw {
    Pick(usize),
    Roll(usize),
    Drop,
}

fn raw(op: Opcode) -> &'static [Raw] {
    use Raw::*;
    match op {
        Opcode::Dup => &[Pick(0)],
        Opcode::Over => &[Pick(1)],
        Opcode::Dup2 => &[Pick(1), Pick(1)],
        Opcode::Dup3 => &[Pick(2), Pick(2), Pick(2)],
        Opcode::Over2 => &[Pick(3), Pick(3)],
        Opcode::Swap => &[Roll(1)],
        Opcode::Rot => &[Roll(2)],
        Opcode::Swap2 => &[Roll(3), Roll(3)],
        Opcode::Rot2 => &[Roll(5), Roll(5)],
        Opcode::Tuck => &[Roll(1), Pick(1)],
        Opcode::Nip => &[Roll(1), Drop],
        Opcode::Drop => &[Drop],
        Opcode::Drop2 => &[Drop, Drop],
        _ => unreachable!("{op} is no move"),
    }
}

/// `step`, a move, applied to `stack`; None if it reads below it.
fn shuffle<T: Copy>(step: &Step, stack: &mut Vec<T>) -> Option<()> {
    let at = |stack: &Vec<T>, n: usize| stack.len().checked_sub(n + 1);
    let apply = |raw: &Raw, stack: &mut Vec<T>| -> Option<()> {
        match raw {
            Raw::Pick(n) => stack.push(stack[at(stack, *n)?]),
            Raw::Roll(n) => {
                let item = stack.remove(at(stack, *n)?);
                stack.push(item);
            }
            Raw::Drop => drop(stack.pop()?),
        }
        Some(())
    };
    match step {
        Step::Pick(n) => apply(&Raw::Pick(*n), stack),
        Step::Roll(n) => apply(&Raw::Roll(*n), stack),
        Step::Put(n) => {
            let item = stack.pop()?;
            let index = at(stack, *n)?;
            stack[index] = item;
            Some(())
        }
        Step::Op(op) => raw(*op).iter().try_for_each(|raw| apply(raw, stack)),
        Step::Push(_) => unreachable!("a push is no move"),
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Term {
    Input(usize),
    Const(Token),
    /// A result of the application at this index.
    Out(usize, usize),
}

/// Terms and applications built once each, so equal ones have equal ids.
#[derive(Clone, Default)]
struct Terms {
    terms: Vec<Term>,
    ids: HashMap<Term, usize>,
    /// Each application with its operands, commutative ones sorted, and its results.
    apps: Vec<(Opcode, Vec<usize>, Vec<usize>)>,
    app_ids: HashMap<(Opcode, Vec<usize>), usize>,
}

impl Terms {
    fn term(&mut self, term: Term) -> usize {
        if let Some(&id) = self.ids.get(&term) {
            return id;
        }
        self.terms.push(term.clone());
        self.ids.insert(term, self.terms.len() - 1);
        self.terms.len() - 1
    }

    fn key(op: Opcode, args: &[usize]) -> (Opcode, Vec<usize>) {
        let mut args = args.to_vec();
        if COMMUTATIVE.contains(&op) {
            args.sort_unstable();
        }
        (op, args)
    }

    fn apply(&mut self, op: Opcode, args: &[usize], pushes: usize) -> usize {
        let key = Terms::key(op, args);
        if let Some(&app) = self.app_ids.get(&key) {
            return app;
        }
        let app = self.apps.len();
        let kept = if KEEPS.contains(&op) { args.len() } else { 0 };
        let mut outs = args[..kept].to_vec();
        outs.extend((0..pushes - kept).map(|out| self.term(Term::Out(app, out))));
        self.apps.push((op, key.1.clone(), outs));
        self.app_ids.insert(key, app);
        app
    }
}

/// The stack `steps` leave on `inputs` symbols, and the applications they compute; None if
/// they read below the inputs.
fn trace(
    steps: &[Step],
    inputs: usize,
    terms: &mut Terms,
) -> Option<(Vec<usize>, BTreeSet<usize>)> {
    let mut stack: Vec<usize> = (0..inputs).map(|i| terms.term(Term::Input(i))).collect();
    let mut applied = BTreeSet::new();
    for step in steps {
        match step {
            Step::Push(token) => stack.push(terms.term(Term::Const(token.clone()))),
            Step::Op(op) if !MOVES.contains(op) => {
                let (pops, pushes) = effect(*op).expect("steps hold modelled opcodes");
                let args = stack.split_off(stack.len().checked_sub(pops)?);
                let app = terms.apply(*op, &args, pushes);
                applied.insert(app);
                stack.extend(&terms.apps[app].2);
            }
            step => shuffle(step, &mut stack)?,
        }
    }
    Some((stack, applied))
}

/// A block on the fewest input symbols it reads, with what it leaves and computes.
pub struct Block {
    pub steps: Vec<Step>,
    inputs: usize,
    terms: Terms,
    goal: Vec<usize>,
}

impl Block {
    pub fn new(steps: Vec<Step>) -> Option<Block> {
        (0..=1000).find_map(|inputs| {
            let mut terms = Terms::default();
            let (goal, _) = trace(&steps, inputs, &mut terms)?;
            Some(Block {
                steps: steps.clone(),
                inputs,
                terms,
                goal,
            })
        })
    }

    /// Whether `program` leaves the block's stack and computes exactly its applications.
    pub fn check(&self, program: &[Step]) -> Result<(), String> {
        let mut terms = self.terms.clone();
        let (stack, applied) = trace(program, self.inputs, &mut terms)
            .ok_or("the program reads below the block's inputs")?;
        if stack != self.goal {
            return Err("the program leaves another stack".into());
        }
        if applied.len() != self.terms.apps.len() || terms.apps.len() != self.terms.apps.len() {
            return Err("the program computes other applications".into());
        }
        Ok(())
    }
}

/// A stack, then which applications are done, 16 to a word, then the pushes of each
/// placeholder so far: one allocation per state.
type State = Rc<[u16]>;

struct Search<'a> {
    block: &'a Block,
    goal: Vec<u16>,
    wanted: Vec<usize>,
    words: usize,
    /// Each pushed constant's term and placeholder slot, and each term's constant.
    consts: Vec<(usize, Option<usize>)>,
    constant: Vec<Option<usize>>,
    /// A placeholder is pushed at most as often as the block pushes it: its size is unknown.
    allowed: Vec<u16>,
    ops: Vec<(Opcode, usize)>,
    /// The most items one step removes from the stack, and the most copies one makes.
    widest: usize,
    most: usize,
    scratch: RefCell<Vec<usize>>,
}

pub enum Found {
    Exact(Vec<Step>),
    Bounded { lower: usize, best: Vec<Step> },
}

impl<'a> Search<'a> {
    fn new(block: &'a Block) -> Search<'a> {
        let terms = &block.terms;
        let mut wanted = vec![0; terms.terms.len()];
        block.goal.iter().for_each(|&t| wanted[t] += 1);
        let mut allowed = Vec::new();
        let mut consts = Vec::new();
        let mut constant = vec![None; terms.terms.len()];
        for (id, term) in terms.terms.iter().enumerate() {
            let Term::Const(token) = term else { continue };
            let slot = matches!(token, Token::Param(_)).then(|| {
                let count = block
                    .steps
                    .iter()
                    .filter(|s| **s == Step::Push(token.clone()));
                allowed.push(count.count() as u16);
                allowed.len() - 1
            });
            constant[id] = Some(consts.len());
            consts.push((id, slot));
        }
        let mut ops: Vec<(Opcode, usize)> = Vec::new();
        for (op, args, _) in &terms.apps {
            if !ops.iter().any(|(known, _)| known == op) {
                ops.push((*op, args.len()));
            }
        }
        let widest = ops.iter().map(|&(_, pops)| pops).fold(2, usize::max);
        let most = terms
            .apps
            .iter()
            .map(|(_, _, outs)| outs.len())
            .fold(3, usize::max);
        Search {
            block,
            goal: block.goal.iter().map(|&t| t as u16).collect(),
            wanted,
            words: terms.apps.len().div_ceil(16),
            consts,
            constant,
            allowed,
            ops,
            widest,
            most,
            scratch: RefCell::new(Vec::new()),
        }
    }

    fn tail(&self) -> usize {
        self.words + self.allowed.len()
    }

    fn stack<'s>(&self, state: &'s [u16]) -> &'s [u16] {
        &state[..state.len() - self.tail()]
    }

    fn is_done(&self, state: &[u16], app: usize) -> bool {
        state[state.len() - self.tail() + app / 16] & (1 << (app % 16)) != 0
    }

    fn pushed(&self, state: &[u16], slot: usize) -> u16 {
        state[state.len() - self.allowed.len() + slot]
    }

    fn is_goal(&self, state: &[u16]) -> bool {
        let apps = self.block.terms.apps.len();
        self.stack(state) == self.goal && (0..apps).all(|app| self.is_done(state, app))
    }

    /// `stack` with the done words and placeholder pushes of `state`.
    fn with(&self, state: &[u16], stack: &[u16]) -> Vec<u16> {
        let mut child = Vec::with_capacity(stack.len() + self.tail());
        child.extend_from_slice(stack);
        child.extend_from_slice(&state[state.len() - self.tail()..]);
        child
    }

    /// A lower bound on the bytes from `state` to the goal, or None when the goal is out of
    /// reach. Each application left takes a byte, each constant needed and absent its push,
    /// and the other steps either remove the items no remaining use or the goal takes, copy
    /// the items more uses need than there are, or compute results needed again. One step may
    /// do several of these, so only the largest of their counts is certain.
    fn estimate(&self, state: &[u16]) -> Option<usize> {
        let terms = &self.block.terms;
        let n = terms.terms.len();
        let mut scratch = self.scratch.borrow_mut();
        scratch.clear();
        scratch.resize(5 * n, 0);
        let (count, rest) = scratch.split_at_mut(n);
        let (need, rest) = rest.split_at_mut(n);
        let (copies, rest) = rest.split_at_mut(n);
        let (made, reachable) = rest.split_at_mut(n);
        self.stack(state)
            .iter()
            .for_each(|&t| count[usize::from(t)] += 1);
        need.copy_from_slice(&self.wanted);
        copies.copy_from_slice(&self.wanted);
        let mut left = 0;
        for (app, (op, args, outs)) in terms.apps.iter().enumerate() {
            if !self.is_done(state, app) {
                left += 1;
                args.iter().for_each(|&arg| need[arg] += 1);
                let kept = if KEEPS.contains(op) { args.len() } else { 0 };
                args[kept..].iter().for_each(|&arg| copies[arg] += 1);
                outs[kept..].iter().for_each(|&out| made[out] += 1);
            }
        }
        let (mut pushes, mut again, mut excess, mut missing) = (0, 0, 0, 0);
        let mut recomputed: Vec<usize> = Vec::new();
        for (id, term) in terms.terms.iter().enumerate() {
            let absent = count[id] == 0;
            let ok = !absent
                || match term {
                    Term::Input(_) => false,
                    Term::Const(_) => {
                        let (_, slot) = self.consts[self.constant[id]?];
                        slot.is_none_or(|slot| self.pushed(state, slot) < self.allowed[slot])
                    }
                    Term::Out(app, _) => terms.apps[*app].1.iter().all(|&arg| reachable[arg] == 1),
                };
            reachable[id] = usize::from(ok);
            excess += count[id].saturating_sub(need[id]);
            if !matches!(term, Term::Const(_)) {
                missing += copies[id].saturating_sub(count[id] + made[id]);
            }
            if need[id] == 0 || !absent {
                continue;
            }
            if !ok {
                return None;
            }
            match term {
                Term::Const(token) => pushes += token.size(),
                Term::Out(app, _) if self.is_done(state, *app) && !recomputed.contains(app) => {
                    recomputed.push(*app);
                    again += 1;
                }
                _ => {}
            }
        }
        let others = excess
            .div_ceil(self.widest)
            .max(again)
            .max(missing.div_ceil(self.most));
        let estimate = left + pushes + others;
        Some(match estimate == 0 && self.stack(state) != self.goal {
            true => 1,
            false => estimate,
        })
    }

    fn successors(&self, state: &[u16]) -> Vec<(Step, Vec<u16>)> {
        let stack = self.stack(state);
        let len = stack.len();
        let mut steps: Vec<Step> = MOVES.map(Step::Op).to_vec();
        steps.extend((2..len).map(Step::Pick));
        steps.extend((3..len).map(Step::Roll));
        steps.extend((1..len.saturating_sub(1)).map(Step::Put));
        let mut next = Vec::new();
        for step in steps {
            let mut moved = stack.to_vec();
            if shuffle(&step, &mut moved).is_some() {
                next.push((step, self.with(state, &moved)));
            }
        }
        let terms = &self.block.terms;
        for &(id, slot) in &self.consts {
            if slot.is_some_and(|slot| self.pushed(state, slot) >= self.allowed[slot]) {
                continue;
            }
            let mut pushed = stack.to_vec();
            pushed.push(id as u16);
            let mut child = self.with(state, &pushed);
            if let Some(slot) = slot {
                child[pushed.len() + self.words + slot] += 1;
            }
            let Term::Const(token) = &terms.terms[id] else {
                unreachable!("consts are constants")
            };
            next.push((Step::Push(token.clone()), child));
        }
        for &(op, pops) in self.ops.iter().filter(|&&(_, pops)| pops <= len) {
            let args: Vec<usize> = stack[len - pops..].iter().map(|&t| t.into()).collect();
            let Some(&app) = terms.app_ids.get(&Terms::key(op, &args)) else {
                continue;
            };
            let mut applied = stack[..len - pops].to_vec();
            applied.extend(terms.apps[app].2.iter().map(|&t| t as u16));
            let mut child = self.with(state, &applied);
            child[applied.len() + app / 16] |= 1 << (app % 16);
            next.push((Step::Op(op), child));
        }
        next
    }
}

struct Node {
    parent: usize,
    step: Option<Step>,
    state: State,
}

fn path(nodes: &[Node], mut at: usize) -> Vec<Step> {
    let mut steps = Vec::new();
    while let Some(step) = &nodes[at].step {
        steps.push(step.clone());
        at = nodes[at].parent;
    }
    steps.reverse();
    steps
}

/// The shortest program equivalent to `block` by A* over bytes, or the best one found and a
/// lower bound once `budget` states are stored.
pub fn solve(block: &Block, budget: usize) -> Found {
    assert!(
        block.terms.terms.len() < usize::from(u16::MAX),
        "too many terms"
    );
    let search = Search::new(block);
    let mut bound = size(&block.steps);
    let mut best = block.steps.clone();
    let inputs: Vec<u16> = (0..block.inputs).map(|i| i as u16).collect();
    let start: State = search.with(&vec![0; search.tail()], &inputs).into();
    if search.is_goal(&start) {
        return Found::Exact(Vec::new());
    }
    let h = search
        .estimate(&start)
        .expect("the block itself reaches the goal");
    let mut nodes = vec![Node {
        parent: 0,
        step: None,
        state: Rc::clone(&start),
    }];
    let mut seen: HashMap<State, usize> = HashMap::from([(start, 0)]);
    let mut open = BinaryHeap::from([(Reverse(h), 0, Reverse(0))]);
    while let Some((Reverse(f), g, Reverse(at))) = open.pop() {
        if f >= bound {
            break;
        }
        if seen[&nodes[at].state] < g {
            continue;
        }
        // No node left open has a lower f, so f bounds the optimum.
        if nodes.len() >= budget {
            return Found::Bounded { lower: f, best };
        }
        for (step, child) in search.successors(&nodes[at].state) {
            let cost = g + step.size();
            if search.is_goal(&child) {
                if cost < bound {
                    bound = cost;
                    best = path(&nodes, at);
                    best.push(step);
                }
                continue;
            }
            let Some(h) = search.estimate(&child) else {
                continue;
            };
            if cost + h >= bound || seen.get(&child[..]).is_some_and(|&old| old <= cost) {
                continue;
            }
            let child: State = child.into();
            seen.insert(Rc::clone(&child), cost);
            open.push((Reverse(cost + h), cost, Reverse(nodes.len())));
            nodes.push(Node {
                parent: at,
                step: Some(step),
                state: child,
            });
        }
    }
    Found::Exact(best)
}

/// Longer blocks are skipped: the search rarely settles them and their states are large.
const LONGEST: usize = 40;

struct Function {
    name: String,
    names: Vec<String>,
    /// Each block's bytes, and its steps or why it is skipped.
    blocks: Vec<(usize, Result<Block, String>)>,
}

/// The bytes `asm` takes, a placeholder or unknown token counting as one.
fn bytes(asm: &[String]) -> usize {
    let size = |text: &String| crate::constant(text).map_or(1, |token| token.size());
    asm.iter().map(size).sum()
}

/// Reports each block of each function's Arkade Script against its optimum, then the totals.
pub fn report(
    scripts: Vec<(String, Vec<String>)>,
    budget: usize,
    jobs: usize,
) -> Result<(), String> {
    let functions: Vec<Function> = scripts
        .into_iter()
        .map(|(name, asm)| {
            let mut names = Vec::new();
            let blocks = blocks(&asm)
                .into_iter()
                .map(|block| {
                    let parsed = steps(block, &mut names).and_then(|steps| match steps.len() {
                        len if len > LONGEST => Err(format!("{len} steps")),
                        _ => Block::new(steps).ok_or_else(|| "reads over 1000 items".to_string()),
                    });
                    (bytes(block), parsed)
                })
                .collect();
            Function {
                name,
                names,
                blocks,
            }
        })
        .collect();
    let tasks: Vec<&Block> = functions
        .iter()
        .flat_map(|function| {
            function
                .blocks
                .iter()
                .filter_map(|(_, block)| block.as_ref().ok())
        })
        .collect();
    let found = crate::jobs::each(jobs, &tasks, |block| solve(block, budget));
    let mut found = found.into_iter();
    let (mut exact, mut bounded, mut skipped) = ([0; 3], [0; 4], [0; 2]);
    for function in &functions {
        println!("{}", function.name);
        for (number, (ours, block)) in function.blocks.iter().enumerate() {
            let block = match block {
                Ok(block) => block,
                Err(why) => {
                    println!("  block {number}: {ours} B, skipped: {why}");
                    skipped = [skipped[0] + 1, skipped[1] + ours];
                    continue;
                }
            };
            let ours = size(&block.steps);
            let (lower, best) = match found.next().expect("one result per block") {
                Found::Exact(best) => (None, best),
                Found::Bounded { lower, best } => (Some(lower), best),
            };
            if let Err(why) = block.check(&best) {
                let best = spell(&best, &function.names);
                return Err(format!("tool bug in {}: {best}: {why}", function.name));
            }
            let found = size(&best);
            match lower {
                None => {
                    println!(
                        "  block {number}: {ours} B, optimum {found} B, gap {} B",
                        ours - found
                    );
                    exact = [exact[0] + 1, exact[1] + ours, exact[2] + found];
                }
                Some(lower) => {
                    println!(
                        "  block {number}: {ours} B, optimum in [{lower}, {found}] B, gap at most {} B",
                        ours - lower
                    );
                    bounded = [
                        bounded[0] + 1,
                        bounded[1] + ours,
                        bounded[2] + found,
                        bounded[3] + lower,
                    ];
                }
            }
            if found < ours {
                println!("    ours: {}", spell(&block.steps, &function.names));
                println!("    best: {}", spell(&best, &function.names));
            }
        }
    }
    let percent = |part: usize, whole: usize| 100.0 * part as f64 / whole.max(1) as f64;
    println!(
        "// {} blocks: {} exact, {} bounded, {} skipped ({} B)",
        exact[0] + bounded[0] + skipped[0],
        exact[0],
        bounded[0],
        skipped[0],
        skipped[1]
    );
    println!(
        "// exact: {} B ours, {} B optimal, gap {} B ({:.1}%)",
        exact[1],
        exact[2],
        exact[1] - exact[2],
        percent(exact[1] - exact[2], exact[1])
    );
    println!(
        "// bounded: {} B ours, {} B best found, {} B lower bound",
        bounded[1], bounded[2], bounded[3]
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(asm: &str) -> Block {
        let asm: Vec<String> = asm.split_whitespace().map(str::to_string).collect();
        Block::new(steps(&asm, &mut Vec::new()).unwrap()).unwrap()
    }

    fn optimum(asm: &str) -> String {
        let block = block(asm);
        let Found::Exact(best) = solve(&block, 100_000) else {
            panic!("{asm} is not solved");
        };
        block.check(&best).unwrap();
        spell(&best, &["<pk>".to_string()])
    }

    #[test]
    fn a_block_can_be_optimal_already() {
        let asm = "OP_PUSHCURRENTINPUTINDEX OP_INSPECTOUTPUTVALUE OP_ADD OP_2 OP_PICK OP_SUB";
        assert_eq!(optimum(asm), asm);
    }

    #[test]
    fn copies_take_the_shortest_moves() {
        assert_eq!(optimum("OP_1 OP_PICK OP_1 OP_PICK"), "OP_2DUP");
        assert_eq!(optimum("OP_3 OP_PICK OP_3 OP_PICK"), "OP_2OVER");
    }

    #[test]
    fn commutative_operands_need_no_order() {
        assert_eq!(optimum("OP_SWAP OP_ADD"), "OP_ADD");
        assert_eq!(optimum("OP_SWAP OP_SUB"), "OP_SWAP OP_SUB");
    }

    #[test]
    fn every_application_still_runs() {
        assert_eq!(optimum("OP_DUP OP_VERIFY OP_DROP"), "OP_VERIFY");
        assert_eq!(optimum("OP_DUP OP_SHA256 OP_DROP OP_SHA256"), "OP_SHA256");
    }

    #[test]
    fn placeholders_are_pushed_no_more_often_than_the_block_does() {
        let asm = "<pk> OP_DUP OP_1 OP_ADD OP_SWAP";
        assert_eq!(optimum(asm), asm);
    }

    #[test]
    fn a_spent_budget_leaves_bounds() {
        let block = block("OP_1 OP_PICK OP_1 OP_PICK");
        let Found::Bounded { lower, best } = solve(&block, 0) else {
            panic!("solved without expanding a state");
        };
        assert_eq!((lower, best), (1, block.steps.clone()));
    }

    #[test]
    fn the_check_rejects_a_program_that_differs() {
        let op = |op| [Step::Op(op)];
        assert!(block("OP_SWAP OP_ADD").check(&op(Opcode::Add)).is_ok());
        assert!(block("OP_ADD").check(&op(Opcode::Sub)).is_err());
        assert!(block("OP_DUP OP_VERIFY OP_DROP")
            .check(&op(Opcode::Drop))
            .is_err());
        assert!(block("OP_DROP").check(&[]).is_err());
    }

    #[test]
    fn effects_and_commutativity_match_the_interpreter() {
        let number = |n: usize| vm::encode(&BigInt::from(n)).unwrap();
        let unknown = [
            Opcode::Pick,
            Opcode::Roll,
            Opcode::Put,
            Opcode::IfDup,
            Opcode::InspectAssetGroup,
        ];
        for op in vm::opcodes().filter(|op| !MOVES.contains(op) && !unknown.contains(op)) {
            let (pops, pushes) = effect(op).unwrap_or_else(|| panic!("{op} has no effect"));
            // An asset id is 32 bytes.
            let pool = [number(0), number(1), number(2), vm::Item::from([7; 32])];
            let pool = &pool;
            let left = |depth: usize| {
                let stack = move |n: usize| -> Vec<vm::Item> {
                    (0..depth)
                        .map(|at| pool[n / 4usize.pow(at as u32) % 4].clone())
                        .collect()
                };
                let run = move |(n, env)| vm::run(&[op.into()], &stack(n), vm::env(env));
                (0..4usize.pow(depth as u32))
                    .flat_map(|n| (0..vm::envs().len()).map(move |env| (n, env)))
                    .find_map(move |at| run(at).ok()?.0)
            };
            assert_eq!(left(pops).map(|items| items.len()), Some(pushes), "{op}");
            assert!(pops == 0 || left(pops - 1).is_none(), "{op}");
        }
        let items = [number(0), number(3), number(200), vm::Item::from([1, 2])];
        for op in COMMUTATIVE
            .into_iter()
            .filter(|op| vm::opcodes().any(|known| known == *op))
        {
            for (a, b) in items.iter().flat_map(|a| items.iter().map(move |b| (a, b))) {
                let run = |stack: [&vm::Item; 2]| {
                    let stack = stack.map(vm::Item::clone);
                    vm::run(&[op.into()], &stack, vm::env(0)).map(|(left, _)| left)
                };
                assert_eq!(run([a, b]), run([b, a]), "{op}");
            }
        }
    }
}
