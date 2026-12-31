//! Arkade Script: the stack machine's program for a function, printed as the assembly the
//! artifact holds.

pub mod rules;
#[cfg(test)]
mod tests;

use std::sync::LazyLock;

use crate::back::stack_machine::stack_layout::{Choice, Strategy};
use crate::back::stack_machine::{peephole, stack_layout, validation};
use crate::back::stack_machine::{Block, Item, OVERFLOW};
use crate::middle::ir::Function;
use crate::vm::limits::{DEFAULT_SIGNATURE_CHECKS, MAX_STACK_ITEMS};
use crate::vm::Opcode;
use crate::CompileOptions;

#[cfg(test)]
pub(crate) use crate::back::stack_machine::validation::equivalent;

/// The rule tables indexed once for every block priced.
static RULES: LazyLock<peephole::Index> = LazyLock::new(|| peephole::Index::new(rules::TABLES));

/// A block's size in Arkade Script: its bytes after peephole.
pub(crate) fn size_after_peephole(block: &[Item]) -> usize {
    peephole::size_after(block, &RULES)
}

/// The choice of the optimized orders: whatever is shortest after peephole.
pub(crate) const CHEAPEST: Choice = Choice::Cheapest(&size_after_peephole);

/// The Arkade Script for `function`, checked against it: the shortest order after peephole, or
/// without `optimize` the one order that follows the source.
pub(crate) fn compile(function: &Function, options: CompileOptions) -> Result<Script, String> {
    let block = match options.optimize {
        true => match cheapest(function, false) {
            Err(error) if error == OVERFLOW => cheapest(function, true),
            block => block,
        }?,
        false => stack_layout::schedule(function, Strategy::UNOPTIMIZED, Choice::First)?,
    };
    let peak = validation::checked_peak(function, &block)?;
    if options.optimize && peak > MAX_STACK_ITEMS {
        let block = match cheapest(function, true) {
            Err(error) if error == OVERFLOW => return Ok(Script { block, peak }),
            repushed => repushed?,
        };
        let repushed = validation::checked_peak(function, &block)?;
        if repushed < peak {
            return Ok(Script {
                block,
                peak: repushed,
            });
        }
    }
    Ok(Script { block, peak })
}

/// A test's Arkade Script, checked against `function`: the order that follows the source, each
/// `require` with its own `OP_VERIFY` and `OP_1` at the end.
pub(crate) fn compile_test(function: &Function) -> Result<Script, String> {
    let block = stack_layout::schedule(function, Strategy::TEST, Choice::First)?;
    let peak = validation::checked_peak(function, &block)?;
    Ok(Script { block, peak })
}

/// The shortest block after peephole that the validator accepts, peepholed, or [`OVERFLOW`] if
/// every order overflows.
pub(crate) fn cheapest(function: &Function, repush: bool) -> Result<Block, String> {
    let facts = stack_layout::Facts::new(function);
    let mut rejected = None;
    for block in shortest_first(&facts, repush, false)? {
        match validation::checked_peak(function, &block) {
            // Over the stack limit, the retry with repush picks first.
            Ok(peak) if peak > MAX_STACK_ITEMS && !repush => return Ok(block),
            Ok(_) => return Ok(slotted(function, &facts, repush, &block).unwrap_or(block)),
            Err(error) => _ = rejected.get_or_insert(error),
        }
    }
    Err(rejected.unwrap_or_else(|| OVERFLOW.to_string()))
}

/// A block shorter than `than` that an order keeping each variable in its slot gives and the
/// validator accepts within the stack limit. These orders only add candidates: a failing one is
/// skipped.
fn slotted(
    function: &Function,
    facts: &stack_layout::Facts,
    repush: bool,
    than: &Block,
) -> Option<Block> {
    if !stack_layout::slots_apply(function) {
        return None;
    }
    let fits = |block: &Block| {
        validation::checked_peak(function, block).is_ok_and(|peak| peak <= MAX_STACK_ITEMS)
    };
    let size = stack_layout::size(than);
    let blocks = shortest_first(facts, repush, true).ok()?;
    blocks
        .into_iter()
        .take_while(|block| stack_layout::size(block) < size)
        .find(fits)
}

/// The blocks the orders with or without `slots` give, peepholed, shortest first.
fn shortest_first(
    facts: &stack_layout::Facts,
    repush: bool,
    slots: bool,
) -> Result<Vec<Block>, String> {
    let choice = stack_layout::greedy_applies(facts);
    let strategies = stack_layout::strategies(repush);
    let mut blocks = Vec::new();
    for strategy in strategies.filter(|s| s.slots == slots && (choice || !s.greedy)) {
        match facts.schedule(strategy, CHEAPEST) {
            Err(error) if error == OVERFLOW || slots => continue,
            block => {
                let block = block?;
                let merged = peephole::merge_tails(block.clone());
                let unmerged = (merged != block).then_some(block);
                for block in [Some(merged), unmerged].into_iter().flatten() {
                    let block = peephole::peephole(block, rules::TABLES);
                    blocks.push(spread_signature_checks(block));
                }
            }
        }
    }
    blocks.sort_by_key(|block| stack_layout::size(block));
    Ok(blocks)
}

/// `block` with its last `OP_CHECKSIGVERIFY`s, along a path that runs the most, turned back into
/// `OP_CHECKSIG OP_VERIFY` while a path runs more than the default compute limits allow: they cap
/// the two opcodes separately, so spreading the checks across both fits twice as many. A block
/// whose every path cannot fit both caps is kept as it is.
fn spread_signature_checks(block: Block) -> Block {
    // ponytail: unoptimized scripts never fuse, so they fit only the `OP_CHECKSIG` cap; fusing
    // their `OP_CHECKSIG OP_VERIFY`s while that cap is exceeded would lift it.
    let fused = Opcode::CheckSigVerify;
    if most_runs(&block, fused) <= DEFAULT_SIGNATURE_CHECKS {
        return block;
    }
    let mut spread = block.clone();
    while most_runs(&spread, fused) > DEFAULT_SIGNATURE_CHECKS && unfuse_last(&mut spread) {}
    let fits = |opcode| most_runs(&spread, opcode) <= DEFAULT_SIGNATURE_CHECKS;
    match fits(fused) && fits(Opcode::CheckSig) {
        true => spread,
        false => block,
    }
}

/// The most times one path through `block` runs `opcode`.
fn most_runs(block: &[Item], opcode: Opcode) -> usize {
    let runs = |item: &Item| match item {
        Item::Op(op) => usize::from(*op == opcode),
        Item::If { then, otherwise } => most_runs(then, opcode).max(most_runs(otherwise, opcode)),
        _ => 0,
    };
    block.iter().map(runs).sum()
}

/// Turns the last `OP_CHECKSIGVERIFY` along a path that runs the most of them into
/// `OP_CHECKSIG OP_VERIFY`.
fn unfuse_last(block: &mut Block) -> bool {
    let fused = Opcode::CheckSigVerify;
    for at in (0..block.len()).rev() {
        if block[at] == Item::Op(fused) {
            block.splice(
                at..=at,
                [Item::Op(Opcode::CheckSig), Item::Op(Opcode::Verify)],
            );
            return true;
        }
        if let Item::If { then, otherwise } = &mut block[at] {
            let heavier = match most_runs(then, fused) >= most_runs(otherwise, fused) {
                true => then,
                false => otherwise,
            };
            if unfuse_last(heavier) {
                return true;
            }
        }
    }
    false
}

pub(crate) struct Script {
    pub(crate) block: Block,
    /// The most items on the main and alt stacks at once.
    pub(crate) peak: usize,
}
