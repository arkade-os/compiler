//! Arkade Script: the stack machine's program for a function, printed as the assembly the
//! artifact holds.

pub mod rules;
#[cfg(test)]
mod tests;

use crate::back::stack_machine::{peephole, stack_layout, validation};
use crate::back::stack_machine::{Block, OVERFLOW};
use crate::middle::ir::Function;
use crate::vm::limits::MAX_STACK_ITEMS;
use crate::CompileOptions;

#[cfg(test)]
pub(crate) use crate::back::stack_machine::validation::equivalent;

/// A block's size in Arkade Script: its bytes after peephole.
pub(crate) fn size_after_peephole(block: Block) -> usize {
    stack_layout::size(&peephole::peephole(block, rules::TABLES))
}

/// The Arkade Script for `function`, checked against it: the shortest order after peephole, or
/// without `optimize` the one order that follows the source.
pub(crate) fn compile(function: &Function, options: CompileOptions) -> Result<Script, String> {
    let block = match options.optimize {
        true => match cheapest(function, false) {
            Err(error) if error == OVERFLOW => cheapest(function, true),
            block => block,
        }?,
        false => stack_layout::schedule(
            function,
            stack_layout::Strategy::UNOPTIMIZED,
            &size_after_peephole,
        )?,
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

/// The block of the order that is shortest after peephole, peepholed, or [`OVERFLOW`] if every
/// order overflows.
pub(crate) fn cheapest(function: &Function, repush: bool) -> Result<Block, String> {
    let mut best: Option<(usize, Block)> = None;
    let choice = stack_layout::greedy_applies(function);
    for strategy in stack_layout::strategies(repush).filter(|s| choice || !s.greedy) {
        let block = match stack_layout::schedule(function, strategy, &size_after_peephole) {
            Err(error) if error == OVERFLOW => continue,
            block => peephole::peephole(block?, rules::TABLES),
        };
        let size = stack_layout::size(&block);
        if best.as_ref().is_none_or(|(least, _)| size < *least) {
            best = Some((size, block));
        }
    }
    best.map(|(_, block)| block)
        .ok_or_else(|| OVERFLOW.to_string())
}

pub(crate) struct Script {
    pub(crate) block: Block,
    /// The most items on the main and alt stacks at once.
    pub(crate) peak: usize,
}
