//! A region's computations ordered by what the stack holds: each step takes, of the next few
//! roots in source order, the one whose instructions are shortest from the current stack, as
//! SuperStack's greedy chooses its next element.
//! Albert et al., PLDI 2024: https://doi.org/10.1145/3656435

use std::collections::HashSet;

use super::ordering::{dependencies, postorder};
use super::{Result, Scheduler};
use crate::back::stack_machine::Block;
use crate::middle::ir::{Function, InstId, RegionId};

/// The roots each step weighs, which bounds the work to this many trial schedules per root.
const WINDOW: usize = 8;

/// The most instructions a weighed root needs. A longer one is rarely the cheapest yet costs a
/// trial each step, so it waits until no shorter root is left.
const MAX_TRIAL: usize = 64;

/// The most instructions a function greedy orders has. The largest example has under 400; past
/// this the trials cost more time than the bytes they win.
const MAX_INSTS: usize = 1024;

/// Whether greedy may order `function` otherwise than DFS: some region has two roots to order.
pub(crate) fn applies(function: &Function) -> bool {
    function.insts.iter().count() <= MAX_INSTS
        && function.regions.iter().any(|(region, _)| {
            let roots = dependencies(function, region).1;
            roots.iter().collect::<HashSet<_>>().len() > 1
        })
}

impl Scheduler<'_> {
    /// Schedules `region`'s roots but the last into `out`, cheapest first, and returns the
    /// last one's instructions, each after what it needs, for the caller to schedule.
    pub(super) fn greedy_prefix(
        &mut self,
        region: RegionId,
        out: &mut Block,
    ) -> Result<Vec<InstId>> {
        let (needs, roots) = dependencies(self.function, region);
        let mut seen = HashSet::new();
        let mut pending: Vec<InstId> = roots.into_iter().filter(|&r| seen.insert(r)).collect();
        // The arms of `if`s scheduled while weighing keep their fixed order, so the trials do
        // not multiply with each level of nesting.
        self.greedy = false;
        let mut visited = HashSet::new();
        let mut rest = Vec::new();
        while let Some(&first) = pending.first() {
            if pending.len() == 1 {
                postorder(first, &needs, &mut visited, &mut rest);
                break;
            }
            let mut best: Option<(usize, usize, Scheduler, Block, Vec<InstId>)> = None;
            let mut failure = None;
            let segments = pending.iter().take(WINDOW).map(|&root| {
                let mut segment = Vec::new();
                postorder(root, &needs, &mut visited.clone(), &mut segment);
                segment
            });
            let mut segments: Vec<(usize, Vec<InstId>)> = segments.enumerate().collect();
            if segments
                .iter()
                .any(|(_, segment)| segment.len() <= MAX_TRIAL)
            {
                segments.retain(|(_, segment)| segment.len() <= MAX_TRIAL);
            } else {
                segments.truncate(1);
            }
            for (at, segment) in segments {
                let mut trial = self.clone();
                let mut block = Block::new();
                let nested = trial.nested.clone();
                let scheduled = segment
                    .iter()
                    .filter(|inst| !nested.contains(inst))
                    .try_for_each(|&inst| trial.inst(inst, &mut block));
                if let Err(error) = scheduled {
                    failure.get_or_insert(error);
                    continue;
                }
                let cost = (self.cost)(block.clone());
                if best.as_ref().is_none_or(|(least, ..)| cost < *least) {
                    best = Some((cost, at, trial, block, segment));
                }
            }
            let Some((_, at, trial, block, segment)) = best else {
                return Err(failure.expect("a root was tried"));
            };
            pending.remove(at);
            *self = trial;
            out.extend(block);
            visited.extend(segment);
        }
        self.greedy = true;
        Ok(rest)
    }
}
