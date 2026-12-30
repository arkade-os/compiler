//! The branch conditions each region runs under: inside an `if`'s arm its condition is known to
//! hold or fail, as it is in every region nested there.

use std::collections::HashMap;

use crate::middle::ir::{Function, InstKind, RegionId, ValueId};

pub(crate) struct Conditions(HashMap<RegionId, Vec<(ValueId, bool)>>);

impl Conditions {
    pub(crate) fn new(function: &Function) -> Conditions {
        let mut known = HashMap::new();
        known.insert(function.body, Vec::new());
        let mut pending = vec![function.body];
        while let Some(region) = pending.pop() {
            for &id in &function.regions[region].insts {
                let inst = &function.insts[id];
                let InstKind::If { then, otherwise } = inst.kind else {
                    continue;
                };
                for (arm, holds) in [(then, true), (otherwise, false)] {
                    let mut decided = known[&region].clone();
                    decided.push((inst.args[0], holds));
                    known.insert(arm, decided);
                    pending.push(arm);
                }
            }
        }
        Conditions(known)
    }

    /// Whether `condition` holds in `region`, if an enclosing branch decided it.
    pub(crate) fn holds(&self, region: RegionId, condition: ValueId) -> Option<bool> {
        let decided = self.0.get(&region)?;
        decided
            .iter()
            .rev()
            .find(|(value, _)| *value == condition)
            .map(|&(_, holds)| holds)
    }
}
