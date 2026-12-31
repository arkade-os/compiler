//! Which values are surely 0 or 1, as `OP_IF` under MINIMALIF and `OP_BOOLAND` demand.

use std::collections::HashSet;

use crate::middle::ir::{Function, InstKind, RegionId, Ty, ValueId};
use crate::vm::eval::as_bool;

/// What a comparison leaves, a 0 or 1 constant, a `bool` witness input, which lowering pins on
/// entry, and an `if` result each arm yields as one. Arms are walked before their `if`, so each
/// value is looked at once.
pub(crate) struct Booleans(HashSet<ValueId>);

impl Booleans {
    pub(crate) fn new(function: &Function) -> Booleans {
        let params = function.params().iter().copied();
        let mut booleans = Booleans(
            params
                .filter(|&param| function.values[param].ty == Ty::Bool)
                .collect(),
        );
        booleans.region(function, function.body);
        booleans
    }

    pub(crate) fn holds(&self, value: ValueId) -> bool {
        self.0.contains(&value)
    }

    fn region(&mut self, function: &Function, region: RegionId) {
        for &id in &function.regions[region].insts {
            let inst = &function.insts[id];
            match &inst.kind {
                InstKind::Op(opcode) if opcode.pushes_bool() => self.0.extend(inst.results.first()),
                InstKind::Const(literal) if as_bool(literal).is_some() => {
                    self.0.extend(inst.results.first());
                }
                &InstKind::If { then, otherwise } => {
                    self.region(function, then);
                    self.region(function, otherwise);
                    for (at, &result) in inst.results.iter().enumerate() {
                        let yields = |arm: RegionId| function.regions[arm].yields[at];
                        if self.holds(yields(then)) && self.holds(yields(otherwise)) {
                            self.0.insert(result);
                        }
                    }
                }
                _ => {}
            }
        }
    }
}
