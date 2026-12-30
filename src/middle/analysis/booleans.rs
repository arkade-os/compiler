//! Which values are surely 0 or 1, as `OP_IF` under MINIMALIF and `OP_BOOLAND` demand.

use crate::middle::ir::{Def, Function, InstKind, Ty, ValueId};
use crate::vm::eval::as_bool;

/// Whether `value` is 0 or 1: what a comparison leaves, a 0 or 1 constant, a `bool` witness
/// input, which lowering pins on entry, or an `if` result each arm yields as one.
pub(crate) fn is_boolean(function: &Function, value: ValueId) -> bool {
    match function.values[value].def {
        Def::Param(region, _) => region == function.body && function.values[value].ty == Ty::Bool,
        Def::Result(def, at) => match &function.insts[def].kind {
            InstKind::Op(opcode) => at == 0 && opcode.pushes_bool(),
            InstKind::Const(literal) => as_bool(literal).is_some(),
            &InstKind::If { then, otherwise } => [then, otherwise]
                .iter()
                .all(|&arm| is_boolean(function, function.regions[arm].yields[at])),
            _ => false,
        },
    }
}
