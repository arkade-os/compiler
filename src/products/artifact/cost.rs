//! Upper bounds on how often a script executes each opcode, for the artifact's cost report.

use std::collections::HashMap;

use crate::vm::assembly::{Op, SpannedOp};
use crate::vm::Opcode;

/// An upper bound on executions of each non-conditional opcode from `position` to the
/// enclosing `Else` or `EndIf`. Correlated branch conditions are counted independently.
pub(crate) fn most_executions(ops: &[SpannedOp], position: &mut usize) -> HashMap<Opcode, usize> {
    let mut counts = HashMap::new();
    while let Some((op, _)) = ops.get(*position) {
        match op {
            Op::Opcode(Opcode::Else | Opcode::EndIf) => break,
            Op::Opcode(Opcode::If | Opcode::NotIf) => {
                *position += 1;
                let mut branch = most_executions(ops, position);
                if matches!(ops.get(*position), Some((Op::Opcode(Opcode::Else), _))) {
                    *position += 1;
                    for (opcode, count) in most_executions(ops, position) {
                        let longest = branch.entry(opcode).or_default();
                        *longest = (*longest).max(count);
                    }
                }
                for (opcode, count) in branch {
                    *counts.entry(opcode).or_default() += count;
                }
            }
            Op::Opcode(opcode) => *counts.entry(*opcode).or_default() += 1,
            _ => {}
        }
        *position += 1;
    }
    counts
}
