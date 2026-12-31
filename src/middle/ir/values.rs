//! The constants each value of a function may take where few are known: those an instruction
//! computes from known operands, an `if` yields from either arm, or a `select` reads.

use std::collections::HashMap;

use super::{Function, InstKind, RegionId, ValueId};
use crate::vm::eval::eval;
use crate::vm::{Literal, Opcode};

/// LIMITATION: a value that may take more constants than this is unknown, so a bad one among
/// them goes unchecked; raise it if a contract needs more alternatives checked.
const MAX_VALUES: usize = 8;

impl Function {
    pub(crate) fn possible_values(&self) -> HashMap<ValueId, Vec<Literal>> {
        let mut known = HashMap::new();
        self.possible_in(self.body, &mut known);
        known
    }

    fn possible_in(&self, region: RegionId, known: &mut HashMap<ValueId, Vec<Literal>>) {
        for &id in &self.regions[region].insts {
            let inst = &self.insts[id];
            let operands: Option<Vec<&Vec<Literal>>> =
                inst.args.iter().map(|arg| known.get(arg)).collect();
            let results: Vec<Option<Vec<Literal>>> = match &inst.kind {
                InstKind::Const(literal) => vec![Some(vec![literal.clone()])],
                InstKind::Cast => vec![operands.map(|operands| operands[0].clone())],
                InstKind::Op(opcode) if inst.results.len() == 1 => {
                    vec![operands.and_then(|operands| computed(*opcode, &operands))]
                }
                InstKind::If { then, otherwise } => {
                    self.possible_in(*then, known);
                    self.possible_in(*otherwise, known);
                    let arms = [*then, *otherwise].map(|arm| &self.regions[arm].yields);
                    let either = arms[0].iter().zip(arms[1]);
                    either
                        .map(|(a, b)| union([a, b].map(|v| known.get(v))))
                        .collect()
                }
                InstKind::Select => {
                    let width = inst.results.len();
                    let elements = &inst.args[1..];
                    let rows: Vec<usize> = match known.get(&inst.args[0]) {
                        Some(indices) => indices.iter().filter_map(row).collect(),
                        None => (0..elements.len() / width).collect(),
                    };
                    let rows = rows
                        .into_iter()
                        .filter(|row| (row + 1) * width <= elements.len());
                    let rows: Vec<usize> = rows.collect();
                    (0..width)
                        .map(|column| {
                            let read = rows
                                .iter()
                                .map(|row| known.get(&elements[row * width + column]));
                            union(read)
                        })
                        .collect()
                }
                _ => Vec::new(),
            };
            for (&value, possible) in inst.results.iter().zip(results) {
                if let Some(possible) = possible {
                    known.insert(value, possible);
                }
            }
        }
    }
}

/// What `opcode` gives on each combination of the operands' constants, if few and all known.
fn computed(opcode: Opcode, operands: &[&Vec<Literal>]) -> Option<Vec<Literal>> {
    let mut combinations: Vec<Vec<Literal>> = vec![Vec::new()];
    for operand in operands {
        if combinations.len() * operand.len() > MAX_VALUES {
            return None;
        }
        let extended = combinations.iter().flat_map(|prefix| {
            operand
                .iter()
                .map(|literal| [prefix.clone(), vec![literal.clone()]].concat())
        });
        combinations = extended.collect();
    }
    let mut results = Vec::new();
    for literals in &combinations {
        let result = eval(opcode, literals)?;
        if !results.contains(&result) {
            results.push(result);
        }
    }
    Some(results)
}

/// Every constant of `sets`, if each is known and they are few.
fn union<'a>(sets: impl IntoIterator<Item = Option<&'a Vec<Literal>>>) -> Option<Vec<Literal>> {
    let mut all: Vec<Literal> = Vec::new();
    for set in sets {
        for literal in set? {
            if !all.contains(literal) {
                all.push(literal.clone());
            }
        }
    }
    (all.len() <= MAX_VALUES).then_some(all)
}

fn row(index: &Literal) -> Option<usize> {
    match index {
        Literal::Int(number) => number.parse().ok(),
        Literal::Bytes(_) => None,
    }
}
