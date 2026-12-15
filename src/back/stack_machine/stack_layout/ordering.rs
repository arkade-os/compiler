//! The order of the instructions, and which values are computed where they are used.
//! Maierhofer and Ertl, CC 1998: https://doi.org/10.1007/BFb0026432

use std::collections::{HashMap, HashSet};

use crate::middle::ir::{Def, Function, InstId, InstKind, RegionId, ValueId};
use crate::vm::Opcode;

/// One way to schedule a function; no way is shortest on every function.
#[derive(Clone, Copy, Default)]
pub(crate) struct Strategy {
    pub(crate) dfs: bool,
    /// A value one opcode uses once is computed when that opcode takes its operands.
    pub(crate) nested: bool,
    /// A value that dies in an `if` stays until the join rather than moving out in one arm, so
    /// the arms leave the stack below their results alike.
    pub(crate) hold_dying: bool,
    /// Every constant but a constructor value is pushed at each use, which no copy of it then
    /// holds the stack for.
    pub(crate) repush: bool,
    /// Roots are taken cheapest first from the stack at hand rather than in source order.
    pub(crate) greedy: bool,
    /// Each variable keeps its slot: the arms of an `if` may also meet with each result where
    /// the value it replaces lies, an element of an array of structs is read and written where
    /// it lies, and an element an insert writes over is not held.
    pub(crate) slots: bool,
}

impl Strategy {
    /// Source order, keeping what dies in an `if` until the join.
    pub(crate) const UNOPTIMIZED: Strategy = Strategy {
        dfs: false,
        nested: false,
        hold_dying: true,
        repush: false,
        greedy: false,
        slots: false,
    };
}

pub(crate) fn strategies(repush: bool) -> impl Iterator<Item = Strategy> {
    let fixed = (0..8).map(move |bits| Strategy {
        dfs: bits & 1 != 0,
        nested: bits & 2 != 0,
        hold_dying: bits & 4 != 0,
        repush,
        greedy: false,
        slots: false,
    });
    let greedy = (0..4).map(move |bits| Strategy {
        dfs: true,
        nested: bits & 1 != 0,
        hold_dying: bits & 2 != 0,
        repush,
        greedy: true,
        slots: false,
    });
    // ponytail: of the orders with slots, only the one most often shortest, for compile time; the
    // others rarely save more. Add them if compile time allows.
    let slotted = Strategy {
        nested: true,
        hold_dying: true,
        repush,
        slots: true,
        ..Strategy::default()
    };
    fixed.chain(greedy).chain([slotted])
}

/// Whether keeping each variable in its slot may change how `function` is ordered: only at an
/// `if`, or where an element is read or written at a runtime index.
pub(crate) fn slots_apply(function: &Function) -> bool {
    function.insts.iter().any(|(_, inst)| {
        matches!(
            inst.kind,
            InstKind::If { .. } | InstKind::Select | InstKind::Insert
        )
    })
}

/// Opcodes whose used results one opcode in the same region takes once, in order and in a row.
pub(super) fn nestable(function: &Function, uses: &HashMap<ValueId, usize>) -> HashSet<InstId> {
    let mut nested = HashSet::new();
    for (_, user) in function.insts.iter() {
        // `OP_SIZE` keeps its operand, which `bring_for_size` finds on the stack rather than
        // computes.
        if !matches!(user.kind, InstKind::Op(op) if op != Opcode::Size) {
            continue;
        }
        for (at, &arg) in user.args.iter().enumerate() {
            let Def::Result(def, 0) = function.values[arg].def else {
                continue;
            };
            let inst = &function.insts[def];
            let single = nested_results(function, def, uses)
                .is_some_and(|taken| user.args[at..].starts_with(&inst.results[..taken]));
            let leaves_none = matches!(inst.kind, InstKind::Op(op) if op != Opcode::Size);
            if single && leaves_none && inst.region == user.region {
                nested.insert(def);
            }
        }
    }
    cut_deep_nests(function, &mut nested);
    nested
}

/// How many leading results of `def` are used once each, if none after them is used.
fn nested_results(
    function: &Function,
    def: InstId,
    uses: &HashMap<ValueId, usize>,
) -> Option<usize> {
    let results = &function.insts[def].results;
    let used = |value: &ValueId| uses.get(value).copied().unwrap_or(0);
    let taken = results.iter().take_while(|value| used(value) == 1).count();
    let rest_unused = results[taken..].iter().all(|value| used(value) == 0);
    (taken > 0 && rest_unused).then_some(taken)
}

/// The deepest nest scheduled inside its user: scheduling recurses once per level, and pricing
/// an operand order reschedules the nest below, so an unbounded chain overflows the stack and
/// takes quadratic time.
pub(super) const MAX_NEST_DEPTH: usize = 64;

/// Unnests every instruction at a multiple of `MAX_NEST_DEPTH` levels below its nest's root,
/// so it is scheduled in order before its user.
pub(super) fn cut_deep_nests(function: &Function, nested: &mut HashSet<InstId>) {
    let nested_args = |id: InstId, nested: &HashSet<InstId>| -> Vec<InstId> {
        let args = function.insts[id].args.iter();
        let defs = args.filter_map(|&arg| match function.values[arg].def {
            Def::Result(def, 0) if nested.contains(&def) => Some(def),
            _ => None,
        });
        defs.collect()
    };
    let ids = function.insts.iter().map(|(id, _)| id);
    let roots: Vec<InstId> = ids.filter(|id| !nested.contains(id)).collect();
    let mut height: HashMap<InstId, usize> = HashMap::new();
    for root in roots {
        let mut stack = vec![(root, false)];
        while let Some((id, done)) = stack.pop() {
            let args = nested_args(id, nested);
            if !done {
                stack.push((id, true));
                stack.extend(args.into_iter().map(|arg| (arg, false)));
                continue;
            }
            let mut tallest = 0;
            for arg in args {
                match height[&arg] {
                    MAX_NEST_DEPTH => {
                        nested.remove(&arg);
                    }
                    below => tallest = tallest.max(below),
                }
            }
            height.insert(id, tallest + 1);
        }
    }
}

/// Counts each value's uses in `region`, its arms and its yields.
pub(super) fn count_uses(
    function: &Function,
    region: RegionId,
    uses: &mut HashMap<ValueId, usize>,
) {
    for &inst in &function.regions[region].insts {
        let inst = &function.insts[inst];
        for &arg in &inst.args {
            *uses.entry(arg).or_default() += 1;
        }
        if let InstKind::If { then, otherwise } = inst.kind {
            count_uses(function, then, uses);
            count_uses(function, otherwise, uses);
        }
    }
    for &value in &function.regions[region].yields {
        *uses.entry(value).or_default() += 1;
    }
}

/// `region`'s instructions in DFS postorder from what nothing else in it uses, in source order,
/// then from its yields, so each value is computed just before its first use.
pub(crate) fn inst_order(function: &Function, region: RegionId, dfs: bool) -> Vec<InstId> {
    if !dfs {
        return function.regions[region].insts.clone();
    }
    let (needs, roots) = dependencies(function, region);
    let mut ordered = Vec::with_capacity(function.regions[region].insts.len());
    let mut visited = HashSet::new();
    for root in roots {
        postorder(root, &needs, &mut visited, &mut ordered);
    }
    ordered
}

/// The instructions of `region` each one needs computed first, and the roots: what nothing else
/// in it uses, in source order, then what defines its yields.
pub(super) fn dependencies(
    function: &Function,
    region: RegionId,
) -> (HashMap<InstId, Vec<InstId>>, Vec<InstId>) {
    let insts = &function.regions[region].insts;
    let mut needs: HashMap<InstId, Vec<InstId>> = HashMap::new();
    let mut used = HashSet::new();
    for &id in insts {
        let inst = &function.insts[id];
        let mut args = inst.args.clone();
        if let InstKind::If { then, otherwise } = inst.kind {
            free_values(function, then, &mut args);
            free_values(function, otherwise, &mut args);
            // The condition is the `IF`'s operand, so it is computed last, on top.
            args.rotate_left(inst.args.len());
        }
        let local = args
            .iter()
            .filter_map(|&arg| match function.values[arg].def {
                Def::Result(def, _) if function.insts[def].region == region => Some(def),
                _ => None,
            });
        let local: Vec<InstId> = local.collect();
        used.extend(local.iter().copied());
        needs.insert(id, local);
    }
    let yields = function.regions[region].yields.iter();
    let yielded = yields.filter_map(|&value| match function.values[value].def {
        Def::Result(def, _) if function.insts[def].region == region => Some(def),
        _ => None,
    });
    let roots = insts.iter().copied().filter(|id| !used.contains(id));
    (needs, roots.chain(yielded).collect())
}

/// Appends `root` and what it needs that is not `visited` yet, each after what it needs.
pub(super) fn postorder(
    root: InstId,
    needs: &HashMap<InstId, Vec<InstId>>,
    visited: &mut HashSet<InstId>,
    ordered: &mut Vec<InstId>,
) {
    let mut stack = vec![(root, 0)];
    while let Some((id, next)) = stack.pop() {
        if next == 0 && !visited.insert(id) {
            continue;
        }
        match needs[&id].get(next) {
            Some(&dep) => {
                stack.push((id, next + 1));
                if !visited.contains(&dep) {
                    stack.push((dep, 0));
                }
            }
            None => ordered.push(id),
        }
    }
}

/// Appends the values `region` and its arms use but do not define.
pub(super) fn free_values(function: &Function, region: RegionId, uses: &mut Vec<ValueId>) {
    let mut inner = HashMap::new();
    count_uses(function, region, &mut inner);
    let mut free: Vec<ValueId> = inner
        .into_keys()
        .filter(|&value| !defined_within(function, value, region))
        .collect();
    free.sort_by_key(|value| value.index());
    uses.extend(free);
}

pub(super) fn defined_within(function: &Function, value: ValueId, region: RegionId) -> bool {
    let mut at = match function.values[value].def {
        Def::Param(at, _) => at,
        Def::Result(inst, _) => function.insts[inst].region,
    };
    loop {
        if at == region {
            return true;
        }
        match function.regions[at].parent {
            Some(parent) => at = function.insts[parent].region,
            None => return false,
        }
    }
}
