//! Constructor parameters and locals nothing reads, by the liveness that rejects an unused
//! function parameter: a read by a local or assignment nothing later reads does not count.

use std::collections::HashSet;

use super::{Finding, FindingKind};
use crate::front::program::body::Stmt;
use crate::front::program::{Binding, DefId, DefKind, Derived, FileId, Program};
use crate::front::rules::body::checkers;
use crate::front::rules::liveness::{live_reads, tapscript_reads};

pub(super) fn check(program: &Program, file: FileId, findings: &mut Vec<Finding>) {
    let Some(owner) = program.files[file].contract else {
        return;
    };
    let derived = program.derived(owner);
    let inherited = derived.map(|_| program.inherited(owner, DefKind::Tapscript));
    let tapscripts = program.children(owner, DefKind::Tapscript);
    let mut used = HashSet::new();
    for tapscript in tapscripts.chain(inherited.into_iter().flatten()) {
        if let Some((body, _)) = program.tapscripts.get(&tapscript) {
            let reads = tapscript_reads(program, body);
            used.extend(own(program, derived, tapscript, reads));
        }
    }
    // A contract's own tests are no spend path, so what only they read stays unused; a test
    // contract has nothing but tests.
    let tested = program.test_contracts.contains(&owner);
    for (at, statements) in checkers(program, file) {
        let (live, mut dead) = live_reads(program, at.body, statements);
        if tested || !program.tests.contains(&at.function) {
            used.extend(own(program, derived, at.function, live));
        }
        dead.sort_by_key(|statement| at.map.stmts[statement].start);
        let first = findings.len();
        for statement in dead {
            if let Stmt::Declare { local, .. } | Stmt::Let { local, .. } = &at.body.stmts[statement]
            {
                let kind = FindingKind::UnusedVariable {
                    name: at.body.locals[*local].name.clone(),
                    function: at.function_name(),
                };
                findings.push(Finding::new(at.map.stmts[&statement], kind));
            }
        }
        super::assign_file(&mut findings[first..], &at);
    }
    // ponytail: an abstract contract reads a parameter it passes to a base, even when its own
    // bodies override every body that reads the base parameter, and a test contract one its
    // tests may read through a base's helper; follow the bindings to the bodies it keeps and the
    // helpers its tests call if that matters.
    let passed = program
        .bases
        .get(&owner)
        .filter(|_| program.abstracts.contains(&owner) || tested);
    let args = passed
        .into_iter()
        .flatten()
        .flat_map(|base| base.args.iter().flatten());
    for (body, _) in args {
        if let Some(Binding::Parameter(parameter)) = program.argument(body) {
            used.insert(program.defs[parameter].name.as_str());
        }
    }
    for parameter in program.children(owner, DefKind::Parameter) {
        let name = &program.defs[parameter].name;
        if !used.contains(name.as_str()) {
            let kind = FindingKind::UnusedParameter { name: name.clone() };
            findings.push(Finding::new(program.defs[parameter].span, kind));
        }
    }
}

/// The constructor parameters of the contract checked that `reads`, the names `member`'s body
/// reads, stand for: in a body `derived` inherits, the ones it binds the base's parameters to.
fn own<'a>(
    program: &'a Program,
    derived: Option<&Derived>,
    member: DefId,
    reads: HashSet<&'a str>,
) -> Vec<&'a str> {
    let base = program.owner(member);
    let Some(derived) = derived.filter(|derived| derived.contract != base) else {
        return reads.into_iter().collect();
    };
    let parameters = program.children(base, DefKind::Parameter);
    let parameters = parameters.filter(|&p| reads.contains(program.defs[p].name.as_str()));
    let bound = parameters.filter_map(|p| match derived.bindings.get(&p) {
        Some(&Binding::Parameter(own)) => Some(program.defs[own].name.as_str()),
        _ => None,
    });
    bound.collect()
}
