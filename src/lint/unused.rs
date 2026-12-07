//! Constructor parameters and locals nothing reads, by the liveness that rejects an unused
//! function parameter: a read by a local or assignment nothing later reads does not count.

use std::collections::HashSet;

use super::{Finding, FindingKind};
use crate::hir::body::{Root, Stmt};
use crate::hir::{DefKind, FileId, Program};
use crate::validator::liveness::{live_reads, tapscript_reads};

pub(super) fn check(program: &Program, file: FileId, findings: &mut Vec<Finding>) {
    let Some(owner) = program.files[file].contract else {
        return;
    };
    let tapscripts = program.children(owner, DefKind::Tapscript);
    let tapscripts = tapscripts.filter_map(|tapscript| program.tapscripts.get(&tapscript));
    let mut used: HashSet<&str> = tapscripts
        .flat_map(|(body, _)| tapscript_reads(program, body))
        .collect();
    for function in program.children(owner, DefKind::Function) {
        let Some((body, map)) = program.bodies.get(&function) else {
            continue;
        };
        let Root::Statements(statements) = &body.root else {
            continue;
        };
        let (live, mut dead) = live_reads(program, body, statements);
        used.extend(live);
        dead.sort_by_key(|statement| map.stmts[statement].start);
        for statement in dead {
            if let Stmt::Declare { local, .. } | Stmt::Let { local, .. } = &body.stmts[statement] {
                let kind = FindingKind::UnusedVariable {
                    name: body.locals[*local].name.clone(),
                    function: program.defs[function].name.clone(),
                };
                findings.push(Finding::new(map.stmts[&statement], kind));
            }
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
