//! Which statement each run of assembly comes from, and the messages of its `require`s.

use std::collections::HashMap;

use crate::back::stack_machine::assembly::SourceRun;
use crate::diagnostics::{self, Span};
use crate::front::program::body::Stmt;
use crate::front::program::{DefId, FileId, Program};
use crate::products::artifact::{SourceRange, TestSourceRange};
use crate::vm::assembly::SpannedOp;

/// Runs of `ops` from one statement, located in `source`.
pub(crate) fn source_map(
    ops: &[SpannedOp],
    lines: &diagnostics::Lines,
    messages: &HashMap<Span, String>,
) -> Vec<SourceRange> {
    let mut ranges: Vec<(Span, SourceRange)> = Vec::new();
    for (index, (_, span)) in ops.iter().enumerate() {
        let Some(span) = *span else {
            continue;
        };
        if let Some((last, range)) = ranges.last_mut() {
            if *last == span && range.asm[1] == index {
                range.asm[1] += 1;
                continue;
            }
        }
        let position = |offset| lines.position(offset).map(<[usize; 2]>::from);
        let (Some(start), Some(end)) = (position(span.start), position(span.end)) else {
            continue;
        };
        let message = messages.get(&span).cloned();
        let range = SourceRange {
            asm: [index, index + 1],
            start,
            end,
            message,
        };
        ranges.push((span, range));
    }
    ranges.into_iter().map(|(_, range)| range).collect()
}

/// Each of a test's `runs` located in its file, which `files` gives by its path in the artifact's
/// `source` and its lines, with the message of its statement's `require` in `messages`.
pub(crate) fn test_source_map(
    runs: &[SourceRun],
    files: &HashMap<FileId, (String, diagnostics::Lines)>,
    messages: &HashMap<(FileId, Span), String>,
) -> Vec<TestSourceRange> {
    let range = |&(asm, (file, span)): &SourceRun| {
        let (path, lines) = files.get(&file)?;
        let position = |offset| lines.position(offset).map(<[usize; 2]>::from);
        Some(TestSourceRange {
            asm,
            file: path.clone(),
            start: position(span.start)?,
            end: position(span.end)?,
            message: messages.get(&(file, span)).cloned(),
        })
    };
    runs.iter().filter_map(range).collect()
}

/// The message of each `require` of `function` that has one, by the statement's span.
pub(crate) fn require_messages(
    program: &Program,
    function: DefId,
) -> impl Iterator<Item = (Span, String)> + '_ {
    let (body, map) = &program.bodies[&function];
    body.stmts.iter().filter_map(|(id, stmt)| match stmt {
        Stmt::Require { message, .. } => Some((map.stmts[&id], message.clone()?)),
        _ => None,
    })
}
