//! Which statement each run of assembly comes from, and the messages of its `require`s.

use std::collections::HashMap;

use crate::diagnostics::{self, Span};
use crate::front::syntax::ast::{LocatedStatement, Statement};
use crate::products::artifact::SourceRange;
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

pub(crate) fn require_messages(
    statements: &[LocatedStatement],
    messages: &mut HashMap<Span, String>,
) {
    for statement in statements {
        if let Some(message) = &statement.message {
            messages.insert(statement.span, message.clone());
        }
        match &statement.statement {
            Statement::IfElse {
                then_body,
                else_body,
                ..
            } => {
                require_messages(then_body, messages);
                require_messages(else_body.as_deref().unwrap_or_default(), messages);
            }
            Statement::ForIn { body, .. }
            | Statement::ForCount { body, .. }
            | Statement::ForRange { body, .. } => require_messages(body, messages),
            _ => {}
        }
    }
}
