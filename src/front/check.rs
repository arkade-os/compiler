//! The checks every loaded module passes before code generation: the semantic rules, its
//! tapscript leaves and its lints.

use std::mem;

use crate::diagnostics::{Diagnostic, Suggestion};
use crate::front::lints::{self, Lints};
use crate::front::program;
use crate::front::rules;
use crate::front::syntax::ast::Contract;
use crate::front::tapscript;
use crate::front::types::legacy_ast;

/// A validated contract's warnings and its checked tapscript leaves, in declaration order.
pub(crate) struct ModuleChecks {
    pub lints: Lints,
    pub leaves: Vec<tapscript::CheckedLeaf>,
}

/// Every error is its own diagnostic, with no location prefix in its message;
/// `diagnostics::render_errors` adds `line N, column M: ` when it joins them.
pub(crate) fn check_module(
    contract: &mut Contract,
    checked: (&program::Program, program::FileId),
    require_entrypoint: bool,
    file: &str,
) -> Result<ModuleChecks, Vec<Diagnostic>> {
    legacy_ast::annotate(contract);
    let ast_issues = rules::check(checked, require_entrypoint);
    if !ast_issues.is_empty() {
        return Err(ast_issues
            .iter()
            .map(|i| {
                let suggestions = i.suggestion.iter().filter_map(|suggestion| {
                    Some(Suggestion {
                        message: format!("replace with '{}'", suggestion.replacement),
                        span: suggestion.span.or(i.span)?,
                        replacement: suggestion.replacement.clone(),
                    })
                });
                Diagnostic::error(i.file.as_deref().unwrap_or(file), i.to_string())
                    .with_code(i.kind.code())
                    .with_span(i.span)
                    .with_suggestions(suggestions.collect())
            })
            .collect());
    }
    let mut leaves = Vec::new();
    let mut leaf_errors = Vec::new();
    let mut defs = (checked.0.files[checked.1].contract)
        .map_or_else(Vec::new, |owner| tapscript::leaf::leaves(checked.0, owner))
        .into_iter();
    // An abstract contract never emits, so its leaves may tweak a key to a function it inherits,
    // which only the HIR holds.
    let (program, file_id) = checked;
    let inherited = (program.files[file_id].contract)
        .filter(|_| contract.is_abstract)
        .map(|owner| (program, owner));
    // A declaration has no leaf of its own; each contract implementing it checks the body's.
    for ts in contract.tapscripts.iter().filter(|ts| ts.has_body) {
        let checked = match tapscript::key_width_error(ts) {
            Some(error) => Err(error),
            None => tapscript::check_tapscript(contract, inherited, ts)
                .map_err(|error| (error, ts.span)),
        };
        if cfg!(debug_assertions) {
            let owner = program.files[file_id].contract.expect("a contract");
            let def = defs.next().expect("a tapscript in the HIR");
            let read = tapscript::leaf::check(program, owner, def);
            // An inherited leaf's errors spell its names as its own file does.
            match (&checked, &read, &ts.origin) {
                (Err((old, at)), Err((new, span)), Some(_)) => {
                    assert_eq!((mem::discriminant(old), at), (mem::discriminant(new), span))
                }
                _ => assert_eq!(checked, read),
            }
        }
        match checked {
            Ok(leaf) => leaves.push(leaf),
            Err((error, span)) => leaf_errors.push(
                Diagnostic::error(ts.origin.as_deref().unwrap_or(file), error.to_string())
                    .with_code("validation")
                    .with_span(span),
            ),
        }
    }
    if !leaf_errors.is_empty() {
        return Err(leaf_errors);
    }
    Ok(ModuleChecks {
        lints: lints::check(contract, checked),
        leaves,
    })
}
