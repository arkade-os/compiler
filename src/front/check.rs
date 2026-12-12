//! The checks every loaded module passes before code generation: the semantic rules, its
//! tapscript leaves and its lints.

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
    let leaves = leaves(checked)?;
    if cfg!(debug_assertions) {
        compare_leaves(contract, checked, &leaves);
    }
    Ok(ModuleChecks {
        lints: lints::check(checked, &leaves),
        leaves,
    })
}

/// The leaves of `file`'s contract, or the first error of each tapscript that has none.
fn leaves(
    (program, file): (&program::Program, program::FileId),
) -> Result<Vec<tapscript::CheckedLeaf>, Vec<Diagnostic>> {
    let Some(contract) = program.files[file].contract else {
        return Ok(Vec::new());
    };
    let (mut leaves, mut errors) = (Vec::new(), Vec::new());
    for def in tapscript::leaf::leaves(program, contract) {
        match tapscript::leaf::check(program, contract, def) {
            Ok(leaf) => leaves.push(leaf),
            Err((error, span)) => {
                let file = &program.files[program.defs[def].file].path;
                let error = Diagnostic::error(file, error.to_string());
                errors.push(error.with_code("validation").with_span(span));
            }
        }
    }
    match errors.is_empty() {
        true => Ok(leaves),
        false => Err(errors),
    }
}

/// Asserts that the AST gives `contract` the same `leaves`, which the HIR gave.
fn compare_leaves(
    contract: &Contract,
    (program, file): (&program::Program, program::FileId),
    leaves: &[tapscript::CheckedLeaf],
) {
    let inherited = (program.files[file].contract)
        .filter(|_| contract.is_abstract)
        .map(|owner| (program, owner));
    let tapscripts = contract.tapscripts.iter().filter(|ts| ts.has_body);
    let expected = tapscripts
        .zip(leaves)
        .map(|(ts, leaf)| match tapscript::key_width_error(ts) {
            Some((error, _)) => Err(error),
            None => tapscript::check_tapscript(contract, inherited, ts, leaf.tapscript),
        });
    let expected: Result<Vec<_>, _> = expected.collect();
    assert_eq!(expected.as_deref(), Ok(leaves));
}
