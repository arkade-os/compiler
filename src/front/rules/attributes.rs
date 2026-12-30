//! Whether each attribute is well formed: `@fails`, `@case`'s placement, and the lint attributes, whose levels `lint`
//! applies.

use super::ValidationError;
use crate::diagnostics::lints::LintAttribute as Kind;
use crate::diagnostics::Span;
use crate::front::syntax::ast::{Attribute, AttributeArg};

/// Why `attribute`, on a test function when `on_test`, is malformed: `@fails` anywhere else or
/// with anything but one message; an unknown attribute, no lint, or text other than one closing
/// reason, which `@allow` and `@expect` require.
pub(crate) fn error(attribute: &Attribute, on_test: bool) -> Option<(ValidationError, Span)> {
    if attribute.name == "fails" {
        let error = match attribute.args[..] {
            _ if !on_test => ValidationError::FailsPlacement,
            [AttributeArg::Text(..)] => return None,
            _ => ValidationError::FailsArguments,
        };
        return Some((error, attribute.span));
    }
    if attribute.name == "case" {
        return (!on_test).then_some((ValidationError::CasePlacement, attribute.span));
    }
    let name = attribute.name.clone();
    let Some(kind) = Kind::from_name(&name) else {
        let error = ValidationError::UnknownAttribute { name };
        return Some((error, attribute.name_span));
    };
    let (texts, lints): (Vec<_>, Vec<_>) = attribute
        .args
        .iter()
        .partition(|arg| matches!(arg, AttributeArg::Text(..)));
    let reason = match attribute.args.last() {
        Some(AttributeArg::Text(text, _)) => Some(text),
        _ => None,
    };
    if lints.is_empty() {
        let error = ValidationError::AttributeWithoutLint { name };
        return Some((error, attribute.span));
    }
    if texts.len() > usize::from(reason.is_some()) {
        let error = ValidationError::AttributeArguments { name };
        return Some((error, attribute.span));
    }
    let silences = matches!(kind, Kind::Allow | Kind::Expect);
    if silences && reason.is_none_or(|reason| reason.trim().is_empty()) {
        let error = ValidationError::AttributeWithoutReason { name };
        return Some((error, attribute.span));
    }
    None
}
