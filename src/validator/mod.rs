//! Semantic validation for Arkade Language contracts.
//!
//! This module provides two validation passes:
//!
//! 1. **AST validation** (`validate_ast`) — runs after parsing, before compilation.
//!    Catches semantic errors that the PEG grammar cannot express, such as duplicate
//!    names, reserved tapscript roles, and invalid Asset ID operands.
//!
//! 2. **Output validation** (`validate_output`) — runs after compilation.
//!    Asserts structural invariants on the emitted `ContractJson`, catching compiler
//!    bugs before the output reaches callers: every spend group has at least one
//!    leaf, each leaf has non-empty `asm`, each present `arkade` script has
//!    non-empty `asm`, and no leaf `asm` carries a signature placeholder
//!    (signatures are witness-only). Tapscript-source-level operand scope checks
//!    live in `compiler::tapscript::validate_arkd_rules`.
//!
//! Each pass returns its errors as a `Vec<ValidationIssue>`; code that compiles but is likely
//! wrong is reported by [`crate::lint`] instead.

use crate::models::child_exprs;
use crate::models::{
    AssignmentTarget, Contract, ContractJson, ExprKind, Expression, KeyExpr, LocatedStatement,
    Path, Statement, TapItem, TypeName,
};
use crate::operators::{BinaryOperator, OperatorClass};
use crate::types::{build_scope_with_structs, ArkType, Scope};
use std::collections::{HashMap, HashSet};

mod assets;
mod bindings;
mod expressions;
mod functions;
mod operands;
mod output;
pub(crate) mod references;
mod shadowing;

use assets::check_asset_id_operands;
use bindings::check_binding_semantics;
use shadowing::check_shadowing;

pub(crate) use bindings::binding_types_compatible;
pub(crate) use functions::falls_through;
pub(crate) use operands::constant_domain_error;
pub(crate) use output::validate_output;

// ─── Issue types ──────────────────────────────────────────────────────────────

/// A validation error: the contract cannot be safely emitted.
#[derive(Debug, Clone)]
pub struct ValidationIssue {
    pub message: String,
    /// Byte range of the expression, statement or function that caused it.
    pub span: Option<crate::diagnostics::Span>,
    /// Diagnostic code: `validation`, or `type` for operand type mismatches.
    pub code: &'static str,
    /// A replacement that may fix it, and the span it replaces when not the issue's own.
    pub suggestion: Option<(String, Option<crate::diagnostics::Span>)>,
}

impl ValidationIssue {
    fn error(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            span: None,
            code: "validation",
            suggestion: None,
        }
    }

    fn at(mut self, span: crate::diagnostics::Span) -> Self {
        self.span = Some(span);
        self
    }

    /// With `code` from the error registry.
    fn coded(mut self, code: crate::errors::ErrorCode) -> Self {
        self.code = code.id();
        self
    }

    /// Suggesting `replacement` for `span`, or for the issue's own span once it is located.
    fn suggest(mut self, replacement: &str, span: Option<crate::diagnostics::Span>) -> Self {
        self.message
            .push_str(&format!("; did you mean '{replacement}'?"));
        self.suggestion = Some((replacement.to_string(), span));
        self
    }

    fn type_error(message: impl Into<String>) -> Self {
        Self {
            code: "type",
            ..Self::error(message)
        }
    }

    /// Marks an expression whose error is reported elsewhere; `validate_ast` drops it.
    fn reported() -> Self {
        Self {
            code: "reported",
            ..Self::error("")
        }
    }
}

/// Positions issues that a nested statement has not already positioned.
fn locate(issues: &mut [ValidationIssue], span: crate::diagnostics::Span) {
    for issue in issues {
        issue.span.get_or_insert(span);
    }
}

// ─── AST validation ───────────────────────────────────────────────────────────

/// Validate the parsed [`Contract`] AST for semantic errors before compilation.
///
/// Checks performed:
/// - Contract name is non-empty.
/// - No declared name is a keyword or type name, and no function name a builtin call.
/// - At least one Arkade Script or tapscript function is declared.
/// - Function names are unique within the contract.
/// - Tapscript names are unique within the contract.
/// - Constructor parameter names are unique.
/// - Each function's parameter names are unique within that function.
/// - Tapscript inputs do not collide with reserved names.
/// - Asset ID operands have the expected txid/gidx types.
///
/// Reads `Expression::ty`, so `types::annotate` must run first; an expression it
/// leaves `Unknown` is an error.
pub(crate) fn validate_ast(contract: &Contract, require_entrypoint: bool) -> Vec<ValidationIssue> {
    let mut issues = Vec::new();

    check_struct_definitions(contract, &mut issues);

    // ── Contract name ──────────────────────────────────────────────────────
    if require_entrypoint && contract.name.is_empty() {
        issues.push(ValidationIssue::error("contract name must not be empty"));
    }

    // ── At least one Arkade Script or tapscript function ─────────────
    let public_count = contract.functions.iter().filter(|f| !f.is_private).count();
    if require_entrypoint && public_count == 0 && contract.tapscripts.is_empty() {
        // A file with no contract has no name to locate this at.
        issues.push(ValidationIssue {
            span: (!contract.name.is_empty()).then_some(contract.span),
            ..ValidationIssue::error(
                "contract must declare at least one Arkade Script or tapscript function",
            )
        });
    }

    // ── Reserved declaration names ─────────────────────────────────────────
    // Structs, parameters, inputs and locals are checked where they are walked.
    let kind = if contract.is_library {
        "library"
    } else {
        "contract"
    };
    let constants = contract.constants.iter().filter(|c| !c.name.contains('.'));
    let functions = contract.functions.iter().filter(|f| !f.is_imported());
    let tapscripts = contract.tapscripts.iter();
    let declarations = std::iter::once((kind, &contract.name, contract.span))
        .chain(constants.map(|c| ("constant", &c.name, c.span)))
        .chain(functions.map(|f| ("function", &f.name, f.span)))
        .chain(tapscripts.map(|t| ("tapscript", &t.name, t.span)));
    for (context, name, span) in declarations {
        let first = issues.len();
        validate_source_identifier(name, context, &mut issues);
        // A builtin's name is reserved for its calls.
        if matches!(context, "function" | "tapscript")
            && crate::parser::reserved_function_signature(name).is_some()
        {
            issues.push(ValidationIssue::error(format!(
                "function name '{name}' is reserved"
            )));
        }
        locate(&mut issues[first..], span);
    }

    // ── Unique function names ──────────────────────────────────────────────
    {
        let mut seen: HashSet<&str> = HashSet::new();
        for func in contract.functions.iter().filter(|f| !f.is_imported()) {
            if !seen.insert(func.name.as_str()) {
                issues.push(
                    ValidationIssue::error(format!(
                        "duplicate function name '{}'; each function must have a unique name",
                        func.name
                    ))
                    .at(func.span),
                );
            }
        }
    }

    // ── Unique constructor parameter names ────────────────────────────────
    {
        let mut seen: HashSet<&str> = HashSet::new();
        for param in &contract.parameters {
            let first = issues.len();
            validate_source_identifier(&param.name, "constructor parameter", &mut issues);
            if !seen.insert(param.name.as_str()) {
                issues.push(ValidationIssue::error(format!(
                    "duplicate constructor parameter '{}'",
                    param.name
                )));
            }
            locate(&mut issues[first..], param.span);
        }
    }

    // ── Unique parameter names within each function ────────────────────────
    for func in contract.functions.iter().filter(|f| !f.is_imported()) {
        let first = issues.len();
        let mut seen: HashSet<&str> = HashSet::new();
        for param in &func.parameters {
            validate_source_identifier(
                &param.name,
                &format!("parameter in function '{}'", func.name),
                &mut issues,
            );
            if !seen.insert(param.name.as_str()) {
                issues.push(ValidationIssue::error(format!(
                    "duplicate parameter '{}' in function '{}'",
                    param.name, func.name
                )));
            }
        }
        locate(&mut issues[first..], func.span);
    }

    functions::validate_functions(contract, &mut issues);

    // ── Tapscript reserved-name + duplicate checks ────────────────────────
    {
        let mut seen: HashSet<&str> = HashSet::new();
        for ts in &contract.tapscripts {
            if !seen.insert(ts.name.as_str()) {
                issues.push(
                    ValidationIssue::error(format!(
                        "duplicate tapscript name '{}'; each tapscript must have a unique name",
                        ts.name
                    ))
                    .at(ts.span),
                );
            }
        }
    }

    // Reserved names (`operator`, `operatorExitDelay`) are supplied by the
    // operator, never by constructor parameters.
    for p in &contract.parameters {
        if crate::models::RESERVED_NAMES.contains(&p.name.as_str()) {
            issues.push(
                ValidationIssue::error(format!(
                    "constructor parameter '{}' collides with a reserved name",
                    p.name
                ))
                .at(p.span),
            );
        }
    }

    for ts in &contract.tapscripts {
        for p in &ts.inputs {
            let first = issues.len();
            validate_source_identifier(
                &p.name,
                &format!("input in tapscript '{}'", ts.name),
                &mut issues,
            );
            if crate::models::RESERVED_NAMES.contains(&p.name.as_str()) {
                issues.push(ValidationIssue::error(format!(
                    "tapscript '{}' input '{}' collides with a reserved name",
                    ts.name, p.name
                )));
            }
            if p.param_type.array_parts().is_some() {
                issues.push(ValidationIssue::error(format!(
                    "tapscript '{}' input '{}' has array type '{}'; array witnesses are not \
                     supported in tapscript functions",
                    ts.name, p.name, p.param_type
                )));
            }
            if p.param_type.is_builtin_struct()
                || contract
                    .structs
                    .iter()
                    .any(|definition| p.param_type.name() == Some(&definition.name))
            {
                issues.push(ValidationIssue::error(format!(
                    "tapscript '{}' input '{}' has struct type '{}'; struct witnesses are not supported in tapscript functions",
                    ts.name, p.name, p.param_type
                )));
            }
            locate(&mut issues[first..], p.span);
        }
        // Duplicate input names within a tapscript.
        let mut seen = std::collections::HashSet::new();
        for p in &ts.inputs {
            if !seen.insert(p.name.as_str()) {
                issues.push(
                    ValidationIssue::error(format!(
                        "duplicate input '{}' in tapscript '{}'",
                        p.name, ts.name
                    ))
                    .at(p.span),
                );
            }
        }
    }

    check_shadowing(contract, &mut issues);
    check_unused(contract, &mut issues);
    check_binding_semantics(contract, &mut issues);
    check_asset_id_operands(contract, &mut issues);
    for (_, attributes) in contract.attributed() {
        for attribute in attributes {
            if let Some((message, span)) = crate::lint::attributes::error(attribute) {
                issues.push(ValidationIssue::error(message).at(span));
            }
        }
    }
    // Errors leave their expressions `Unknown`, so this backstop runs only on a clean contract.
    issues.retain(|issue| issue.code != "reported");
    if issues.is_empty() {
        for function in contract.functions.iter().filter(|f| !f.is_imported()) {
            check_typed(&function.statements, &mut issues);
        }
    }

    issues
}

/// Reports each innermost expression `types::annotate` left `Unknown`; every type
/// check reads `Expression::ty`, so none of them may have passed over it.
fn check_typed(statements: &[LocatedStatement], issues: &mut Vec<ValidationIssue>) {
    fn visit(expression: &Expression, issues: &mut Vec<ValidationIssue>) {
        let children = child_exprs(expression);
        if expression.ty == ArkType::Unknown && children.iter().all(|c| c.ty != ArkType::Unknown) {
            issues.push(
                ValidationIssue::type_error(format!(
                    "cannot infer the type of '{}'",
                    expression.source_text()
                ))
                .at(expression.span),
            );
        }
        children.into_iter().for_each(|child| visit(child, issues));
    }
    for statement in statements {
        statement
            .statement
            .expressions()
            .into_iter()
            .for_each(|value| visit(value, issues));
        match &statement.statement {
            Statement::IfElse {
                then_body,
                else_body,
                ..
            } => {
                check_typed(then_body, issues);
                check_typed(else_body.as_deref().unwrap_or_default(), issues);
            }
            Statement::ForIn { body, .. }
            | Statement::ForCount { body, .. }
            | Statement::ForRange { body, .. } => check_typed(body, issues),
            _ => {}
        }
    }
}

fn check_struct_definitions(contract: &Contract, issues: &mut Vec<ValidationIssue>) {
    let mut names = HashSet::new();
    for definition in &contract.structs {
        if crate::models::is_builtin_type(&definition.name)
            || crate::models::is_builtin_struct(&definition.name)
        {
            issues.push(
                ValidationIssue::error(format!(
                    "struct '{}' collides with a built-in type",
                    definition.name
                ))
                .at(definition.span),
            );
        } else {
            let first = issues.len();
            validate_source_identifier(&definition.name, "struct", issues);
            locate(&mut issues[first..], definition.span);
        }
        if !names.insert(definition.name.as_str()) {
            issues.push(ValidationIssue::error(format!(
                "duplicate struct definition '{}'",
                definition.name
            )));
        }
        let mut fields = HashSet::new();
        for field in &definition.fields {
            let first = issues.len();
            validate_source_identifier(
                &field.name,
                &format!("struct '{}' field", definition.name),
                issues,
            );
            locate(&mut issues[first..], field.span);
            if !fields.insert(field.name.as_str()) {
                issues.push(
                    ValidationIssue::error(format!(
                        "duplicate field '{}' in struct '{}'",
                        field.name, definition.name
                    ))
                    .at(field.span),
                );
            }
        }
    }

    let definitions = contract
        .structs
        .iter()
        .map(|definition| (definition.name.as_str(), definition))
        .collect::<HashMap<_, _>>();
    let mut validated = HashSet::new();
    for definition in &contract.structs {
        validate_struct_fields(
            definition,
            &definitions,
            &mut Vec::new(),
            &mut validated,
            issues,
        );
    }
    for parameter in contract.parameters.iter().chain(
        contract
            .tapscripts
            .iter()
            .flat_map(|tapscript| &tapscript.inputs),
    ) {
        validate_declared_type(&parameter.param_type, "parameter", &definitions, issues);
    }
    for function in &contract.functions {
        let first = issues.len();
        for parameter in &function.parameters {
            validate_declared_type(&parameter.param_type, "parameter", &definitions, issues);
        }
        // Imported helpers are positioned in their defining file.
        if !function.is_imported() {
            validate_local_types(&function.statements, &function.name, &definitions, issues);
            locate(&mut issues[first..], function.span);
        }
    }
}

fn validate_local_types(
    statements: &[LocatedStatement],
    function_name: &str,
    definitions: &HashMap<&str, &crate::models::StructDefinition>,
    issues: &mut Vec<ValidationIssue>,
) {
    for statement in statements {
        let first = issues.len();
        match &statement.statement {
            Statement::Declaration { declared_type, .. }
            | Statement::LetBinding {
                declared_type: Some(declared_type),
                ..
            } => {
                if !declared_type.is_builtin_struct() {
                    validate_declared_type(
                        declared_type,
                        &format!("local declaration in function '{function_name}'"),
                        definitions,
                        issues,
                    );
                }
            }
            Statement::IfElse {
                then_body,
                else_body,
                ..
            } => {
                validate_local_types(then_body, function_name, definitions, issues);
                if let Some(else_body) = else_body {
                    validate_local_types(else_body, function_name, definitions, issues);
                }
            }
            Statement::ForIn { body, .. }
            | Statement::ForCount { body, .. }
            | Statement::ForRange { body, .. } => {
                validate_local_types(body, function_name, definitions, issues);
            }
            _ => {}
        }
        locate(&mut issues[first..], statement.span);
    }
}

fn validate_struct_fields<'a>(
    definition: &'a crate::models::StructDefinition,
    definitions: &HashMap<&'a str, &'a crate::models::StructDefinition>,
    stack: &mut Vec<&'a str>,
    validated: &mut HashSet<&'a str>,
    issues: &mut Vec<ValidationIssue>,
) {
    if stack.contains(&definition.name.as_str()) {
        let mut cycle = stack.join(" -> ");
        if !cycle.is_empty() {
            cycle.push_str(" -> ");
        }
        cycle.push_str(&definition.name);
        issues.push(
            ValidationIssue::error(format!("recursive struct layout: {cycle}")).at(definition.span),
        );
        return;
    }
    if !validated.insert(definition.name.as_str()) {
        return;
    }
    stack.push(&definition.name);
    for field in &definition.fields {
        let base = field.param_type.base_name();
        // A built-in name keeps its built-in layout even where a struct reuses it.
        if crate::models::is_builtin_type(base) || crate::models::is_builtin_struct(base) {
            continue;
        }
        validate_declared_type(
            &field.param_type,
            &format!("field '{}.{}'", definition.name, field.name),
            definitions,
            issues,
        );
        if let Some(nested) = definitions.get(base) {
            validate_struct_fields(nested, definitions, stack, validated, issues);
        }
    }
    stack.pop();
}

fn validate_declared_type(
    declared_type: &crate::models::TypeName,
    context: &str,
    definitions: &HashMap<&str, &crate::models::StructDefinition>,
    issues: &mut Vec<ValidationIssue>,
) {
    let base = declared_type.base_name();
    if !crate::models::is_builtin_type(base)
        && !crate::models::is_builtin_struct(base)
        && !definitions.contains_key(base)
    {
        issues.push(ValidationIssue::error(format!(
            "{context} uses unknown type '{base}'"
        )));
    }
}

fn validate_source_identifier(name: &str, context: &str, issues: &mut Vec<ValidationIssue>) {
    if crate::models::RESERVED_PLACEHOLDERS.contains(&name) {
        issues.push(ValidationIssue::error(format!(
            "{context} '{name}' uses a compiler-reserved placeholder name"
        )));
    }
    const RESERVED: &[&str] = &[
        "int",
        "bool",
        "bytes",
        "bytes20",
        "bytes32",
        "pubkey",
        "signature",
        "contract",
        "library",
        "function",
        "struct",
        "require",
        "if",
        "else",
        "for",
        "in",
        "return",
        "const",
        "let",
        "import",
        "pragma",
        "true",
        "false",
        "tapscript",
        "private",
        "static",
        "new",
        "tx",
        "this",
    ];
    if RESERVED.contains(&name) {
        issues.push(ValidationIssue::error(format!(
            "{context} '{name}' uses a reserved keyword or type name"
        )));
    }
}

/// Reject parameters and tapscript inputs that are never read: an unread witness
/// element is unchecked, so anyone relaying the spend could replace it. A read by a
/// local or assignment nothing later reads does not count, since the script drops the
/// value. An unread constructor parameter or local is itself only a lint, since neither
/// can be malleated.
fn check_unused(contract: &Contract, issues: &mut Vec<ValidationIssue>) {
    for tapscript in &contract.tapscripts {
        let used = tapscript_reads(tapscript);
        for input in tapscript
            .inputs
            .iter()
            .filter(|i| !used.contains(i.name.as_str()))
        {
            issues.push(
                ValidationIssue::error(format!(
                    "input '{}' in tapscript '{}' is never used",
                    input.name, tapscript.name
                ))
                .at(input.span),
            );
        }
    }
    for function in contract.functions.iter().filter(|f| !f.is_imported()) {
        let (used, _) = references::live_reads(&function.statements);
        for parameter in function
            .parameters
            .iter()
            .filter(|p| !used.contains(p.name.as_str()))
        {
            issues.push(
                ValidationIssue::error(format!(
                    "parameter '{}' of function '{}' is never used",
                    parameter.name, function.name
                ))
                .at(parameter.span),
            );
        }
    }
}

/// The bindings a tapscript's items read: `guardians` for `guardians[0]`, `policy` for
/// `policy.owner`.
pub(crate) fn tapscript_reads(tapscript: &crate::models::NamedTapscript) -> HashSet<&str> {
    let mut used = HashSet::new();
    for item in &tapscript.items {
        match item {
            TapItem::Hash { preimage, hash, .. } => {
                used.extend(
                    std::iter::once(preimage)
                        .chain(hash.path())
                        .map(|p| &*p.root),
                );
            }
            TapItem::Older { value, .. } | TapItem::After { value, .. } => {
                used.extend(value.path().map(|p| &*p.root));
            }
            TapItem::Sig { keys, sigs, .. } => {
                used.extend(keys.iter().filter_map(|key| match key {
                    KeyExpr::Ident(path) => Some(&*path.root),
                    KeyExpr::Literal(_) => None,
                    KeyExpr::Tweak { base, .. } => Some(base.as_str()),
                }));
                used.extend(sigs.iter().map(|p| &*p.root));
            }
        }
    }
    used
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AbiFunctionGroup, AbiLeaf, Contract, Function, Parameter, WitnessElement};

    #[test]
    fn output_validation_checks_constructor_placeholders() {
        let output = crate::compile("contract C(int unused, int[2] values, int limit) { function spend() { require(values[0] > limit); } }").unwrap();
        assert_eq!(
            output.functions[0].arkade.as_ref().unwrap().asm,
            ["<values.0>", "<limit>", "OP_GREATERTHAN"]
        );
        for (placeholders, valid) in [
            (["<values.0>", "<limit>"], true),
            (["<limit>", "<limit>"], false),
            (["<unknown>", "<limit>"], false),
        ] {
            let mut output = output.clone();
            let asm = &mut output.functions[0].arkade.as_mut().unwrap().asm;
            asm.splice(..2, placeholders.into_iter().map(String::from));
            assert_eq!(
                validate_output(&output).is_empty(),
                valid,
                "{placeholders:?}"
            );
        }
    }

    fn parse_and_validate(source: &str) -> Vec<ValidationIssue> {
        validate(&crate::parser::parse(source).expect("contract should parse"))
    }

    fn validate(contract: &Contract) -> Vec<ValidationIssue> {
        let mut contract = contract.clone();
        crate::types::annotate(&mut contract);
        validate_ast(&contract, true)
    }

    #[test]
    fn rejects_undefined_bindings_in_array_indices_once() {
        for statement in [
            "require(values[missing] == 1);",
            "require(values[missing + 1] == 1);",
            "values[missing] = 1;",
            "values[missing + 1] = 1;",
        ] {
            let issues = parse_and_validate(&format!(
                "contract C() {{ function spend(int[3] values) {{ {statement} require(true); }} }}"
            ));
            assert_eq!(
                issues
                    .iter()
                    .filter(|issue| issue.message.contains("'missing'"))
                    .count(),
                1,
                "{statement}: {issues:?}"
            );
            assert!(!issues.is_empty(), "{issues:?}");
        }
    }

    #[test]
    fn validates_dynamic_array_assignment_target() {
        let issues = parse_and_validate(
            r#"
contract Demo() {
    function spend(int offset) {
        int[3] values = [1, 2, 3];
        values[offset + 1] = 4;
        require(values[0] == 1);
    }
}
"#,
        );
        assert!(issues.is_empty(), "{issues:?}");
    }

    #[test]
    fn rejects_invalid_array_assignment_targets_once() {
        for (target, expected) in [
            ("value[0]", "binding 'value' is not an array"),
            ("missing[0]", "array 'missing' is undefined"),
            ("values[flag]", "array index has type 'bool'"),
            ("values[missing]", "binding 'missing' is undefined"),
            ("values[3]", "array index '3' is out of range"),
            ("values[-1]", "array index '-1' is out of range"),
        ] {
            let source = format!(
                r#"
contract Demo() {{
    function spend(bool flag) {{
        int value = 1;
        int[3] values = [1, 2, 3];
        {target} = 4;
        require(true);
    }}
}}
"#
            );
            let issues = parse_and_validate(&source);
            assert_eq!(
                issues
                    .iter()
                    .filter(|issue| issue.message.contains(expected))
                    .count(),
                1,
                "{issues:?}"
            );
        }
    }

    #[test]
    fn rejects_array_assignment_with_wrong_element_type() {
        let issues = parse_and_validate(
            r#"
contract Demo() {
    function spend() {
        int[2] values = [1, 2];
        values[0] = true;
        require(true);
    }
}
"#,
        );
        assert!(issues.iter().any(|issue| issue
            .message
            .contains("assignment to an element of 'values' changes its type")));
    }

    #[test]
    fn builtin_array_literals_report_each_fault_once() {
        for (call, expected) in [
            (
                "checkMultisig([1], [sig])",
                "checkMultisig '1' has type 'int', expected 'bytes'",
            ),
            (
                "checkMultisig([key], [1])",
                "checkMultisig '1' has type 'int', expected 'signature'",
            ),
            (
                "checkMultisig([key, 1], [sig, sig])",
                "checkMultisig '1' has type 'int', expected 'bytes'",
            ),
            (
                "checkMultisig([key], [sig, sig])",
                "checkMultisig operand has 2 elements, expected 1",
            ),
            (
                "checkMultisig([key], [signature(substr(1, 0, 64))])",
                "substr operand has type 'int', expected 'bytes'",
            ),
            ("checkMultisig([key], [missing])", "'missing' is undefined"),
        ] {
            let source = format!("contract C(pubkey key) {{ function spend(signature sig) {{ require(checkSig(sig, key)); require({call}); }} }}");
            let issues = parse_and_validate(&source);
            assert_eq!(issues.len(), 1, "{call}: {issues:?}");
            assert!(issues[0].message.contains(expected), "{call}: {issues:?}");
        }
    }

    fn located(statement: Statement) -> LocatedStatement {
        LocatedStatement {
            message: None,
            names: Vec::new(),
            branches: Vec::new(),
            span: crate::diagnostics::Span { start: 0, end: 0 },
            statement,
            attributes: Vec::new(),
        }
    }

    fn make_contract(name: &str) -> Contract {
        Contract {
            span: Default::default(),
            name: name.to_string(),
            is_library: false,
            declaration: Default::default(),
            attributes: vec![],
            structs: vec![],
            parameters: vec![Parameter {
                span: Default::default(),
                name: "owner".to_string(),
                param_type: "pubkey".into(),
            }],
            functions: vec![Function {
                declaration: Default::default(),
                name: "spend".to_string(),
                span: crate::diagnostics::Span { start: 0, end: 0 },
                parameters: vec![
                    Parameter {
                        span: Default::default(),
                        name: "ownerSig".to_string(),
                        param_type: "signature".into(),
                    },
                    Parameter {
                        span: Default::default(),
                        name: "flag".to_string(),
                        param_type: "bool".into(),
                    },
                ],
                statements: vec![located(Statement::Require(
                    ExprKind::Builtin {
                        builtin: crate::builtins::find("checkSig").unwrap(),
                        args: vec![
                            ExprKind::Name(crate::models::Path::from_key("ownerSig")).into(),
                            ExprKind::Name(crate::models::Path::from_key("owner")).into(),
                        ],
                    }
                    .into(),
                ))],
                is_private: false,
                is_static: false,
                is_exported: false,
                return_type: None,
                attributes: vec![],
            }],
            tapscripts: Vec::new(),
            imports: vec![],
            constants: vec![],
        }
    }

    #[test]
    fn valid_contract_has_no_issues() {
        let mut contract = make_contract("Simple");
        // `flag` is only read by the branch tests.
        contract.functions[0].parameters.pop();
        let issues = validate(&contract);
        assert!(issues.is_empty());
    }

    #[test]
    fn require_only_in_one_branch_is_error() {
        // An if with a require in the then-branch but no else leaves the
        // "condition false" path with no require() → a trivially-passing spend.
        let mut contract = make_contract("BarePath");
        contract.functions[0].statements = vec![located(Statement::IfElse {
            condition: ExprKind::Name(crate::models::Path::from_key("flag")).into(),
            then_body: vec![located(Statement::Require(
                ExprKind::Builtin {
                    builtin: crate::builtins::find("checkSig").unwrap(),
                    args: vec![
                        ExprKind::Name(crate::models::Path::from_key("ownerSig")).into(),
                        ExprKind::Name(crate::models::Path::from_key("owner")).into(),
                    ],
                }
                .into(),
            ))],
            else_body: None,
        })];
        let issues = validate(&contract);
        assert!(!issues.is_empty());
        assert!(issues
            .iter()
            .any(|i| i.message.contains("spend path with no require()")));
    }

    #[test]
    fn require_in_both_branches_is_ok() {
        let mut contract = make_contract("BothPaths");
        let req = || {
            located(Statement::Require(
                ExprKind::Builtin {
                    builtin: crate::builtins::find("checkSig").unwrap(),
                    args: vec![
                        ExprKind::Name(crate::models::Path::from_key("ownerSig")).into(),
                        ExprKind::Name(crate::models::Path::from_key("owner")).into(),
                    ],
                }
                .into(),
            ))
        };
        contract.functions[0].statements = vec![located(Statement::IfElse {
            condition: ExprKind::Name(crate::models::Path::from_key("flag")).into(),
            then_body: vec![req()],
            else_body: Some(vec![req()]),
        })];
        assert!(validate(&contract).is_empty());
    }

    #[test]
    fn empty_contract_name_is_error() {
        let contract = make_contract("");
        let issues = validate(&contract);
        assert!(!issues.is_empty());
        assert!(issues.iter().any(|i| i.message.contains("name")));
    }

    #[test]
    fn no_functions_is_error() {
        let mut contract = make_contract("Empty");
        contract.functions.clear();
        let issues = validate(&contract);
        assert!(!issues.is_empty());
        assert!(issues
            .iter()
            .any(|i| i.message.contains("at least one Arkade Script")));
    }

    #[test]
    fn only_private_functions_is_error() {
        let mut contract = make_contract("AllInternal");
        contract.functions[0].is_private = true;
        let issues = validate(&contract);
        assert!(!issues.is_empty());
    }

    #[test]
    fn duplicate_function_name_is_error() {
        let mut contract = make_contract("Dup");
        contract.functions.push(contract.functions[0].clone());
        let issues = validate(&contract);
        assert!(!issues.is_empty());
        assert!(issues.iter().any(|i| i.message.contains("spend")));
    }

    #[test]
    fn duplicate_constructor_param_is_error() {
        let mut contract = make_contract("Dup");
        contract.parameters.push(contract.parameters[0].clone());
        let issues = validate(&contract);
        assert!(!issues.is_empty());
    }

    fn make_output(name: &str) -> ContractJson {
        let witness = vec![WitnessElement {
            name: "sig".to_string(),
            elem_type: "signature".to_string(),
            encoding: "schnorr-64".to_string(),
            injected: false,
        }];
        ContractJson {
            format_version: crate::models::ARTIFACT_FORMAT_VERSION,
            name: name.to_string(),
            structs: vec![],
            parameters: vec![],
            functions: vec![AbiFunctionGroup {
                name: "spend".to_string(),
                arkade: None,
                leaves: vec![AbiLeaf {
                    name: "spend".to_string(),
                    witness,
                    asm: vec!["OP_CHECKSIG".to_string()],
                }],
            }],
            contracts: Default::default(),
            code_hash: None,
            source: None,
            compiler: None,
            updated_at: None,
            fingerprint: None,
            warnings: vec![],
        }
    }

    #[test]
    fn examples_are_fully_typed_and_values_without_a_type_are_rejected() {
        fn ark_files(directory: &std::path::Path, paths: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    ark_files(&path, paths);
                } else if path.extension().is_some_and(|e| e == "ark") {
                    paths.push(path);
                }
            }
        }
        let mut paths = Vec::new();
        ark_files(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples"),
            &mut paths,
        );
        assert!(!paths.is_empty());
        for path in paths {
            let analysis = crate::analyze_file(&path);
            // The published tokenized vault names its other roles with `new Tokenized`.
            if path.ends_with("vaults/tokenized/tokenized.ark") {
                let messages: Vec<_> = analysis
                    .diagnostics()
                    .into_iter()
                    .map(|d| d.message)
                    .collect();
                assert!(
                    messages
                        .iter()
                        .any(|m| m.contains("cannot instantiate itself")),
                    "{}: {messages:?}",
                    path.display()
                );
                continue;
            }
            let contract = analysis
                .contract()
                .unwrap_or_else(|| panic!("{} does not compile", path.display()));
            let mut issues = Vec::new();
            for function in contract.functions.iter().filter(|f| !f.is_imported()) {
                check_typed(&function.statements, &mut issues);
            }
            assert!(issues.is_empty(), "{}: {issues:?}", path.display());
        }

        let group = "let g = tx.assetGroups.lookup(aid);";
        for (statement, message) in [
            (
                format!("{group} require(sha256(pk) == g.inputs[0]);"),
                "not defined between 'bytes32' and 'AssetGroupInput'",
            ),
            (
                format!("{group} S s = {{ a: 1 }}; s = g.outputs[0];"),
                "changes its type from 'S' to 'AssetGroupOutput'",
            ),
            (
                "require({ a: 1 } == { a: 2 });".to_string(),
                "struct literals may only initialize typed struct declarations",
            ),
            (
                "require(check(pk));".to_string(),
                "function 'check' does not return a value",
            ),
        ] {
            let source = format!(
                "struct S {{ int a; }} contract C(pubkey pk, AssetId aid) {{ \
                 private function check(pubkey k) {{ require(k == pk); }} \
                 function spend(signature sig) {{ {statement} require(checkSig(sig, pk)); }} }}"
            );
            let error = crate::compile(&source).expect_err(&statement).to_string();
            assert!(error.contains(message), "{statement}: {error}");
        }
    }

    #[test]
    fn valid_output_has_no_errors() {
        let output = make_output("Simple");
        let issues = validate_output(&output);
        assert!(issues.is_empty());
    }

    #[test]
    fn empty_asm_is_output_error() {
        let mut output = make_output("Bad");
        output.functions[0].leaves[0].asm.clear();
        let issues = validate_output(&output);
        assert!(!issues.is_empty());
        assert!(issues.iter().any(|i| i.message.contains("empty asm")));
    }

    #[test]
    fn signature_placeholder_in_leaf_asm_is_output_error() {
        // The sig-leak self-check must fire regardless of placeholder casing:
        // <operatorSig>, <ownersig>, and <sig> are all signature placeholders.
        for leaked in ["<operatorSig>", "<ownersig>", "<sig>"] {
            let mut output = make_output("Leak");
            output.functions[0].leaves[0].asm = vec![leaked.to_string()];
            let issues = validate_output(&output);
            assert!(
                !issues.is_empty(),
                "leaked placeholder {leaked} must be an output error"
            );
            assert!(
                issues
                    .iter()
                    .any(|i| i.message.contains("signature in asm")),
                "expected sig-leak message for {leaked}"
            );
        }
    }
}
