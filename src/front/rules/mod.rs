//! Semantic validation. [`validate`] reads a file's HIR and reports the errors the grammar cannot
//! express; [`validate_output`] self-checks the emitted `ContractJson`. Code that
//! compiles but is likely wrong is a [`crate::front::lints`] warning instead.

use std::fmt;

use crate::diagnostics::Span;
use crate::front::program;
use crate::front::syntax::ast::{group_io_source, RESERVED_PLACEHOLDERS};
use crate::language::types::ArkType;

mod assets;
mod attributes;
pub(crate) mod body;
mod declarations;
pub(crate) mod error;
mod functions;
pub(crate) mod liveness;
mod operands;
mod output;
mod shadowing;

use error::Declared;
pub(crate) use error::ValidationError;

pub(crate) use output::validate_output;

#[derive(Debug, Clone)]
pub struct ValidationIssue {
    pub kind: ValidationError,
    /// Byte range of the expression, statement or function that caused it.
    pub span: Option<Span>,
    pub suggestion: Option<IssueSuggestion>,
    /// The file `span` is in; `None` for the file being checked.
    pub(crate) file: Option<String>,
}

#[derive(Debug, Clone)]
pub struct IssueSuggestion {
    pub replacement: String,
    /// The span it replaces, when not the issue's own.
    pub span: Option<Span>,
}

impl ValidationIssue {
    /// Suggesting `replacement` for `span`, or for the issue's own span once it is located.
    fn suggest(mut self, replacement: &str, span: Option<Span>) -> Self {
        self.suggestion = Some(IssueSuggestion {
            replacement: replacement.to_string(),
            span,
        });
        self
    }
}

impl From<ValidationError> for ValidationIssue {
    fn from(kind: ValidationError) -> Self {
        Self {
            kind,
            span: None,
            suggestion: None,
            file: None,
        }
    }
}

impl fmt::Display for ValidationIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(f)?;
        match &self.suggestion {
            Some(suggestion) => write!(f, "; did you mean '{}'?", suggestion.replacement),
            None => Ok(()),
        }
    }
}

/// Positions issues that a nested statement has not already positioned.
fn locate(issues: &mut [ValidationIssue], span: Span) {
    for issue in issues {
        issue.span.get_or_insert(span);
    }
}

/// The errors in `file`.
pub(crate) fn validate(
    (program, file): (&program::Program, program::FileId),
    require_entrypoint: bool,
) -> Vec<ValidationIssue> {
    let mut issues = Vec::new();
    let declarations = declarations::Declarations::new(program, file);
    declarations.structs(&mut issues);
    declarations.entrypoint(require_entrypoint, &mut issues);
    declarations.names(&mut issues);

    functions::check(program, file, &mut issues);
    declarations.tapscript_names(&mut issues);

    shadowing::check(program, file, &mut issues);
    check_unused(program, file, &mut issues);
    body::check(program, file, &mut issues);
    assets::check(program, file, &mut issues);
    for (_, attributes) in &program.files[file].attributes {
        for attribute in attributes {
            if let Some((error, span)) = attributes::error(attribute) {
                issues.push(error.at(span));
            }
        }
    }
    // Errors leave their expressions `Unknown`, so this backstop runs only on a clean contract.
    issues.retain(|issue| issue.kind != ValidationError::Reported);
    if issues.is_empty() {
        for (checker, statements) in body::checkers(program, file) {
            checker.typed(statements, &mut issues);
        }
    }

    issues
}

impl body::Checker<'_> {
    /// Reports each innermost expression typing left `Unknown`; every type check reads the
    /// types, so none of them may have passed over it.
    fn typed(&self, statements: &[program::body::StmtId], issues: &mut Vec<ValidationIssue>) {
        fn visit(
            checker: &body::Checker,
            expr: program::body::ExprId,
            issues: &mut Vec<ValidationIssue>,
        ) {
            let children = checker.node(expr).children();
            // `g.inputs` is no value; typing types the `.length` or element read of it.
            let io = |expr| match checker.node(expr) {
                program::body::Expr::FieldAccess { value, field } => {
                    checker.ty(*value) == ArkType::AssetGroup && group_io_source(field).is_some()
                }
                _ => false,
            };
            let known = |expr| checker.ty(expr) != ArkType::Unknown || io(expr);
            if !known(expr) && children.iter().all(|&child| known(child)) {
                let text = checker.text(expr);
                issues.push(ValidationError::CannotInferType { text }.at(checker.span(expr)));
            }
            children
                .into_iter()
                .for_each(|child| visit(checker, child, issues));
        }
        for &statement in statements {
            for expr in self.body.statement_exprs(statement) {
                visit(self, expr, issues);
            }
            for block in self.body.blocks(statement) {
                self.typed(block, issues);
            }
        }
    }
}

fn validate_source_identifier(name: &str, context: Declared, issues: &mut Vec<ValidationIssue>) {
    if RESERVED_PLACEHOLDERS.contains(&name) {
        let (context, name) = (context.clone(), name.to_string());
        issues.push(ValidationError::PlaceholderName { context, name }.into());
    }
    if is_reserved_word(name) {
        let name = name.to_string();
        issues.push(ValidationError::ReservedName { context, name }.into());
    }
}

/// Whether `name` is a keyword or a builtin type name, reserved as a source identifier.
pub(crate) fn is_reserved_word(name: &str) -> bool {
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
        "abstract",
        "is",
        "override",
        "super",
        "virtual",
        "new",
        "tx",
        "this",
    ];
    RESERVED.contains(&name)
}

/// Reject parameters and tapscript inputs that are never read: an unread witness
/// element is unchecked, so anyone relaying the spend could replace it. A read by a
/// local or assignment nothing later reads does not count, since the script drops the
/// value. An unread constructor parameter or local is itself only a lint, since neither
/// can be malleated.
fn check_unused(
    program: &program::Program,
    file: program::FileId,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(owner) = program.files[file].contract else {
        return;
    };
    // A declaration has no body to read its inputs.
    let has_body = |def: &program::DefId| !program.bodiless.contains(def);
    for tapscript in program
        .children(owner, program::DefKind::Tapscript)
        .filter(has_body)
    {
        let Some((body, map)) = program.tapscripts.get(&tapscript) else {
            continue;
        };
        let used = liveness::tapscript_reads(program, body);
        for &input in &body.inputs {
            let name = &body.locals[input].name;
            if !used.contains(name.as_str()) {
                let error = ValidationError::UnusedTapscriptInput {
                    input: name.clone(),
                    tapscript: program.defs[tapscript].name.clone(),
                };
                issues.push(error.at(map.locals[&input]));
            }
        }
    }
    let checkers = body::checkers(program, file).into_iter();
    for (checker, statements) in checkers.filter(|(checker, _)| has_body(&checker.function)) {
        let (used, _) = liveness::live_reads(program, checker.body, statements);
        for &parameter in &checker.body.params {
            let name = &checker.body.locals[parameter].name;
            if !used.contains(name.as_str()) {
                let error = ValidationError::UnusedParameter {
                    parameter: name.clone(),
                    function: checker.function_name(),
                };
                issues.push(error.at(checker.map.locals[&parameter]));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::diagnostics::Span;
    use crate::front::syntax::ast;
    use crate::front::syntax::ast::ExprKind;
    use crate::front::syntax::ast::{Contract, Function, Parameter};
    use crate::front::syntax::ast::{LocatedStatement, Statement};
    use crate::front::syntax::parser;
    use crate::language::builtins;
    use crate::products::artifact::ContractJson;
    use crate::products::artifact::ARTIFACT_FORMAT_VERSION;
    use crate::products::artifact::{AbiFunctionGroup, AbiLeaf, WitnessElement};

    #[test]
    fn output_validation_checks_constructor_placeholders() {
        let output = crate::compile("contract C(int unused, int[2] values, int limit) { function spend() { require(values[0] > limit); } }").unwrap();
        assert_eq!(
            output.functions[0].arkade.as_ref().unwrap().asm,
            ["<values.0>", "<limit>", "OP_GREATERTHAN"]
        );
        for (placeholders, valid) in [
            (["<values.0>", "<limit>"], true),
            (["<limit>", "<limit>"], true),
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
        validate(&parser::parse(source).expect("contract should parse"))
    }

    fn validate(contract: &Contract) -> Vec<ValidationIssue> {
        let mut program = program::Program::default();
        let file = program.add(&program::SourceFile {
            path: "main.ark".to_string(),
            ast: contract.clone(),
            imports: Vec::new(),
        });
        super::validate((&program, file), true)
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
            let missing = ValidationError::UndefinedName {
                label: "binding",
                name: "missing".into(),
            };
            assert_eq!(
                issues.iter().filter(|issue| issue.kind == missing).count(),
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
        let out_of_range = |value: &str| ValidationError::IndexOutOfRange {
            value: value.into(),
            array: "values[3]".into(),
        };
        for (target, expected) in [
            (
                "value[0]",
                ValidationError::NotAnArray {
                    binding: "value".into(),
                },
            ),
            (
                "missing[0]",
                ValidationError::UndefinedArray {
                    array: "missing".into(),
                },
            ),
            (
                "values[flag]",
                ValidationError::IndexType {
                    actual: "bool".into(),
                },
            ),
            (
                "values[missing]",
                ValidationError::UndefinedName {
                    label: "binding",
                    name: "missing".into(),
                },
            ),
            ("values[3]", out_of_range("3")),
            ("values[-1]", out_of_range("-1")),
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
                issues.iter().filter(|issue| issue.kind == expected).count(),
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
        assert!(issues.iter().any(|issue| matches!(
            &issue.kind,
            ValidationError::ElementAssignmentType { array, .. } if array.key() == "values"
        )));
    }

    #[test]
    fn builtin_array_literals_report_each_fault_once() {
        let element = |expected: &str| ValidationError::BuiltinElementType {
            builtin: "checkMultisig",
            value: "1".into(),
            actual: "int".into(),
            expected: expected.into(),
        };
        for (call, expected) in [
            ("checkMultisig([1], [sig])", element("bytes")),
            ("checkMultisig([key], [1])", element("signature")),
            ("checkMultisig([key, 1], [sig, sig])", element("bytes")),
            (
                "checkMultisig([key], [sig, sig])",
                ValidationError::BuiltinElementCount {
                    builtin: "checkMultisig",
                    got: 2,
                    expected: 1,
                },
            ),
            (
                "checkMultisig([key], [signature(substr(1, 0, 64))])",
                ValidationError::BuiltinOperandType {
                    builtin: "substr",
                    actual: "int".into(),
                    expected: "bytes".into(),
                },
            ),
            (
                "checkMultisig([key], [missing])",
                ValidationError::UndefinedName {
                    label: "binding",
                    name: "missing".into(),
                },
            ),
        ] {
            let source = format!("contract C(pubkey key) {{ function spend(signature sig) {{ require(checkSig(sig, key)); require({call}); }} }}");
            let issues = parse_and_validate(&source);
            assert_eq!(issues.len(), 1, "{call}: {issues:?}");
            assert_eq!(issues[0].kind, expected, "{call}");
        }
    }

    fn located(statement: Statement) -> LocatedStatement {
        LocatedStatement {
            message: None,
            names: Vec::new(),
            branches: Vec::new(),
            span: Span { start: 0, end: 0 },
            statement,
            attributes: Vec::new(),
        }
    }

    fn make_contract(name: &str) -> Contract {
        Contract {
            span: Default::default(),
            name: name.to_string(),
            is_library: false,
            is_abstract: false,
            bases: vec![],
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
                span: Span { start: 0, end: 0 },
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
                        builtin: builtins::find("checkSig").unwrap(),
                        args: vec![
                            ExprKind::Name(ast::Path::from_key("ownerSig")).into(),
                            ExprKind::Name(ast::Path::from_key("owner")).into(),
                        ],
                    }
                    .into(),
                ))],
                is_private: false,
                is_static: false,
                is_exported: false,
                return_type: None,
                attributes: vec![],
                has_body: true,
                is_override: false,
                override_list: Vec::new(),
                is_virtual: false,
                origin: None,
            }],
            tapscripts: Vec::new(),
            imports: vec![],
            constants: vec![],
        }
    }

    #[test]
    fn valid_contract_has_no_issues() {
        let mut contract = make_contract("Simple");
        // This body never reads the `flag` parameter, so drop it to avoid an unused-input error.
        contract.functions[0].parameters.pop();
        let issues = validate(&contract);
        assert!(issues.is_empty());
    }

    #[test]
    fn require_only_in_one_branch_is_error() {
        // Without an else, the false path has no require() and the spend trivially passes.
        let mut contract = make_contract("BarePath");
        contract.functions[0].statements = vec![located(Statement::IfElse {
            condition: ExprKind::Name(ast::Path::from_key("flag")).into(),
            then_body: vec![located(Statement::Require(
                ExprKind::Builtin {
                    builtin: builtins::find("checkSig").unwrap(),
                    args: vec![
                        ExprKind::Name(ast::Path::from_key("ownerSig")).into(),
                        ExprKind::Name(ast::Path::from_key("owner")).into(),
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
            .any(|i| matches!(i.kind, ValidationError::UnenforcedPath { .. })));
    }

    #[test]
    fn require_in_both_branches_is_ok() {
        let mut contract = make_contract("BothPaths");
        let req = || {
            located(Statement::Require(
                ExprKind::Builtin {
                    builtin: builtins::find("checkSig").unwrap(),
                    args: vec![
                        ExprKind::Name(ast::Path::from_key("ownerSig")).into(),
                        ExprKind::Name(ast::Path::from_key("owner")).into(),
                    ],
                }
                .into(),
            ))
        };
        contract.functions[0].statements = vec![located(Statement::IfElse {
            condition: ExprKind::Name(ast::Path::from_key("flag")).into(),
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
        assert!(issues
            .iter()
            .any(|i| i.kind == ValidationError::EmptyContractName));
    }

    #[test]
    fn no_functions_is_error() {
        let mut contract = make_contract("Empty");
        contract.functions.clear();
        let issues = validate(&contract);
        assert!(!issues.is_empty());
        assert!(issues
            .iter()
            .any(|i| i.kind == ValidationError::NoEntrypoint));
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
        let duplicate = ValidationError::DuplicateFunction {
            name: "spend".into(),
        };
        assert!(issues.iter().any(|i| i.kind == duplicate));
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
            format_version: ARTIFACT_FORMAT_VERSION,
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
        fn ark_files(directory: &Path, paths: &mut Vec<PathBuf>) {
            for entry in fs::read_dir(directory).unwrap() {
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
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("examples"),
            &mut paths,
        );
        assert!(!paths.is_empty());
        // Emission reads the AST's types, so each expression of it has one.
        fn untyped(statements: &[LocatedStatement], found: &mut Vec<Span>) {
            for located in statements {
                let mut pending = located.statement.expressions();
                while let Some(expression) = pending.pop() {
                    if *expression.ty() == ArkType::Unknown {
                        found.push(expression.span);
                    }
                    pending.extend(ast::child_exprs(expression));
                }
                match &located.statement {
                    Statement::IfElse {
                        then_body,
                        else_body,
                        ..
                    } => {
                        untyped(then_body, found);
                        untyped(else_body.as_deref().unwrap_or_default(), found);
                    }
                    Statement::ForIn { body, .. }
                    | Statement::ForCount { body, .. }
                    | Statement::ForRange { body, .. } => untyped(body, found),
                    _ => {}
                }
            }
        }
        for path in paths {
            let analysis = crate::analyze_file(&path);
            let contract = analysis
                .contract()
                .unwrap_or_else(|| panic!("{} does not compile", path.display()));
            let mut found = Vec::new();
            for function in contract.functions.iter().filter(|f| !f.is_imported()) {
                untyped(&function.statements, &mut found);
            }
            assert!(found.is_empty(), "{}: {found:?}", path.display());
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
        assert!(issues
            .iter()
            .any(|i| matches!(i, ValidationError::EmptyLeafAsm { .. })));
    }

    #[test]
    fn signature_placeholder_in_leaf_asm_is_output_error() {
        for leaked in ["<operatorSig>", "<ownersig>", "<sig>"] {
            let mut output = make_output("Leak");
            output.functions[0].leaves[0].asm = vec![leaked.to_string()];
            // A constructor key named like the leaf's witness signature does not hide its leak.
            output.parameters = vec![Parameter {
                span: Default::default(),
                name: "sig".to_string(),
                param_type: "pubkey".into(),
            }];
            let issues = validate_output(&output);
            assert!(
                !issues.is_empty(),
                "leaked placeholder {leaked} must be an output error"
            );
            assert!(
                issues
                    .iter()
                    .any(|i| matches!(i, ValidationError::SignatureInLeafAsm { .. })),
                "expected sig-leak message for {leaked}"
            );
        }
    }
}
