//! Error-path and validation tests.
//!
//! These tests verify that malformed or semantically invalid source code is
//! rejected with a meaningful error message rather than producing silent broken
//! output.  They exercise the semantic validator, parser error handling, and the
//! contract → compiler pipeline boundary.
//!
use crate::common;
use arkade_compiler::compile;
use std::collections::BTreeMap;

// ─── Parse-level errors ───────────────────────────────────────────────────────

#[test]
fn empty_source_is_rejected() {
    let result = compile("");
    assert!(result.is_err(), "empty source must fail");
    let msg = result.unwrap_err().to_string();
    assert!(!msg.is_empty(), "error message must not be empty");
}

#[test]
fn whitespace_only_source_is_rejected() {
    let result = compile("   \n\t  ");
    assert!(result.is_err(), "whitespace-only source must fail");
}

#[test]
fn parse_errors_use_source_terms() {
    let cases = [
        ("require(checkSig(s, pk), \"x\") }", "1:81", "expected ';'"),
        (
            "require(checkSig(s, pk), \"x\"; }",
            "1:79",
            "expected ')', ',' or an operator",
        ),
        ("require(tx.); }", "1:62", "expected a name"),
        (
            "require(checkSig(s, pk), \"x\"); ",
            "1:84",
            "expected '}', an attribute, a constant or a function",
        ),
    ];
    for (body, at, expected) in cases {
        let source = format!("contract C(pubkey pk) {{ function f(signature s) {{ {body} }}");
        let msg = compile(&source).unwrap_err().to_string();
        assert!(msg.contains(&format!("--> {at}")), "{body}: {msg}");
        assert!(msg.ends_with(&format!("= {expected}")), "{body}: {msg}");
    }

    let msg = compile("contract C(pubkey pk { }").unwrap_err().to_string();
    assert!(msg.contains("--> 1:22"), "{msg}");
    assert!(msg.ends_with("= expected ')' or ','"), "{msg}");
}

#[test]
fn syntax_error_produces_parse_error_message() {
    let source = r#"
contract Broken(pubkey owner) {
    function spend(signature sig) {
        require(INVALID!!!);
    }
}"#;
    let result = compile(source);
    assert!(result.is_err(), "syntax error must fail");
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.to_lowercase().contains("parse") || msg.to_lowercase().contains("error"),
        "error message should describe a parse failure; got: {msg}"
    );
}

#[test]
fn unclosed_brace_is_rejected() {
    let source = r#"
contract Unclosed(pubkey owner) {
    function spend(signature sig) {
        require(checkSig(sig, owner));
    }
"#; // missing closing `}`
    let result = compile(source);
    assert!(result.is_err(), "unclosed contract brace must fail");
}

#[test]
fn malformed_reserved_require_calls_are_rejected_before_generic_fallback() {
    let cases = [
        (
            "checkSig extra argument",
            r#"
contract BadCheckSig(pubkey owner) {
    function spend(signature sig) {
        require(checkSig(sig, owner, extra));
    }
}"#,
            "checkSig(signature, pubkey)",
        ),
        (
            "checkMultisig extra argument",
            r#"
contract BadCheckMultisig(pubkey owner) {
    function spend(signature sig) {
        require(checkMultisig([owner], [sig], 1, extra));
    }
}"#,
            "checkMultisig([pubkeys], [sigs], threshold?)",
        ),
    ];

    for (label, source, expected) in cases {
        let result = compile(source);
        assert!(result.is_err(), "{label} must be rejected");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("arguments to `") && msg.contains(expected),
            "unexpected error for {label}: {msg}"
        );
    }
}

#[test]
fn malformed_reserved_expression_calls_are_rejected_before_generic_fallback() {
    let source = r#"
contract BadShaInit(pubkey owner) {
    function spend(signature sig) {
        require(checkSig(sig, owner));
        let ctx = sha256Initialize(owner, extra);
    }
}"#;

    let result = compile(source);
    assert!(result.is_err(), "sha256Initialize extra argument must fail");
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("wrong number of arguments to") && msg.contains("sha256Initialize(data)"),
        "unexpected error: {msg}"
    );
}

#[test]
fn unsupported_generic_function_calls_are_rejected() {
    let source = r#"
contract GenericCall(pubkey owner) {
    function spend(signature sig) {
        require(foo(sig, owner, extra));
        let ctx = bar(owner, extra);
    }
}"#;

    let error = compile(source)
        .expect_err("unsupported calls cannot be represented as symbolic stack reads")
        .to_string();
    assert!(
        error.contains("unknown function 'foo'"),
        "unexpected generic-call error: {error}"
    );
}

// ─── Semantic validation errors ───────────────────────────────────────────────

#[test]
fn duplicate_function_names_are_rejected() {
    let source = r#"
contract DupFuncs(pubkey owner) {
    function spend(signature sig) {
        require(checkSig(sig, owner));
    }
    function spend(signature sig) {
        require(checkSig(sig, owner));
    }
}"#;
    let result = compile(source);
    assert!(result.is_err(), "duplicate function names must be rejected");
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("spend") || msg.to_lowercase().contains("duplicate"),
        "error must reference the duplicate function name; got: {msg}"
    );
}

#[test]
fn reserved_role_as_constructor_param_is_rejected() {
    for role in ["operator", "operatorExitDelay"] {
        let source = format!(
            r#"
contract Reserved(pubkey {role}) {{
    function spend() {{
        require(tx.outputs[0].value >= 1);
    }}
}}"#
        );
        let result = compile(&source);
        assert!(
            result.is_err(),
            "reserved role '{role}' as constructor param must be rejected"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains(role) && msg.to_lowercase().contains("reserved"),
            "error must flag reserved role '{role}'; got: {msg}"
        );
    }
}

#[test]
fn former_roles_are_ordinary_constructor_keys() {
    let source = r#"
contract Former(pubkey server, pubkey emulator) {
    function spend(signature serverSig, signature emulatorSig) {
        require(checkSig(serverSig, server));
        require(checkSig(emulatorSig, emulator));
    }
    function exit(signature serverSig, signature emulatorSig) tapscript {
        require(older(operatorExitDelay));
        require(checkMultisig([server, emulator], [serverSig, emulatorSig]));
    }
}"#;
    let out = compile(source).expect("server and emulator are not reserved");
    let names: Vec<_> = out.parameters.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["server", "emulator"]);
    let exit = &common::group(&out, "exit").leaves[0];
    assert_eq!(
        exit.asm,
        [
            "<OPERATOR_EXIT_DELAY>",
            "OP_CHECKSEQUENCEVERIFY",
            "OP_DROP",
            "<server>",
            "OP_CHECKSIGVERIFY",
            "<emulator>",
            "OP_CHECKSIG"
        ]
    );
    assert!(exit.witness.iter().all(|w| !w.injected));
}

#[test]
fn operator_exit_delay_as_tapscript_input_is_rejected() {
    let source = r#"
contract Reserved(pubkey owner) {
    function exit(int operatorExitDelay, signature ownerSig) tapscript {
        require(older(operatorExitDelay));
        require(checkSig(ownerSig, owner));
    }
}"#;
    let error = compile(source).unwrap_err().to_string();
    assert!(
        error.contains("input 'operatorExitDelay' collides with a reserved name"),
        "got: {error}"
    );
}

#[test]
fn internal_operator_key_placeholder_name_is_rejected() {
    let source = r#"
contract Reserved(pubkey OPERATOR_KEY) {
    function spend() {
        require(tx.outputs[0].value >= 1);
    }
}"#;
    let error = compile(source)
        .expect_err("OPERATOR_KEY must remain compiler-owned")
        .to_string();
    assert!(
        error.contains("OPERATOR_KEY") && error.contains("compiler-reserved placeholder"),
        "unexpected error: {error}"
    );
}

#[test]
fn duplicate_tapscript_names_are_rejected() {
    let source = r#"
contract DupLeaves(pubkey owner) {
    function spend() {
        require(tx.outputs[0].value >= 1);
    }
    function spend(signature operatorSig) tapscript {
        require(checkSig(operatorSig, tweak(operator, spend)));
    }
    function spend(signature operatorSig) tapscript {
        require(checkSig(operatorSig, tweak(operator, spend)));
    }
}"#;
    let result = compile(source);
    assert!(
        result.is_err(),
        "duplicate tapscript names must be rejected"
    );
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("spend") || msg.to_lowercase().contains("duplicate"),
        "error must reference the duplicate tapscript name; got: {msg}"
    );
}

#[test]
fn duplicate_constructor_params_are_rejected() {
    let source = r#"
contract DupParam(pubkey owner, pubkey owner) {
    function spend(signature sig) {
        require(checkSig(sig, owner));
    }
}"#;
    // This may be caught by the parser (pest won't reject it) or the validator.
    // Either way the result must be an error.
    let result = compile(source);
    assert!(
        result.is_err(),
        "duplicate constructor parameter must be rejected"
    );
}

#[test]
fn no_functions_is_rejected() {
    // contract with zero functions and zero tapscripts should fail validation
    let source = r#"
contract Empty(pubkey owner) {
}"#;
    let result = compile(source);
    assert!(
        result.is_err(),
        "contract with no functions must be rejected"
    );
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("function") || msg.contains("Function") || msg.contains("tapscript"),
        "error must mention the missing function; got: {msg}"
    );
}

#[test]
fn only_private_functions_is_rejected() {
    let source = r#"
contract AllInternal(pubkey owner) {
    private function helper(signature sig) {
        require(checkSig(sig, owner));
    }
}"#;
    let result = compile(source);
    assert!(
        result.is_err(),
        "contract with only private functions must be rejected; no callable entry points"
    );
}

// ─── Valid edge cases (must compile successfully) ─────────────────────────────

#[test]
fn minimal_contract_succeeds() {
    // A single Arkade Script function gets a synthesized default collaborative leaf.
    let source = r#"
contract Minimal(pubkey owner) {
    function spend(signature sig) {
        require(checkSig(sig, owner));
    }
}"#;
    let result = compile(source);
    assert!(
        result.is_ok(),
        "minimal contract must succeed; got: {:?}",
        result.err()
    );
}

// ─── Post-removal: options block must be rejected ────────────────────────────

#[test]
fn options_block_is_rejected_after_removal() {
    let src = r#"
options { exit = 144; server = server; }
contract Broken(pubkey owner) {
    function spend(signature ownerSig) tapscript {
        require(checkSig(ownerSig, owner));
    }
}
"#;
    assert!(compile(src).is_err(), "options block must no longer parse");
}

// ─── Error message quality ────────────────────────────────────────────────────

#[test]
fn all_validation_errors_have_non_empty_messages() {
    let bad_inputs = vec![
        // no functions
        r#"contract A(pubkey o) { }"#,
        // duplicate function
        r#"contract A(pubkey o) {
  function f(signature s) { require(checkSig(s, o)); }
  function f(signature s) { require(checkSig(s, o)); }
}"#,
        // duplicate constructor param
        r#"contract A(pubkey o, pubkey o) {
  function f(signature s) { require(checkSig(s, o)); }
}"#,
    ];

    for source in bad_inputs {
        let preview: String = source.chars().take(60).collect();
        let result = compile(source);
        assert!(result.is_err(), "expected error for source: {preview}");
        let msg = result.unwrap_err().to_string();
        assert!(
            !msg.is_empty(),
            "error message must be non-empty for source: {preview}"
        );
        assert!(
            msg.len() > 5,
            "error message is suspiciously short ('{msg}'); should describe the problem"
        );
    }
}

#[test]
fn undefined_byte_operands_are_caught_by_validation() {
    let error = compile(
        r#"
contract Demo(bytes32 expected) {
    function spend() {
        require(reverseBytes(missing) == expected);
    }
}"#,
    )
    .expect_err("an undefined byte operand must be rejected")
    .to_string();
    assert!(
        error.contains("binding 'missing' is undefined"),
        "expected a validation diagnostic, got: {error}"
    );
}

#[test]
fn semantic_diagnostics_carry_source_positions() {
    let error = compile(
        "contract Positions(pubkey owner) {
    private function helper(int x) {
        require(x > 0);
    }
    function spend(signature sig, bool flag) {
        if (flag) {
            helper(sig);
        }
        require(checkSig(sig, owner));
    }
}",
    )
    .expect_err("mistyped helper argument must fail")
    .to_string();
    assert!(
        error.contains("validation error: line 7, column 20: argument 'x' to 'helper'"),
        "error must point at the faulty argument: {error}"
    );
    assert!(
        error.starts_with("main.ark: "),
        "error must still be prefixed with the entry file path: {error}"
    );

    let error = compile(
        "contract Positions() {
    function spend() {
        require(1);
    }
}",
    )
    .expect_err("non-boolean require must fail")
    .to_string();
    assert!(
        error.contains("type error: line 3, column 17: "),
        "type error must point at its condition: {error}"
    );
}

#[test]
fn builtin_calls_take_arity_and_reserved_names_from_the_registry() {
    for (body, expected) in [
        (
            "function spend(bytes a) { require(cat(a) == a); }",
            "wrong number of arguments to `cat`: expected cat(a, b), got 1",
        ),
        (
            "function spend(bytes a) { require(size(a, a) == 1); }",
            "wrong number of arguments to `size`: expected size(data), got 2",
        ),
        (
            "private function size(bytes a) int { return 1; } function spend() { require(true); }",
            "function name 'size' is reserved",
        ),
        (
            "function spend(bytes32 k, bytes q) { tweakVerify(k, k, q); require(true); }",
            "`tweakVerify(...)` cannot be a statement; use it inside require()",
        ),
        (
            "function spend() { this.tunnel(0); require(true); }",
            "`this.tunnel(...)` cannot be a statement; use it inside require()",
        ),
        (
            "function spend(bytes a) { require(hash160(a, a) == substr(a, 0, 20)); }",
            "wrong number of arguments to `hash160`: expected hash160(data), got 2",
        ),
        (
            "function spend(bytes32 t, int g) { require(tx.outputs[0].assets.lookup(t, g) == 1); }",
            "wrong number of arguments to `lookup`: expected lookup(AssetId assetId), got 2",
        ),
        (
            "function spend() { require(tx.inputs[0].assets.has()); }",
            "wrong number of arguments to `has`: expected has(AssetId assetId), got 0",
        ),
        (
            "function spend(AssetId a) { require(tx.assetGroups.lookup(a, a).delta == 0); }",
            "wrong number of arguments to `lookup`: expected lookup(AssetId assetId), got 2",
        ),
    ] {
        let source = format!("contract C() {{ {body} }}");
        let error = compile(&source).expect_err(body).to_string();
        assert!(error.contains(expected), "{body}: {error}");
    }

    let error = compile(
        "contract C(ECPoint p) { function spend() { let r = ecMul(p, p, 1); require(r.x == 1); } }",
    )
    .expect_err("struct scalar")
    .to_string();
    assert!(
        error.contains("ecMul operand has type 'ECPoint', expected 'int'")
            && !error.contains("composite values"),
        "{error}"
    );
}

#[test]
fn skipped_builtin_literal_operands_are_validated_in_both_modes() {
    for (call, expected) in [
        (
            "checkMultisig([{notAKey: false}], [sig])",
            "checkMultisig operand, element 0: expected 'bytes', got 'unknown'",
        ),
        (
            "checkMultisig([key], [{notASig: false}])",
            "checkMultisig operand, element 0: expected 'signature', got 'unknown'",
        ),
        (
            "ecPairing([{x: true, y: 2}], [g2], 2)",
            "ecPairing operand, element 0, field 'x': expected 'int', got 'bool'",
        ),
        (
            "ecPairing([{x: 1}], [g2], 2)",
            "ecPairing operand, element 0: missing field 'y'",
        ),
        (
            "sha256({a: 1}) == 0x00",
            "sha256 operand: expected 'bytes', got 'unknown'",
        ),
    ] {
        let source = format!(
            "contract C(pubkey key, G2Point g2) {{ function spend(signature sig) {{ require(true || {call}); }} }}"
        );
        for result in [compile(&source), common::compile_unoptimized(&source)] {
            let error = result.expect_err(call).to_string();
            assert!(error.contains(expected), "{call}: {error}");
        }
    }
}

#[test]
fn introspection_diagnostics_name_normalized_operands() {
    for (expression, expected) in [
        (
            "checkMultisig([values[0]], [values[this.activeInputIndex]])",
            "checkMultisig 'values[this.activeInputIndex]' has type 'bytes'",
        ),
        (
            "checkMultisig([values[0]], [values[this.expiry]])",
            "checkMultisig 'values[this.expiry]' has type 'bytes'",
        ),
        (
            "checkMultisig([values[0]], [values[tx.locktime]])",
            "checkMultisig 'values[tx.locktime]' has type 'bytes'",
        ),
    ] {
        let source = format!(
            "contract C(bytes32 id, bytes[1] values) {{ function spend() {{ require({expression}); }} }}"
        );
        let error = compile(&source).unwrap_err().to_string();
        assert!(error.contains(expected), "{expression}: {error}");
    }
}

#[test]
fn expression_diagnostics_point_at_the_expression() {
    for (body, expected) in [
        ("let x = n / 0; require(x == n);", "0"),
        ("require(!n);", "n"),
        ("require(xs[a] == n);", "a"),
        ("require(missing == n);", "missing"),
        ("let y = cat(a, n); require(y == a);", "n"),
        ("require(a == n);", "a == n"),
        ("require((n & a) == a);", "n"),
        ("require(n << -1 == n);", "-1"),
        ("require((a) == (n));", "(a) == (n)"),
        ("require(((a)) == ((n)));", "((a)) == ((n))"),
        ("require(bytes32(h) == n);", "bytes32(h) == n"),
        ("require(n == bytes32(h));", "n == bytes32(h)"),
        (
            "require(bytes32(bytes32(h)) == n);",
            "bytes32(bytes32(h)) == n",
        ),
        ("require((bytes32(h) == n) || true);", "(bytes32(h) == n)"),
        ("require(rows[0].missing == n);", "rows[0].missing"),
        ("require(rows[0].values[4] == n);", "4"),
        ("require(rows[4].values[0] == n);", "4"),
        ("require(xs[4] == n);", "4"),
        ("require(unknown(n) == n);", "unknown(n)"),
        ("require(id(a) == n);", "a"),
        ("require(first([1, a]) == n);", "a"),
        ("require(checkSig(missing, owner));", "missing"),
        ("require(checkSig(missing, owner) && true);", "missing"),
        ("require(checkSig(n, owner));", "n"),
        ("require(checkSigFromStack(sig, owner, n));", "n"),
        ("require(checkSigFromStackVerify(sig, owner, n));", "n"),
        ("require(checkMultisig([owner], [n]));", "n"),
    ] {
        let source = format!(
            "struct S {{ int[2] values; }}
            contract C(bytes a, bytes32 h, int[2] xs, S[2] rows, pubkey owner) {{
                private function id(int value) int {{ return value; }}
                private function first(int[2] values) int {{ return values[0]; }}
                function spend(int n, signature sig) {{
                    {body}
                    require(n == n);
                    require(checkSig(sig, owner));
                }}
            }}"
        );
        let files = BTreeMap::from([("main.ark".to_string(), source.clone())]);
        let diagnostics = arkade_compiler::check("main.ark", &files);
        let error = diagnostics
            .iter()
            .find(|d| d.severity == arkade_compiler::Severity::Error)
            .unwrap_or_else(|| panic!("{body}: no error in {diagnostics:?}"));
        let span = error.span.unwrap_or_else(|| panic!("{body}: unlocated"));
        assert_eq!(
            &source[span.start..span.end],
            expected,
            "{body}: {}",
            error.message
        );
    }
}

#[test]
fn check_reports_tapscript_leaf_errors() {
    let source = "contract C(pubkey owner) { function exit(signature s) tapscript { require(checkSig(s, owner)); require(after(10)); } }";
    let files = BTreeMap::from([("main.ark".to_string(), source.to_string())]);
    let errors: Vec<_> = arkade_compiler::check("main.ark", &files)
        .into_iter()
        .filter(|d| d.severity == arkade_compiler::Severity::Error)
        .map(|d| d.message)
        .collect();
    assert_eq!(
        errors,
        ["tapscript `exit`: timelock must come before the multisig (out of order)"]
    );
}

#[test]
fn check_reports_an_unrolled_index_out_of_range_at_the_index() {
    let source = "contract C() {\n    function spend(int[2] xs) {\n        for (i, x) in xs {\n            require(xs[i + 1] == x);\n        }\n    }\n}";
    let files = BTreeMap::from([("main.ark".to_string(), source.to_string())]);
    let errors: Vec<_> = arkade_compiler::check("main.ark", &files)
        .into_iter()
        .filter(|d| d.severity == arkade_compiler::Severity::Error)
        .collect();
    let [error] = errors.as_slice() else {
        panic!("{errors:?}");
    };
    assert_eq!(error.code.as_deref(), Some("emission"));
    let span = error.span.expect("located");
    assert_eq!(&source[span.start..span.end], "i + 1");
    let message = compile(source).unwrap_err().to_string();
    assert!(
        message.starts_with("line 4, column 24: array index '2' is out of range"),
        "{message}"
    );
}

#[test]
fn check_reports_unknown_tx_and_this_members_at_their_path() {
    let source = |path: &str| {
        format!("contract C(pubkey pk) {{ function f(signature s) {{ require({path} == 1); require(checkSig(s, pk)); }} }}")
    };
    // Lists that other member tables may still grow are checked up to their start.
    for (path, message) in [
        ("this.foo", "unknown member 'foo' of 'this'; expected one of "),
        ("this.tunnel.x", "unknown member 'x' of 'this.tunnel'"),
        ("this.foo[0]", "unknown member 'foo' of 'this'; expected one of "),
        ("tx.inputs.lengthX", "unknown member 'lengthX' of 'tx.inputs'"),
        ("tx.inputs[0].foo.bar", "unknown member 'foo' of 'tx.inputs[0]'; expected one of arkadeScriptHash, arkadeWitnessHash, assets, outpoint, packet, script, sequence, value, witnessVersion"),
        ("tx.outputs[0].assets.frob(1, 2)", "unknown member 'frob' of 'tx.outputs[0].assets'; expected one of has, length, lookup, tryLookup"),
        ("tx.inputs[0].packet.foo", "unknown member 'foo' of 'tx.inputs[0].packet'; expected one of has"),
        ("tx.assetGroups.foo", "unknown member 'foo' of 'tx.assetGroups'; expected one of "),
        (
            "tx.proof.foo",
            "unknown member 'foo' of 'tx.proof'; expected one of DELETE, ESTIMATE_INTENT_FEE, GET_DATA, GET_INTENT, GET_PENDING_TX, REGISTER, expireAt, field, has, hasOnchainOutputs, present, type, validAt",
        ),
        ("tx.input.foo", "unknown member 'foo' of 'tx.input'; expected one of current"),
        ("tx.outputs[0].assets", "'tx.outputs[0].assets' is not a value on its own"),
        ("foo.bar", "binding 'foo' is undefined"),
    ] {
        let code = source(path);
        let files = BTreeMap::from([("main.ark".to_string(), code.clone())]);
        let errors: Vec<_> = arkade_compiler::check("main.ark", &files)
            .into_iter()
            .filter(|d| d.severity == arkade_compiler::Severity::Error)
            .collect();
        let [error] = errors.as_slice() else {
            panic!("{path}: {errors:?}");
        };
        assert!(error.message.starts_with(message), "{path}: {}", error.message);
        let span = error.span.expect("located");
        assert_eq!(&code[span.start..span.end], path);
    }
    for path in [
        "this.activeInputIndex",
        "tx.inputs[0].value",
        "tx.input.current.sequence",
        "tx.outputs[0].assets.length",
        "tx.assetGroups.length",
    ] {
        compile(&source(path)).unwrap_or_else(|error| panic!("{path}: {error}"));
    }
}

#[test]
fn arkade_scripts_over_the_vm_stack_limit_do_not_compile() {
    let source = |items: usize| {
        format!("contract C() {{ function spend(int[{items}] xs) {{ require(xs[0] == 1); }} }}")
    };
    assert!(compile(&source(999)).is_ok());
    let error = compile(&source(1000))
        .expect_err("1000 items peak above 1000")
        .to_string();
    assert!(
        error.contains("can hold 1001 stack items, above the VM limit of 1000"),
        "{error}"
    );
}

#[test]
fn group_input_records_count_their_widest_normalization() {
    let source = |items: usize| {
        format!("contract C() {{ function spend(int[{items}] xs, int g, int i) {{ require(tx.assetGroups[g].inputs[i].amount == xs[0]); }} }}")
    };
    assert!(compile(&source(995)).is_ok());
    let error = compile(&source(996))
        .expect_err("996 items and a five-item record peak above 1000")
        .to_string();
    assert!(
        error.contains("can hold 1001 stack items, above the VM limit of 1000"),
        "{error}"
    );
}

#[test]
fn witness_length_checks_count_toward_the_stack_limit() {
    let source = |items: usize| {
        format!(
            "contract C() {{ function spend(bytes32[{items}] xs) {{ require(xs[0] == xs[1]); }} }}"
        )
    };
    assert!(compile(&source(998)).is_ok());
    let error = compile(&source(999))
        .expect_err("999 items and a length check peak above 1000")
        .to_string();
    assert!(
        error.contains("can hold 1001 stack items, above the VM limit of 1000"),
        "{error}"
    );
}

#[test]
fn arkade_scripts_over_the_vm_script_size_do_not_compile() {
    let source = |wide: usize| {
        let requires: String = (0..1667)
            .map(|i| {
                format!(
                    "require(x != {});",
                    if i < wide { 100000 + i } else { 1000 + i }
                )
            })
            .collect();
        format!("contract C() {{ function spend(int x) {{ {requires} }} }}")
    };
    assert!(compile(&source(0)).is_ok());
    let error = compile(&source(1)).expect_err("10001 bytes").to_string();
    assert!(
        error.contains("at least 10001 bytes, above the VM limit of 10000"),
        "{error}"
    );
}

#[test]
fn a_local_is_initialized_where_every_path_that_goes_on_assigns_it() {
    let check = |body: &str| {
        compile(&format!(
            "contract C(pubkey k) {{ private function f(int n) {{ {body} }} function spend(signature s) {{ f(1); require(checkSig(s, k)); }} }}"
        ))
    };
    // A failing `require` still goes on as far as initialization is concerned; a `return` does not.
    let error = check("int x; if (n > 0) { require(false); } else { x = 1; } require(x == 1);")
        .expect_err("the then path reaches the read unassigned")
        .to_string();
    assert!(
        error.contains("binding 'x' may be uninitialized"),
        "{error}"
    );
    check("int x; if (n > 0) { return; } else { x = 1; } require(x == 1);")
        .expect("only the assigning path reaches the read");
}

#[test]
fn a_call_to_a_duplicated_function_checks_against_the_first_declaration() {
    let error = compile(
        "contract C(pubkey k) { private function f(int a) { require(a > 0); } private function f(int a, int b) { require(a > b); } function spend(signature s) { f(1); require(checkSig(s, k)); } }",
    )
    .expect_err("the name is declared twice")
    .to_string();
    assert!(error.contains("duplicate function name 'f'"), "{error}");
    assert!(!error.contains("expects 2 arguments"), "{error}");
}
