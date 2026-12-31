use crate::common;
use crate::common::compile_unoptimized as compile;
use arkade_compiler::vm::{
    OP_0, OP_1, OP_2, OP_BOOLAND, OP_CHECKSIG, OP_CHECKSIGFROMSTACK, OP_ELSE, OP_ENDIF, OP_EQUAL,
    OP_EQUALVERIFY, OP_GREATERTHAN, OP_GREATERTHANOREQUAL, OP_IF, OP_LESSTHAN, OP_LESSTHANOREQUAL,
    OP_NOT, OP_NUMEQUAL, OP_NUMEQUALVERIFY, OP_NUMNOTEQUAL, OP_PICK, OP_PUSHCURRENTINPUTINDEX,
    OP_ROLL, OP_VERIFY,
};

fn compile_asm(source: &str) -> Vec<String> {
    let output = compile(source).unwrap_or_else(|error| panic!("compile failed: {error}"));
    common::arkade_asm_tokens(&output, "compare")
}

fn count(asm: &[String], opcode: &str) -> usize {
    asm.iter().filter(|token| *token == opcode).count()
}

fn contains_tokens(asm: &[String], expected: &[&str]) -> bool {
    asm.windows(expected.len()).any(|window| {
        window
            .iter()
            .map(String::as_str)
            .eq(expected.iter().copied())
    })
}

#[test]
fn composite_comparisons_are_boolean_expressions() {
    for (ty, other) in [
        ("Item", "{value: 1}"),
        ("Nested", "{head: {value: 1}, tail: [2, 3, 4]}"),
        ("int[1]", "[1]"),
        ("int[3]", "[1, 2, 3]"),
        ("Item[2]", "right"),
        ("ScriptPubKey", "{program: 0x1234, version: 1}"),
    ] {
        let source = format!(
            "struct Item {{ int value; }}
             struct Nested {{ Item head; int[3] tail; }}
             contract C() {{
                 private function same({ty} left, {ty} right) bool {{ return left == right; }}
                 function compare({ty} left, {ty} right, bool expected) {{
                     bool equal = left == right;
                     equal = left != right;
                     require(equal == !expected);
                     require(same(left, right) == expected);
                     require(left == right || left != right);
                     require(!(left == right && left != right));
                     require((left == {other}) || ({other} != left));
                     if (left == right) {{ require(expected); }} else {{ require(!expected); }}
                 }}
             }}"
        );
        for optimize in [false, true] {
            let output = arkade_compiler::compile_sources_with_options(
                "main.ark",
                &[("main.ark".into(), source.clone())].into(),
                common::options(optimize),
            )
            .unwrap_or_else(|error| panic!("{ty}, optimize={optimize}: {error}"));
            assert_eq!(output.functions.len(), 1);
            assert_eq!(output.functions[0].leaves.len(), 1);
            assert_eq!(output.functions[0].arkade.as_ref().unwrap().inputs.len(), 3);
        }
    }
}

#[test]
fn composite_comparison_expressions_validate_operand_types() {
    for (left, right, op) in [
        ("Item", "Other", "=="),
        ("Item", "int", "!="),
        ("int", "Item", "=="),
        ("int[1]", "int[2]", "=="),
        ("bytes[1]", "bytes20[1]", "!="),
        ("Item", "Item", "<"),
        ("Item", "Item", "<="),
        ("Item", "Item", ">"),
        ("int[2]", "int[2]", ">"),
        ("int[2]", "int[2]", ">="),
    ] {
        let source = format!(
            "struct Item {{ int value; }} struct Other {{ int value; }}
             contract C() {{ function compare({left} left, {right} right) {{
                 require(true || (left {op} right));
             }} }}"
        );
        let error = compile(&source)
            .expect_err("invalid composite comparison")
            .to_string();
        assert!(error.contains("not defined"), "{source}: {error}");
    }
    let error = compile("struct Item { int value; } contract C() { function compare(Item left) { require(true || (left < {value: 1})); } }")
        .expect_err("composite ordering is invalid even with a literal").to_string();
    assert!(error.contains("not defined"), "{error}");
    let ordering = &["'<' is not defined", "'right.missing' is undefined"][..];
    let record = &["'==' is not defined between 'Item' and 'AssetGroupOutput'"][..];
    for (comparison, diagnostics) in [
        ("left < right.missing", ordering),
        ("true || (left < right.missing)", ordering),
        ("left == tx.assetGroups[0].outputs[0]", record),
        ("true || left == tx.assetGroups[0].outputs[0]", record),
    ] {
        let error = compile(&format!("struct Item {{ int value; }} contract C() {{ function compare(Item left, Item right) {{ require({comparison}); }} }}"))
            .expect_err("invalid composite comparison").to_string();
        for diagnostic in diagnostics {
            assert!(error.contains(diagnostic), "{comparison}: {error}");
        }
    }
}

#[test]
fn integer_comparisons_emit_all_boolean_operators() {
    let cases: [(&str, &[&str]); 6] = [
        ("==", &["<left>", "<right>", OP_NUMEQUAL]),
        ("!=", &["<left>", "<right>", OP_NUMNOTEQUAL]),
        (">=", &["<left>", "<right>", OP_GREATERTHANOREQUAL]),
        (">", &["<left>", "<right>", OP_GREATERTHAN]),
        ("<=", &["<left>", "<right>", OP_LESSTHANOREQUAL]),
        ("<", &["<left>", "<right>", OP_LESSTHAN]),
    ];

    for (operator, expected) in cases {
        let source = format!(
            "contract Compare(int left, int right) {{
                function compare() {{
                    require(left {operator} right);
                }}
            }}"
        );
        let asm = compile_asm(&source);
        assert!(
            contains_tokens(&asm, expected),
            "{operator} must emit {expected:?}; got {asm:?}"
        );
    }
}

#[test]
fn declared_scalar_types_compare_directly() {
    for scalar_type in [
        "pubkey",
        "signature",
        "bytes",
        "bytes20",
        "bytes32",
        "int",
        "bool",
    ] {
        let source = format!(
            "contract Compare() {{
                function compare({scalar_type} left, {scalar_type} right) {{
                    require(left == right);
                    require(left != right);
                }}
            }}"
        );
        let output = compile(&source)
            .unwrap_or_else(|error| panic!("{scalar_type} compile failed: {error}"));
        let asm = common::arkade_asm_tokens(&output, "compare");
        let (equal, not_equal): (&[&str], &[&str]) = match scalar_type {
            "int" | "bool" => (&[OP_NUMEQUAL], &[OP_NUMNOTEQUAL]),
            _ => (&[OP_EQUAL], &[OP_EQUAL, OP_NOT]),
        };
        assert!(
            contains_tokens(&asm, &[&[OP_PICK], equal].concat()),
            "{scalar_type} equality must emit {equal:?}: {asm:?}"
        );
        assert!(
            contains_tokens(&asm, &[&[OP_ROLL], not_equal].concat()),
            "{scalar_type} inequality must emit {not_equal:?}: {asm:?}"
        );
        assert!(
            output
                .warnings
                .iter()
                .all(|warning| !warning.contains("warning[type]")),
            "same-type {scalar_type} comparison must not warn: {:?}",
            output.warnings
        );
    }
}

#[test]
fn active_input_index_compares_with_an_operand_on_either_side() {
    let asm = compile_asm(
        "contract Compare(int index) {
            function compare() {
                require(index == this.activeInputIndex);
                require(this.activeInputIndex == index);
            }
        }",
    );

    assert_eq!(
        asm.windows(3)
            .filter(|window| *window == [OP_PUSHCURRENTINPUTINDEX, "<index>", OP_NUMEQUAL])
            .count()
            + asm
                .windows(5)
                .filter(|window| {
                    *window
                        == [
                            OP_PUSHCURRENTINPUTINDEX,
                            "<index>",
                            OP_1,
                            OP_ROLL,
                            OP_NUMEQUAL,
                        ]
                })
                .count(),
        2,
        "both comparisons must compare the index with the active input index: {asm:?}"
    );
    assert!(
        !asm.iter().any(|token| token == "<this.activeInputIndex>"),
        "the active input index must not leak as a placeholder: {asm:?}"
    );
}

#[test]
fn require_accepts_direct_boolean_expressions() {
    let asm = compile_asm(
        "contract Compare(pubkey owner, bool enabled) {
            function compare(signature sig) {
                require(enabled);
                require(checkSig(sig, owner));
            }
        }",
    );

    assert!(
        contains_tokens(&asm, &["<enabled>", OP_VERIFY]),
        "a bool variable must be verified directly: {asm:?}"
    );
    assert!(
        asm.ends_with(&["<owner>".to_string(), OP_CHECKSIG.to_string()]),
        "checkSig must be accepted as a direct boolean requirement: {asm:?}"
    );
    assert!(
        !asm.iter().any(|token| token.contains("true")),
        "boolean requirements must not emit a dummy true value: {asm:?}"
    );
}

#[test]
fn boolean_literals_emit_canonical_script_values() {
    let asm = compile_asm(
        "contract Compare() {
            function compare(bool flag) {
                require(true);
                require(flag != false);
            }
        }",
    );

    assert!(
        contains_tokens(&asm, &[OP_1, OP_VERIFY]) && asm.iter().any(|token| token == OP_0),
        "boolean literals must be canonical: {asm:?}"
    );
    assert!(
        !asm.iter()
            .any(|token| matches!(token.as_str(), "<true>" | "<false>")),
        "boolean literals must not leak as placeholders: {asm:?}"
    );
}

#[test]
fn true_on_comparison_rhs_is_not_treated_as_a_bare_requirement() {
    let asm = compile_asm(
        "contract Compare() {
            function compare(bool flag) {
                require(flag == true);
            }
        }",
    );

    assert!(
        contains_tokens(&asm, &[OP_1, OP_NUMEQUAL]),
        "explicit comparison must emit both operands and OP_NUMEQUAL: {asm:?}"
    );
}

#[test]
fn boolean_calls_can_be_compared_or_required_directly() {
    let asm = compile_asm(
        "contract Compare(pubkey owner, bytes32 message, bool expected) {
            function compare(signature sig) {
                require(checkSig(sig, owner) == expected);
                require(checkSigFromStack(sig, owner, message) != expected);
                require(checkSig(sig, owner));
                require(checkSigFromStack(sig, owner, message));
            }
        }",
    );

    assert!(
        asm.iter().filter(|token| *token == OP_CHECKSIG).count() == 2
            && asm.iter().filter(|token| *token == OP_NUMEQUAL).count() == 1,
        "checkSig result must be comparable: {asm:?}"
    );
    assert!(
        contains_tokens(&asm, &[OP_CHECKSIGFROMSTACK, "<expected>", OP_NUMNOTEQUAL]),
        "checkSigFromStack result must support inequality: {asm:?}"
    );
    assert_eq!(
        asm.iter().filter(|token| *token == OP_CHECKSIG).count(),
        2,
        "direct and compared checkSig calls must both remain: {asm:?}"
    );
    assert_eq!(
        asm.iter()
            .filter(|token| *token == OP_CHECKSIGFROMSTACK)
            .count(),
        2,
        "direct and compared checkSigFromStack calls must both remain: {asm:?}"
    );
}

#[test]
fn compared_boolean_calls_reject_invalid_signature_types() {
    let error = compile(
        "contract Compare(bool expected) {
            function compare(pubkey wrongSignature, signature wrongPubkey) {
                require(checkSig(wrongSignature, wrongPubkey) == expected);
            }
        }",
    )
    .expect_err("signature type errors must be fatal")
    .to_string();

    assert!(
        error.contains("expected 'signature'"),
        "comparison-context checkSig must retain argument validation: {error}"
    );
}

#[test]
fn comparison_results_can_be_compared_as_boolean_operands() {
    let asm = compile_asm(
        "contract Compare(int left, int right, bool expected) {
            function compare() {
                require((left < right) == expected);
            }
        }",
    );

    assert!(
        contains_tokens(
            &asm,
            &["<left>", "<right>", OP_LESSTHAN, "<expected>", OP_NUMEQUAL]
        ),
        "nested comparison must leave a boolean for the outer comparison: {asm:?}"
    );
}

#[test]
fn constructor_and_introspection_results_use_general_comparisons() {
    let source = r#"
import "single_sig.ark";

contract Compare(pubkey owner, ScriptPubKey expectedScript, bytes32 expectedTxid) {
    function compare() {
        require(expectedScript == new SingleSig(owner));
        require(expectedTxid == tx.id);
    }
}
"#;
    let output = arkade_compiler::compile_sources_with_options(
        "main.ark",
        &[
            ("main.ark".into(), source.into()),
            (
                "single_sig.ark".into(),
                "contract SingleSig(pubkey owner) { function spend() { require(tx.numOutputs == 1); } }".into(),
            ),
        ]
        .into_iter()
        .collect(),
        common::options(false),
    )
    .unwrap();
    let asm = common::arkade_asm_tokens(&output, "compare");

    assert!(
        contains_tokens(
            &asm,
            &[
                "<expectedScript.program>",
                "<CONTRACT:SingleSig(<owner>)>",
                OP_EQUAL,
                "<expectedScript.version>",
                OP_1,
                OP_NUMEQUAL
            ]
        ),
        "constructor comparison must compare both script leaves: {asm:?}"
    );
    assert!(
        contains_tokens(
            &asm,
            &["OP_TXID", "<expectedTxid>", OP_1, OP_ROLL, OP_EQUAL]
        ),
        "introspection comparison must emit its native opcode: {asm:?}"
    );
}

#[test]
fn non_boolean_requirements_are_rejected() {
    let error = compile(
        "contract Invalid() {
            function compare() {
                require(1);
            }
        }",
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("type error") && error.contains("expected bool"),
        "{error}"
    );
}

#[test]
fn mismatched_comparisons_are_rejected() {
    let error = compile(
        "contract Invalid(int count, bytes payload) {
            function compare() {
                require(count == payload);
            }
        }",
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("type error") && error.contains("comparison '=='"),
        "{error}"
    );
}

#[test]
fn array_equality_compares_every_element() {
    let asm = compile_asm(
        "contract Compare() {
            function compare(int[3] left, int[3] right) {
                require(left == right);
            }
        }",
    );
    // The last pair's result is the script's final value.
    assert_eq!(
        (count(&asm, OP_NUMEQUAL), count(&asm, OP_VERIFY)),
        (3, 2),
        "every element pair must be verified: {asm:?}"
    );
    assert!(
        asm.iter().any(|token| token == OP_ROLL),
        "element pairs are rolled together: {asm:?}"
    );

    let error = compile(
        "contract Invalid() {
            function compare(int[3] left, int[2] right) {
                require(left == right);
            }
        }",
    )
    .expect_err("arrays of different length have no common layout")
    .to_string();
    assert!(
        error.contains("comparison '==' is not defined between 'int[3]' and 'int[2]'"),
        "{error}"
    );
}

#[test]
fn array_inequality_negates_the_folded_comparison() {
    let asm = compile_asm(
        "contract Compare() {
            function compare(int[2] left, int[2] right) {
                require(left != right);
            }
        }",
    );
    assert_eq!(
        asm.iter().filter(|token| *token == OP_NUMEQUAL).count(),
        2,
        "both element pairs are compared: {asm:?}"
    );
    assert!(
        asm.ends_with(&[OP_BOOLAND.to_string(), OP_NOT.to_string()]),
        "the folded result must be negated: {asm:?}"
    );
}

#[test]
fn composite_comparison_expressions_fold_every_leaf_into_one_condition() {
    for (op, folded) in [
        ("==", &[OP_BOOLAND, OP_IF][..]),
        ("!=", &[OP_BOOLAND, OP_NOT, OP_IF]),
    ] {
        let asm = compile_asm(&format!(
            "struct Item {{ int value; bytes tag; }}
             contract Compare() {{
                 function compare(Item left, Item right, bool fallback) {{
                     require(left {op} right || fallback);
                 }}
             }}"
        ));
        assert_eq!(
            asm.iter().filter(|token| *token == OP_NUMEQUAL).count(),
            1,
            "{op}: the int leaf compares numerically: {asm:?}"
        );
        assert_eq!(count(&asm, OP_EQUAL), 1, "{op}: {asm:?}");
        assert!(
            contains_tokens(&asm, folded),
            "{op}: the bytes leaf folds into the condition: {asm:?}"
        );
        assert_eq!(
            asm.iter()
                .filter(|token| *token == OP_EQUALVERIFY || *token == OP_NUMEQUALVERIFY)
                .count(),
            1,
            "{op}: only the fallback witness check verifies, not a short-circuit operand: {asm:?}"
        );
    }
}

#[test]
fn composite_comparison_literals_are_validated() {
    for (ty, literal, diagnostic) in [
        ("int[2]", "[1, true]", "expected 'int', got 'bool'"),
        ("Point", "{x: 1, y: 2, y: 3}", "duplicate field 'y'"),
        ("Point", "{x: 1, y: 2, z: 3}", "unknown field 'z'"),
        ("Point", "{x: 1}", "missing field 'y'"),
        ("Point", "{x: true, y: 2}", "expected 'int', got 'bool'"),
        (
            "Nested",
            "{point: {x: 1, y: 2}, values: [1, true]}",
            "expected 'int', got 'bool'",
        ),
        (
            "Point[2]",
            "[{x: 1, y: 2}]",
            "expected 2 array elements, got 1",
        ),
        ("Point[2]", "[{x: 1, y: 2}, {x: 3}]", "missing field 'y'"),
        (
            "Point[2]",
            "[{x: 1, y: 2}, {x: 3, y: 4, y: 5}]",
            "duplicate field 'y'",
        ),
        (
            "Point[2]",
            "[{x: 1, y: 2}, {x: true, y: 4}]",
            "expected 'int', got 'bool'",
        ),
        (
            "Point[2]",
            "{x: 1, y: 2}",
            "expected 'Point[2]', got 'unknown'",
        ),
    ] {
        for op in ["==", "!="] {
            for (left, right) in [("value", literal), (literal, "value")] {
                for comparison in [
                    format!("{left} {op} {right}"),
                    format!("true || ({left} {op} {right})"),
                ] {
                    let source = format!(
                        "struct Point {{ int x; int y; }}
                     struct Nested {{ Point point; int[2] values; }}
                     contract C() {{
                         function spend({ty} value) {{ require({comparison}); }}
                     }}"
                    );
                    let error = compile(&source).expect_err(&source).to_string();
                    assert!(error.contains(diagnostic), "{source}: {error}");
                }
            }
        }
    }
    let error = compile("contract C() { function spend() { require([1, true] == [1, 2]); } }")
        .expect_err("both operands are literals")
        .to_string();
    assert!(error.contains("expected 'int', got 'bool'"), "{error}");
}

#[test]
fn composite_comparisons_resolve_inferred_locals() {
    let source = "struct Point { int x; int y; }
        contract C() {
            private function helper() { let q = 5; require(q == 5); }
            function compare(Point q, int[2] a) {
                helper();
                let n = 1;
                require([n, 2] == a);
                require(a == [n, 2]);
                require([n, 3] != a);
                require(a != [n, 3]);
                require(q == {x: 1, y: 2});
            }
        }";
    let asm = compile_asm(source);
    assert_eq!(count(&asm, OP_NUMEQUAL), 11, "{asm:?}");
    assert_eq!(
        asm.windows(3)
            .filter(|window| *window == [OP_BOOLAND, OP_NOT, OP_VERIFY])
            .count(),
        2,
        "{asm:?}"
    );
}

#[test]
fn logical_expressions_short_circuit_and_match_truth_tables() {
    // Only the opcodes used by these literal expressions need execution here.
    fn execute(asm: &[String]) -> Vec<i64> {
        let mut stack = Vec::new();
        let mut branches = Vec::new();
        let mut active = true;
        for token in asm {
            match token.as_str() {
                "OP_IF" => {
                    let condition = active && stack.pop().unwrap() != 0;
                    branches.push((active, condition));
                    active = condition;
                }
                "OP_ELSE" => {
                    let (parent, condition) = branches.last().unwrap();
                    active = *parent && !condition;
                }
                "OP_ENDIF" => active = branches.pop().unwrap().0,
                _ if !active => {}
                "OP_0" => stack.push(0),
                "OP_1" => stack.push(1),
                "OP_NOT" => {
                    let value = stack.pop().unwrap();
                    stack.push(i64::from(value == 0));
                }
                "OP_VERIFY" => assert_ne!(stack.pop().unwrap(), 0, "{asm:?}"),
                "OP_NIP" => {
                    stack.remove(stack.len() - 2);
                }
                "OP_NUMEQUAL" | "OP_GREATERTHAN" | "OP_LESSTHAN" | "OP_DIV" => {
                    let right = stack.pop().unwrap();
                    let left = stack.pop().unwrap();
                    stack.push(match token.as_str() {
                        "OP_NUMEQUAL" => i64::from(left == right),
                        "OP_GREATERTHAN" => i64::from(left > right),
                        "OP_LESSTHAN" => i64::from(left < right),
                        _ => left / right,
                    });
                }
                _ => stack.push(
                    token
                        .trim_start_matches("OP_")
                        .parse()
                        .unwrap_or_else(|_| panic!("unexpected token: {token}")),
                ),
            }
        }
        assert!(branches.is_empty());
        stack
    }
    for a in [false, true] {
        for b in [false, true] {
            for c in [false, true] {
                for (expression, expected) in [
                    (format!("{a} && {b}"), a && b),
                    (format!("{a} || {b}"), a || b),
                    (format!("{a} || {b} && !{c}"), a || b && !c),
                    (format!("({a} || {b}) && !{c}"), (a || b) && !c),
                    (format!("!({a} && {b}) || {c}"), !(a && b) || c),
                ] {
                    let asm = compile_asm(&format!("contract C() {{ function compare() {{ require(({expression}) == {expected}); }} }}"));
                    assert_eq!(execute(&asm), [1], "{expression}: {asm:?}");
                }
            }
        }
    }
    for expression in [
        "!(false && 1 / (1 - 1) > 0)",
        "true || 1 / (1 - 1) > 0",
        "!(false && (true || 1 / (1 - 1) > 0))",
        "true || (false && 1 / (1 - 1) > 0)",
        "(1 < 2 && 3 > 2) || false",
        "true || guarded()",
        "!(false && guarded())",
    ] {
        let asm = compile_asm(&format!(
            "contract C() {{ function compare() {{ require({expression}); }} private function guarded() bool {{ require(false); return true; }} }}"
        ));
        assert_eq!(execute(&asm), [1], "{expression}: {asm:?}");
    }
}

#[test]
fn logical_expressions_preserve_calls_bindings_and_spend_abi() {
    let output = compile(
        r#"
contract C(pubkey owner, bytes32 hash) {
    function compare(signature sig, bytes preimage, bool enabled, int amount) {
        bool valid = checkSig(sig, owner) || !enabled && amount > 0;
        valid = valid && (sha256(preimage) == hash || sufficient(amount));
        if (valid && sufficient(amount)) { require(valid); } else { require(!valid); }
        require(checkSigFromStack(sig, owner, hash) || !enabled);
        @allow(offchain-locktime, "an inspection operand")
        require(tx.locktime >= 0 && (amount > 0 || enabled));
        require(sha256(preimage) == hash || checkSig(sig, owner));
        require(sufficient(amount) == (enabled || amount > 0));
    }
    private function sufficient(int amount) bool { return amount > 0 && (amount < 100 || !false); }
}
"#,
    )
    .expect("logical calls and bindings");
    let warnings = common::feature_warnings(&output);
    assert_eq!(warnings.len(), 3, "{warnings:?}");
    assert!(warnings
        .iter()
        .all(|warning| warning.contains("invalid non-empty signature")));
    assert_eq!(output.functions.len(), 1);
    assert_eq!(
        common::arkade_inputs(&output, "compare"),
        ["sig", "preimage", "enabled", "amount"]
    );
    assert_eq!(common::group(&output, "compare").leaves.len(), 1);
    assert_eq!(
        common::witness_names(&output, "compare", "compare"),
        ["operatorSig"]
    );
    assert_eq!(
        common::leaf_asm(&output, "compare", "compare"),
        "<OPERATOR_KEY:compare> OP_CHECKSIG"
    );
    let asm = common::arkade_asm_tokens(&output, "compare");
    assert!(asm.iter().any(|token| token == "OP_IF"));
    assert!(asm.iter().any(|token| token == "OP_INSPECTLOCKTIME"));
    assert!(asm.iter().any(|token| token == OP_CHECKSIGFROMSTACK));
    assert!(asm.iter().all(|token| !token.contains('$')));
    assert!(!asm
        .iter()
        .any(|token| token == "OP_BOOLAND" || token == "OP_BOOLOR"));
}

#[test]
fn logical_operands_require_booleans_even_when_skipped() {
    for expression in [
        "true && 1",
        "0 || false",
        "false && 0x00",
        "true || \"\"",
        "false && number()",
    ] {
        let error = compile(&format!("contract C() {{ function compare() {{ require({expression}); }} private function number() int {{ return 1; }} }}")).expect_err("invalid logical operand").to_string();
        assert!(
            error.contains("logical") && error.contains("expected 'bool'"),
            "{expression}: {error}"
        );
    }
    for expression in ["false && missing", "true || absent()"] {
        let error = compile(&format!("contract C(pubkey key, bytes32 message) {{ function compare(signature sig) {{ require({expression}); }} }}")).expect_err("invalid skipped expression").to_string();
        assert!(
            error.contains("undefined") || error.contains("unknown function"),
            "{expression}: {error}"
        );
    }
    let error = compile("contract C(pubkey owner) { function exit(signature sig) tapscript { require(checkSig(sig, owner) || true); } }").expect_err("compound tapscript expression").to_string();
    assert!(
        error.contains("unsupported compound expression in tapscript"),
        "{error}"
    );
}

#[test]
fn logical_skipped_helpers_do_not_guarantee_spend_enforcement() {
    for expression in [
        "skip && guarded()",
        "skip || guarded()",
        "skip || (skip && guarded())",
    ] {
        let error = compile(&format!("contract C(bool skip) {{ function compare() {{ let value = {expression}; value = !value; }} private function guarded() bool {{ require(true); return true; }} }}")).expect_err("skippable requirement").to_string();
        assert!(
            error.contains("spending path with no require"),
            "{expression}: {error}"
        );
    }
    for expression in ["guarded() && skip", "guarded() || skip"] {
        compile(&format!("contract C(bool skip) {{ function compare() {{ @allow(unused-variable, \"kept\") let value = {expression}; value = !value; }} private function guarded() bool {{ require(true); return true; }} }}")).unwrap_or_else(|error| panic!("{expression}: {error}"));
    }
}

#[test]
fn a_literal_takes_the_type_of_what_it_is_compared_with() {
    let wide = format!("0x{}", "ab".repeat(32));
    let source = |params: &str, literal: &str| {
        format!("struct Point {{ int x; int y; }}\ncontract C({params}) {{ function f() {{ require(value == {literal}); require({literal} != value); }} }}")
    };
    for (params, literal) in [
        ("bytes[2] value", format!("[{wide}, 0x01]")),
        ("Point[2] value", "[{x: 1, y: 2}, {x: 3, y: 4}]".to_string()),
    ] {
        let compiled = arkade_compiler::compile(&source(params, &literal));
        assert!(compiled.is_ok(), "{literal}: {compiled:?}");
    }
    for (params, literal, expected) in [
        (
            "bytes[2] value",
            "[0x01, 5]",
            "element 1: expected 'bytes', got 'int'",
        ),
        (
            "Point[2] value",
            "[{x: 1, y: 2}, {x: true, y: 4}]",
            "element 1, field 'x': expected 'int', got 'bool'",
        ),
        (
            "int[2] value",
            "[1, 2, 3]",
            "expected 2 array elements, got 3",
        ),
    ] {
        let error = arkade_compiler::compile(&source(params, literal))
            .unwrap_err()
            .to_string();
        assert!(error.contains(expected), "{literal}: {error}");
    }
}

#[test]
fn two_compared_literals_need_a_declared_type() {
    for (left, right) in [
        ("[{x: 1, y: 2}]", "[{x: 1, y: 2}]"),
        ("[[{x: 1, y: 2}]]", "[[{x: 1, y: 2}]]"),
        ("[{x: 1, y: 2}]", "[point]"),
    ] {
        let source = format!("struct Point {{ int x; int y; }}\ncontract C(Point point) {{ function f() {{ require({left} == {right}); }} }}");
        let error = arkade_compiler::compile(&source).unwrap_err().to_string();
        assert!(
            error.contains("cannot determine the type of compared literals")
                && !error.contains("'unknown'"),
            "{left} == {right}: {error}"
        );
    }
    let source = "struct Point { int x; int y; }\ncontract C(Point point) { function f() { require(point == [{x: 1, y: 2}]); } }";
    let error = arkade_compiler::compile(source).unwrap_err().to_string();
    assert!(
        error.contains("is not defined between 'Point'")
            && !error.contains("cannot determine the type"),
        "{error}"
    );
}

#[test]
fn a_comparison_takes_its_operands_in_the_cheaper_order_by_its_mirror() {
    for (written, emitted) in [
        ("<", OP_GREATERTHAN),
        ("<=", OP_GREATERTHANOREQUAL),
        (">", OP_LESSTHAN),
        (">=", OP_LESSTHANOREQUAL),
    ] {
        let source = format!(
            "contract C() {{ function compare(int a, int b, int c) {{ require(c * 2 {written} a + b); require(b > 0); }} }}"
        );
        let output = arkade_compiler::compile(&source).unwrap();
        assert_eq!(
            common::arkade_asm_tokens(&output, "compare"),
            [
                "OP_OVER",
                "OP_ADD",
                "OP_ROT",
                "OP_2",
                "OP_MUL",
                emitted,
                "OP_VERIFY",
                "OP_0",
                "OP_GREATERTHAN"
            ],
            "{written}"
        );
    }
}

#[test]
fn a_require_of_a_conjunction_checks_each_part() {
    let asm = |body: &str| {
        let source = format!(
            "contract C() {{ function spend(int x, int y, int z) {{ {body} require(z == 3); }} }}"
        );
        common::arkade_asm_tokens(&arkade_compiler::compile(&source).unwrap(), "spend")
    };
    for (conjunction, parts) in [
        (
            "require(x > 0 && y > 0);",
            "require(x > 0); require(y > 0);",
        ),
        (
            "require(x > 0 && y > 0 && z > 1);",
            "require(x > 0); require(y > 0); require(z > 1);",
        ),
        (
            "require(x > 0 && (y > 0 && z > 1));",
            "require(x > 0); require(y > 0); require(z > 1);",
        ),
        (
            "require(x > 0 && tx.outputs[x].value == y);",
            "require(x > 0); require(tx.outputs[x].value == y);",
        ),
        (
            "if (z > 0) { require(x > 0 && y > 0); }",
            "if (z > 0) { require(x > 0); require(y > 0); }",
        ),
    ] {
        assert_eq!(asm(conjunction), asm(parts), "{conjunction}");
    }
    let checked_else =
        "contract C() { private function fail(int a) int { require(false); return a; }
        function spend(int x, bool skip) { require(skip || fail(x) == 1); } }";
    let tokens = arkade_asm_tokens_of(checked_else);
    assert!(
        contains_tokens(&tokens, &[OP_ELSE, OP_0, OP_VERIFY]),
        "{tokens:?}"
    );
    assert_eq!(
        tokens.last().map(String::as_str),
        Some(OP_ENDIF),
        "{tokens:?}"
    );
}

fn arkade_asm_tokens_of(source: &str) -> Vec<String> {
    common::arkade_asm_tokens(&arkade_compiler::compile(source).unwrap(), "spend")
}

#[test]
fn unoptimized_takes_a_commutative_opcodes_operands_in_source_order() {
    let asm = compile_asm(
        "contract Compare() { function compare(pubkey left, pubkey right) { require(left == right); require(left != right); } }",
    );
    assert!(
        contains_tokens(&asm, &[OP_0, OP_PICK, OP_2, OP_PICK, OP_EQUAL]),
        "{asm:?}"
    );
}
