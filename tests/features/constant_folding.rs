use crate::common::*;
use arkade_compiler::compile;

fn asm(source: &str) -> Vec<String> {
    arkade_asm_tokens(&compile(source).unwrap(), "spend")
}

#[test]
fn loop_indexes_encoding_requirements_and_branches_match_static_code() {
    let source = |body: &str| {
        format!("contract C() {{ function spend(ECPoint[11] batchIC, int[10] rounds, int input, bytes encoded) {{ require(rounds.length == 10); {body} }} }}")
    };
    let looped = source(
        r#"
        for (i, unused) in rounds {
            require(i + 1 < 11);
            require(batchIC[i + 1].x == input);
            require(int2bytes(i + 1, 1) == encoded);
            if (i == 0) { require(batchIC[i + 1].y == input); }
            else { require(batchIC[i + 1].y > input); }
        }
    "#,
    );
    let expanded = (1..=10).map(|index| format!(
        "for (1) {{ require(batchIC[{index}].x == input); require(0x{index:02x} == encoded); require(batchIC[{index}].y {} input); }}",
        if index == 1 { "==" } else { ">" },
    )).collect::<String>();
    let output = compile(&looped).unwrap();
    let expected = compile(&source(&expanded)).unwrap();
    assert_eq!(
        arkade_asm_tokens(&output, "spend"),
        arkade_asm_tokens(&expected, "spend")
    );
    let raw = compile_unoptimized(&looped).unwrap();
    let optimized = arkade_asm_tokens(&output, "spend");
    for opcode in ["OP_NUM2BIN", "OP_IF", "OP_ADD", "OP_LESSTHAN", "OP_WITHIN"] {
        assert!(
            !optimized.iter().any(|token| token == opcode),
            "{opcode}: {optimized:?}"
        );
        // An index known once the loop unrolls is static in every build.
        if opcode == "OP_WITHIN" {
            continue;
        }
        assert!(
            arkade_asm_tokens(&raw, "spend")
                .iter()
                .any(|token| token == opcode),
            "{opcode}"
        );
    }
    assert_eq!(
        arkade_inputs(&output, "spend"),
        ["batchIC", "rounds", "input", "encoded"]
    );
    assert_eq!(group(&output, "spend").leaves.len(), 1);
    assert_eq!(
        leaf_asm(&output, "spend", "spend"),
        leaf_asm(&raw, "spend", "spend")
    );
    assert_eq!(witness_names(&output, "spend", "spend"), ["operatorSig"]);
}

#[test]
fn literal_arithmetic_and_comparisons_fold() {
    for (expression, literal) in [
        ("(2 + 3) * 4 - 1", "19"),
        ("-7 / 2", "-3"),
        ("-7 % 2", "-1"),
        ("-7 >> 1", "-4"),
        ("3 << 4", "48"),
        ("-(-9)", "9"),
        ("-0", "0"),
        ("9223372036854775807 + 1", "9223372036854775808"),
    ] {
        let source = |value: &str| {
            format!("contract C() {{ function spend(int input) {{ require(input == {value}); }} }}")
        };
        assert_eq!(
            asm(&source(expression)),
            asm(&source(literal)),
            "{expression}"
        );
    }
    for condition in [
        "1 + 2 == 3",
        "0 == -0",
        "!(3 < 2)",
        "0xAb == 0xab",
        "false || true",
    ] {
        let source = format!("contract C() {{ function spend() {{ require({condition}); }} }}");
        assert_eq!(asm(&source), ["OP_1"], "{condition}");
    }
}

#[test]
fn literal_locals_and_helper_arguments_fold_like_inline_code() {
    let source = |body: &str| {
        format!("contract C() {{ private function cell(bytes b, int r, int c) bytes {{ return substr(b, r * 9 + c, 1); }} function spend(bytes b, int[3] rows, bytes expected) {{ for (r, unused) in rows {{ {body} }} }} }}")
    };
    let expected = [
        "OP_DUP",
        "OP_11",
        "OP_1",
        "OP_SUBSTR",
        "OP_5",
        "OP_PICK",
        "OP_EQUALVERIFY",
        "OP_DUP",
        "20",
        "OP_1",
        "OP_SUBSTR",
        "OP_5",
        "OP_PICK",
        "OP_EQUALVERIFY",
        "29",
        "OP_1",
        "OP_SUBSTR",
        "OP_4",
        "OP_ROLL",
        "OP_EQUAL",
        "OP_NIP",
        "OP_NIP",
        "OP_NIP",
    ];
    for body in [
        "require(substr(b, (r + 1) * 9 + 2, 1) == expected);",
        "int row = r + 1; require(substr(b, row * 9 + 2, 1) == expected);",
        "require(cell(b, r + 1, 2) == expected);",
        "int row = r + 1; bool wide = row > 9; if (wide) { require(false); } require(cell(b, row, 2) == expected);",
    ] {
        assert_eq!(asm(&source(body)), expected, "{body}");
    }
    // A wide literal is pushed once and read from its binding.
    let tokens = asm("contract C() { function spend(int input) { let q = 2147483648; require(input * q > q); } }");
    assert_eq!(
        tokens.iter().filter(|token| *token == "2147483648").count(),
        1,
        "{tokens:?}"
    );
    // A literal index opens only the element it names, without a runtime bounds check.
    let tokens = asm("contract C() { private function at(int[3] xs, int k) int { return xs[k]; } function spend(int[3] rows, int input) { let k = 1 + 1; require(at(rows, k) == input); } }");
    assert!(
        !tokens.iter().any(|token| token == "OP_WITHIN"),
        "{tokens:?}"
    );
}

#[test]
fn a_literal_of_up_to_three_bytes_is_pushed_at_each_use() {
    let tokens = asm("contract C() { function spend(int a, int b) { require(a + b > 1000); require(b - a < 1000); } }");
    assert_eq!(
        tokens.join(" "),
        "OP_2DUP OP_ADD 1000 OP_GREATERTHAN OP_VERIFY OP_SUB 1000 OP_LESSTHAN"
    );
}

#[test]
fn reassigned_locals_and_parameters_stay_bound() {
    for (body, helper) in [
        ("int row = r + 1; row = row + input; require(substr(b, row * 9 + 2, 1) == expected);", "return r + n;"),
        ("int row = r + 1; if (input > 0) { row = input; } require(substr(b, row * 9 + 2, 1) == expected);", "return r + n;"),
        ("int row = r + 1; for (2) { if (input > 0) { row = row + 1; } } require(substr(b, row * 9 + 2, 1) == expected);", "return r + n;"),
        ("require(substr(b, shift(r + 1, input) * 9 + 2, 1) == expected);", "if (n > 0) { r = r + n; } return r;"),
    ] {
        let source = format!("contract C() {{ private function shift(int r, int n) int {{ {helper} }} function spend(bytes b, int[3] rows, int input, bytes expected) {{ for (r, unused) in rows {{ {body} }} }} }}");
        let tokens = asm(&source);
        assert_eq!(
            tokens.iter().filter(|token| *token == "OP_MUL").count(),
            3,
            "{body}: {tokens:?}"
        );
        compile_unoptimized(&source).unwrap();
    }
}

#[test]
fn repeated_wide_literals_are_pushed_once_when_optimizing() {
    const Q: &str = "21888242871839275222246405745257275088548364400416034343698204186575808495617";
    // Eight squarings take 290 bytes with a push of Q in each, and 69 with Q bound below `a`.
    let source = format!("contract C() {{ const int Q = {Q}; function spend(int x, int y) {{ int a = x; for (8) {{ a = a * a % Q; }} require(a == y); }} }}");
    let mut expected = vec!["OP_DUP", "OP_MUL", Q, "OP_SWAP", "OP_OVER", "OP_MOD"];
    expected.extend(["OP_DUP", "OP_MUL", "OP_OVER", "OP_MOD"].repeat(6));
    expected.extend(["OP_DUP", "OP_MUL", "OP_SWAP", "OP_MOD", "OP_NUMEQUAL"]);
    assert_eq!(asm(&source), expected);
    let unoptimized = arkade_asm_tokens(&compile_unoptimized(&source).unwrap(), "spend");
    assert_eq!(unoptimized.iter().filter(|token| *token == Q).count(), 8);
    // Static helpers, which include library functions, read the binding too.
    let tokens = asm(&format!("contract C() {{ const int Q = {Q}; static function square(int a) int {{ return a * a % Q; }} function spend(int x, int y) {{ require(square(square(x)) == y); require(square(y) != Q); }} }}"));
    assert_eq!(
        tokens.iter().filter(|token| *token == Q).count(),
        1,
        "{tokens:?}"
    );
    // A binding that would take the stack past the VM limit is left out.
    let tokens = asm(&format!("contract C() {{ function spend(int[999] xs) {{ require(xs[0] == {Q}); require(xs[1] == {Q}); require(xs[2] == {Q}); }} }}"));
    assert_eq!(tokens.iter().filter(|token| *token == Q).count(), 3);
    // Whether to bind a literal is decided by bytes: no longer than the 52 of four pushes.
    let output = compile("contract C() { function spend(int a, int b, int c) { require(a < b + 8388608); require(c - a != b); require(c > a - 8388608); require(c - a != b); if (c == a) { require(a != 8388608); } require(c > a - 8388608); } }").unwrap();
    let costs = &output.functions[0].arkade.as_ref().unwrap().costs;
    let bytes = costs
        .iter()
        .find(|cost| cost.name == "script bytes (min)")
        .unwrap();
    assert!(bytes.used <= 52, "{}", bytes.used);
}

#[test]
fn int2bytes_preserves_sign_padding_and_boundaries() {
    for (value, width, bytes) in [
        ("0", 0, ""),
        ("0", 2, "0000"),
        ("1", 1, "01"),
        ("127", 1, "7f"),
        ("128", 2, "8000"),
        ("255", 2, "ff00"),
        ("-1", 1, "81"),
        ("-1", 2, "0180"),
        ("-127", 1, "ff"),
        ("-128", 2, "8080"),
        ("-255", 3, "ff0080"),
        ("-0", 1, "00"),
        (
            "-170141183460469231731687303715884105728",
            17,
            "0000000000000000000000000000008080",
        ),
    ] {
        let source = |value: &str| {
            format!("contract C() {{ function spend(bytes expected) {{ require({value} == expected); }} }}")
        };
        assert_eq!(
            asm(&source(&format!("int2bytes({value}, {width})"))),
            asm(&source(&if bytes.is_empty() {
                "\"\"".to_string()
            } else {
                format!("0x{bytes}")
            })),
            "{value}, {width}"
        );
    }
    let source = "contract C() { function spend(bytes expected) { require(int2bytes(-1, 520) == expected); } }";
    let tokens = asm(source);
    assert!(
        tokens.iter().any(|token| token == "OP_NUM2BIN"),
        "{tokens:?}"
    );
    assert_eq!(tokens, ["OP_1NEGATE", "520", "OP_NUM2BIN", "OP_EQUAL"]);
}

#[test]
fn invalid_or_unrepresentable_arithmetic_and_encoding_stays_at_runtime() {
    for (expression, opcode) in [
        ("170141183460469231731687303715884105727 + 1", "OP_1ADD"),
        ("int2bytes(128, 1)", "OP_NUM2BIN"),
        ("int2bytes(-128, 1)", "OP_NUM2BIN"),
        ("int2bytes(1, 0)", "OP_NUM2BIN"),
    ] {
        let ty = if expression.starts_with("int2bytes") {
            "bytes"
        } else {
            "int"
        };
        let source = format!("contract C() {{ function spend({ty} expected) {{ require({expression} == expected); }} }}");
        assert!(
            asm(&source).iter().any(|token| token == opcode),
            "{expression}"
        );
    }
    for (expression, opcode) in [
        ("1 / (i - i)", "OP_DIV"),
        ("1 % (i - i)", "OP_MOD"),
        ("1 << (i - 1)", "OP_LSHIFT"),
    ] {
        let source = format!("contract C() {{ function spend(int[1] rounds, int expected) {{ for (i, unused) in rounds {{ require({expression} == expected); }} }} }}");
        assert!(
            asm(&source).iter().any(|token| token == opcode),
            "{expression}"
        );
    }
    for expression in ["1 / 0", "1 % 0", "1 << -1"] {
        let source = format!("contract C() {{ function spend(int expected) {{ require({expression} == expected); }} }}");
        assert!(compile(&source).is_err());
        assert!(compile_unoptimized(&source).is_err());
    }
    for condition in ["1 + 1 == 3", "int2bytes(1, 1) == 0x02"] {
        let source = format!("contract C() {{ function spend() {{ require({condition}); }} }}");
        let error = compile(&source).expect_err(condition).to_string();
        assert!(
            error.contains("require always fails"),
            "{condition}: {error}"
        );
    }
}

#[test]
fn static_indexes_cover_reads_writes_nested_arrays_and_helper_arguments() {
    for (body, expected) in [
        (
            "require(values[1 + 1] == input);",
            "require(values[2] == input);",
        ),
        (
            "values[1 + 1] = input; require(values[2] == input);",
            "values[2] = input; require(values[2] == input);",
        ),
        (
            "require(value.points[1 + 1].x == input);",
            "require(value.points[2].x == input);",
        ),
        (
            "value.points[1 + 1].y = input; require(value.points[2].y == input);",
            "value.points[2].y = input; require(value.points[2].y == input);",
        ),
        (
            "require(identity(values[1 + 1]) == input);",
            "require(identity(values[2]) == input);",
        ),
        (
            "require(values[values.length - 1] == input);",
            "require(values[2] == input);",
        ),
    ] {
        let source = |body: &str| {
            format!("struct Data {{ ECPoint[3] points; }} contract C() {{ private function identity(int n) int {{ return n; }} function spend(int[3] values, Data value, int input) {{ require(values[0] == input); require(value.points[0].x == input); {body} }} }}")
        };
        assert_eq!(asm(&source(body)), asm(&source(expected)), "{body}");
    }
    let runtime = asm("contract C() { function spend(int[3] values, int index, int input) { require(values[index + 1] == input); } }");
    assert!(runtime.iter().any(|token| token == "OP_WITHIN"));
}

#[test]
fn mixed_nested_indexes_and_length_fields_keep_their_layout() {
    for (body, expected) in [
        ("require(rows[1 + 1].values[1 + 1] == input);", "require(rows[2].values[2] == input);"),
        ("require(rows[index].values[1 + 1] == input);", "require(rows[index].values[2] == input);"),
        ("rows[1 + 1].values[index] = input; require(rows[2].values[index] == input);", "rows[2].values[index] = input; require(rows[2].values[index] == input);"),
        ("require(rows[1 + 1].length == input);", "require(rows[2].length == input);"),
        ("rows[1 + 1] = {length: input, values: [1, 2, input]}; require(rows[2].length == input);", "rows[2] = {length: input, values: [1, 2, input]}; require(rows[2].length == input);"),
    ] {
        let source = |body: &str| format!("struct Row {{ int length; int[3] values; }} contract C() {{ function spend(Row[3] rows, int index, int input) {{ require(index >= 0); {body} }} }}");
        assert_eq!(asm(&source(body)), asm(&source(expected)), "{body}");
    }
    let source = "struct Row { int length; int[2] values; } contract C(Row state) { function spend(int expected) { require(state.length == expected); require(state.values.length - 1 == expected); } }";
    let tokens = asm(source);
    assert!(tokens.iter().any(|token| token == "<state.length>"));
    assert!(!tokens.iter().any(|token| token == "OP_SUB"));
}

#[test]
fn computed_out_of_range_indexes_fail_for_reads_and_writes() {
    for body in [
        "require(values[1 + 2] == input);",
        "values[1 + 2] = input; require(true);",
        "require(values[1 - 2] == input);",
        "values[1 - 2] = input; require(true);",
        "require(value.points[1 + 2].x == input);",
        "value.points[1 - 2].y = input; require(true);",
        "for (i, x) in values { require(values[i + 1] == input); }",
        "require(identity(values[1 + 2]) == input);",
        "let k = 1 + 2; require(values[k] == input);",
        "for (i, x) in values { let k = i + 1; if (x > input) { require(values[k] == input); } }",
        "require(at(values, 3) == input);",
        "let k = 0 - 1; require(at(values, k) == input);",
    ] {
        let source = format!("struct Data {{ ECPoint[3] points; }} contract C() {{ private function identity(int n) int {{ return n; }} private function at(int[3] xs, int k) int {{ return xs[k]; }} function spend(int[3] values, Data value, int input) {{ require(values[0] == input); require(value.points[0].x == input); {body} }} }}");
        let error = compile(&source).unwrap_err().to_string();
        assert!(error.contains("out of range"), "{body}: {error}");
        let raw_error = compile_unoptimized(&source).unwrap_err().to_string();
        assert!(raw_error.contains("out of range"), "{body}: {raw_error}");
    }
}

#[test]
fn constant_index_diagnostics_are_independent_of_optimization() {
    for index in [
        "1 + 2",
        "1 - 2",
        "values.length",
        "-(1 + 1)",
        "(1 << 2) - 1",
    ] {
        let source = format!("contract C() {{ function spend(int[3] values, int input) {{ require(values[{index}] == input); }} }}");
        let optimized = compile(&source).unwrap_err().to_string();
        let raw = compile_unoptimized(&source).unwrap_err().to_string();
        assert_eq!(optimized, raw, "{index}");
        let files = [("main.ark".to_string(), source.clone())].into();
        let diagnostics = arkade_compiler::check("main.ark", &files);
        let diagnostic = diagnostics
            .iter()
            .find(|diagnostic| diagnostic.message.contains("out of range"))
            .unwrap();
        let span = diagnostic.span.unwrap();
        assert_eq!(&source[span.start..span.end], index);
    }
    let read = |index: &str| {
        let source = format!("contract C() {{ function spend(int[3] values, int input) {{ require(values[{index}] == input); }} }}");
        arkade_asm_tokens(&compile_unoptimized(&source).unwrap(), "spend")
    };
    assert_eq!(read("1 + 1"), read("2"));
}

#[test]
fn unrolled_index_validation_skips_dead_branches_and_returned_iterations_in_both_modes() {
    for body in [
        "for (i, unused) in values { if (i < 3) { require(true); } else { require(values[i + 1] == input); } }",
        "for (i, unused) in values { if (i >= 3) { require(values[i + 1] == input); } else { require(true); } }",
        "require(helper(values, input) == input);",
        "require(true || bad(values, input));",
        "require(guarded(values, 3) == input);",
        "require(late(values, 3) == input);",
        "require(total(values) == input);",
        "for (i, unused) in values { let j = i + 1; if (input > 0 && j < 3) { require(values[j] == input); } } require(input > 0);",
        "for (i, unused) in values { let j = i + 1; if (input > 0 && j < 3 && values[j] == input) { require(input > 1); } } require(input > 0);",
        "for (i, unused) in values { let j = i + 1; if (input > 0 || j >= 3) { require(input > 0); } else { require(values[j] == input); } }",
    ] {
        let source = format!("contract C() {{ private function guarded(int[3] values, int k) int {{ if (k < 3) {{ return values[k]; }} return 0; }} private function late(int[3] values, int k) int {{ if (k >= 3) {{ return 0; }} return values[k]; }} private function total(int[3] values) int {{ int t = 0; for (i, unused) in values {{ let j = i + 1; if (j == 3) {{ return t; }} t = t + values[j]; }} return t; }} private function helper(int[3] values, int input) int {{ for (i, unused) in values {{ if (i == 0) {{ return input; }} require(values[i + 1] == input); }} return 0; }} private function bad(int[3] values, int input) bool {{ for (i, unused) in values {{ require(values[i + 1] == input); }} return true; }} function spend(int[3] values, int input) {{ {body} }} }}");
        compile(&source).unwrap();
        compile_unoptimized(&source).unwrap();
    }
}

#[test]
fn unoptimized_builds_check_unrolled_indexes_past_the_end_of_removed_code_at_runtime() {
    // Index 3 is past the end of each array only in code folding removes: a branch whose
    // condition becomes false, and the iterations after an unconditional return.
    let check = ["OP_0", "OP_3", "OP_WITHIN", "OP_VERIFY"];
    for access in [
        "t = t + xs[i];",
        "t = t + ps[i].b;",
        "int[3] ys = [1, 2, 3]; ys[i] = t; t = t + ys[0];",
        "W[3] wl = ws; P q = {a: t, b: t}; wl[i].p = q; t = t + wl[0].p.a;",
        "W[3] wl = ws; wl[i].vals = ws[0].vals; t = t + wl[0].vals[1];",
    ] {
        let source = format!("struct P {{ int a; int b; }} struct W {{ P p; int[2] vals; }} contract C(int[3] xs, P[3] ps, W[3] ws) {{ const int K = 1; private function f(int t) int {{ int[4] quad = [1, 2, 3, 4]; for (i, z) in quad {{ if (K == 1) {{ return t + z; }} {access} }} return 0; }} function branch(int v, int lo, int hi) {{ int[4] quad = [1, 2, 3, 4]; int t = v; for (i, z) in quad {{ if (i < xs.length) {{ {access} }} else {{ t = t + z; }} }} require(t >= lo); require(t <= hi); }} function returned(int v, int lo, int hi) {{ int t = f(v); require(t >= lo); require(t <= hi); }} }}");
        let optimized = compile(&source).unwrap();
        let raw = compile_unoptimized(&source).unwrap();
        if access.contains("xs[i]") {
            let tokens = arkade_asm_tokens(&raw, "branch").join(" ");
            // An index within the array reads its element; the one past the end is checked.
            assert!(tokens.contains("OP_IF <xs.0> OP_ADD"), "{tokens}");
            let read = format!("OP_3 {} <xs.2> <xs.1> <xs.0> OP_3 OP_PICK", check.join(" "));
            assert!(tokens.contains(&read), "{tokens}");
        }
        for function in ["branch", "returned"] {
            let tokens = arkade_asm_tokens(&raw, function);
            assert!(
                tokens
                    .windows(check.len() + 1)
                    .any(
                        |window| matches!(window[0].as_str(), "3" | "OP_3") && window[1..] == check
                    ),
                "{access} {function}: {tokens:?}"
            );
            assert!(!arkade_asm_tokens(&optimized, function)
                .windows(check.len())
                .any(|window| window == check));
            assert_eq!(group(&raw, function).leaves.len(), 1);
            assert_eq!(
                leaf_asm(&raw, function, function),
                leaf_asm(&optimized, function, function)
            );
            assert_eq!(witness_names(&raw, function, function), ["operatorSig"]);
        }
    }
}

#[test]
fn static_branches_preserve_scopes_and_deferred_initialization() {
    for (body, expected) in [
        (
            "if (1 < 2) { let n = input; require(n > 0); } else { require(false); }",
            "for (1) { let n = input; require(n > 0); }",
        ),
        (
            "if (1 > 2) { require(false); } else { let n = input; require(n > 0); }",
            "for (1) { let n = input; require(n > 0); }",
        ),
        (
            "int n; if (1 < 2) { n = input; } else { n = 9; } require(n > 0);",
            "int n; for (1) { n = input; } require(n > 0);",
        ),
        (
            "int n; if (1 > 2) { n = 9; } else { n = input; } require(n > 0);",
            "int n; for (1) { n = input; } require(n > 0);",
        ),
        (
            "if (false) { require(input == 0); } require(input > 0);",
            "require(input > 0);",
        ),
    ] {
        let source =
            |body: &str| format!("contract C() {{ function spend(int input) {{ {body} }} }}");
        assert_eq!(asm(&source(body)), asm(&source(expected)), "{body}");
    }
}

#[test]
fn short_circuit_folding_preserves_executed_helpers() {
    for (condition, called) in [
        ("false && verify(input)", false),
        ("true || verify(input)", false),
        ("true && verify(input)", true),
        ("false || verify(input)", true),
        ("verify(input) || true", true),
        ("verify(input) && false", true),
        ("verify(input) && false && verify(input + 1)", true),
    ] {
        for statement in [
            format!("require(({condition}) || input == 7);"),
            format!("if ({condition}) {{ require(input != 0); }} else {{ require(input != 1); }}"),
        ] {
            let source = format!("contract C() {{ private function verify(int input) bool {{ require(input > 0); return true; }} function spend(int input) {{ {statement} }} }}");
            let tokens = asm(&source);
            assert_eq!(
                tokens.iter().any(|token| token == "OP_GREATERTHAN"),
                called,
                "{statement}: {tokens:?}"
            );
        }
    }
    for source in [
        "contract C() { function spend() { if (true) { require(true); } else { require(missing == 0); } } }",
        "contract C() { function spend() { require(true || (1 + false == 0)); } }",
    ] {
        assert!(compile(source).is_err(), "invalid dead code must still be validated");
    }
}

#[test]
fn short_circuit_skips_indexes_that_become_invalid_after_unrolling() {
    for condition in [
        "i < 2 || values[i + 2] == input",
        "!(i >= 2 && values[i + 2] == input)",
        "true && (i < 2 || values[i + 2] == input)",
        "false || !(i >= 2 && values[i + 2] == input)",
    ] {
        let source = format!("contract C() {{ function spend(int[2] values, int input) {{ for (i, unused) in values {{ require({condition}); }} }} }}");
        compile_unoptimized(&source).unwrap();
        let tokens = asm(&source);
        assert!(
            !tokens
                .iter()
                .any(|token| token == "OP_IF" || token == "OP_PICK"),
            "{condition}: {tokens:?}"
        );
    }
    for condition in [
        "i < 2 && values[i + 2] == input",
        "i >= 2 || values[i + 2] == input",
    ] {
        let source = format!("contract C() {{ function spend(int[2] values, int input) {{ for (i, unused) in values {{ require({condition}); }} }} }}");
        assert!(
            compile(&source)
                .unwrap_err()
                .to_string()
                .contains("out of range"),
            "{condition}"
        );
    }
}

#[test]
fn static_conditions_in_helpers_and_nested_loops_keep_return_bookkeeping() {
    for body in [
        "if (1 < 2) { return input; } else { return 9; }",
        "if (1 > 2) { return 9; } return input;",
        "int[2] values = [7, 9]; for (i, v) in values { if (i == 1) { return input; } } return 0;",
        "int[2] values = [7, 9]; for (i, v) in values { for (j, w) in values { if (i + j == 2) { return input; } } } return 0;",
        "int n; if (true) { n = input; } else { return 9; } return n;",
    ] {
        let source = format!("contract C() {{ private function helper(int input) int {{ {body} }} function spend(int input) {{ require(helper(input) == input); }} }}");
        compile(&source).unwrap();
        compile_unoptimized(&source).unwrap();
    }
}

#[test]
fn optimization_preserves_numeric_execution_across_scopes_and_returns() {
    // Execute the numeric subset used here to compare both lowering paths on real stacks.
    fn execute(tokens: &[String], mut stack: Vec<i128>) -> bool {
        let mut branches = Vec::new();
        let mut active = true;
        for token in tokens {
            match token.as_str() {
                "OP_IF" | "OP_NOTIF" => {
                    let condition = active && (stack.pop().unwrap() != 0) == (token == "OP_IF");
                    branches.push((active, condition));
                    active = condition;
                }
                "OP_ELSE" => {
                    let (parent, condition) = branches.last().unwrap();
                    active = *parent && !condition;
                }
                "OP_ENDIF" => active = branches.pop().unwrap().0,
                _ if !active => {}
                "OP_VERIFY" => {
                    if stack.pop().unwrap() == 0 {
                        return false;
                    }
                }
                "OP_DUP" => stack.push(*stack.last().unwrap()),
                "OP_OVER" => stack.push(stack[stack.len() - 2]),
                "OP_DROP" => {
                    stack.pop().unwrap();
                }
                "OP_2DROP" => {
                    stack.pop().unwrap();
                    stack.pop().unwrap();
                }
                "OP_NIP" => {
                    stack.remove(stack.len() - 2);
                }
                "OP_2DUP" | "OP_3DUP" | "OP_2OVER" => {
                    let (from, count) = match token.as_str() {
                        "OP_2DUP" => (2, 2),
                        "OP_3DUP" => (3, 3),
                        _ => (4, 2),
                    };
                    let start = stack.len() - from;
                    stack.extend_from_within(start..start + count);
                }
                "OP_2SWAP" | "OP_2ROT" => {
                    let start = stack.len() - if token == "OP_2SWAP" { 4 } else { 6 };
                    let moved = stack.drain(start..start + 2).collect::<Vec<_>>();
                    stack.extend(moved);
                }
                "OP_SWAP" => {
                    let length = stack.len();
                    stack.swap(length - 1, length - 2);
                }
                "OP_ROT" => {
                    let value = stack.remove(stack.len() - 3);
                    stack.push(value);
                }
                "OP_PICK" | "OP_ROLL" | "OP_PUT" => {
                    let depth = usize::try_from(stack.pop().unwrap()).unwrap();
                    let value = (token == "OP_PUT").then(|| stack.pop().unwrap());
                    let slot = stack.len() - depth - 1;
                    if let Some(value) = value {
                        stack[slot] = value;
                    } else {
                        let value = if token == "OP_ROLL" {
                            stack.remove(slot)
                        } else {
                            stack[slot]
                        };
                        stack.push(value);
                    }
                }
                "OP_NOT" | "OP_0NOTEQUAL" | "OP_NEGATE" | "OP_1ADD" => {
                    let value = stack.pop().unwrap();
                    stack.push(match token.as_str() {
                        "OP_NOT" => i128::from(value == 0),
                        "OP_0NOTEQUAL" => i128::from(value != 0),
                        "OP_NEGATE" => -value,
                        _ => value + 1,
                    });
                }
                "OP_WITHIN" => {
                    let max = stack.pop().unwrap();
                    let min = stack.pop().unwrap();
                    let value = stack.pop().unwrap();
                    stack.push(i128::from(min <= value && value < max));
                }
                "OP_ADD"
                | "OP_SUB"
                | "OP_MUL"
                | "OP_MOD"
                | "OP_EQUAL"
                | "OP_EQUALVERIFY"
                | "OP_NUMEQUAL"
                | "OP_NUMEQUALVERIFY"
                | "OP_GREATERTHAN"
                | "OP_GREATERTHANOREQUAL"
                | "OP_LESSTHAN"
                | "OP_LESSTHANOREQUAL" => {
                    let right = stack.pop().unwrap();
                    let left = stack.pop().unwrap();
                    let value = match token.as_str() {
                        "OP_ADD" => left + right,
                        "OP_SUB" => left - right,
                        "OP_MUL" => left * right,
                        "OP_MOD" => left % right,
                        "OP_GREATERTHAN" => i128::from(left > right),
                        "OP_GREATERTHANOREQUAL" => i128::from(left >= right),
                        "OP_LESSTHAN" => i128::from(left < right),
                        "OP_LESSTHANOREQUAL" => i128::from(left <= right),
                        _ => i128::from(left == right),
                    };
                    if token.ends_with("VERIFY") {
                        if value == 0 {
                            return false;
                        }
                    } else {
                        stack.push(value);
                    }
                }
                _ => stack.push(
                    token
                        .strip_prefix("OP_")
                        .unwrap_or(token)
                        .parse()
                        .unwrap_or_else(|_| panic!("unsupported opcode {token}")),
                ),
            }
        }
        assert!(branches.is_empty());
        stack == [1]
    }
    for (body, helper) in [
        "int n; if (1 < 2) { n = input; } else { n = 9; } require(n == input);",
        "let n = input; if (true) { let scoped = n + 1; n = scoped; } else { n = 0; } require(n == input + 1);",
        "int[3] values = [7, 9, 11]; values[1 + 1] = input; require(values[2] == input);",
        "int[3] values = [7, 9, 11]; require(values[input % 3] > 0);",
        "int total = 0; int[3] values = [1, 2, 3]; for (i, v) in values { for (j, unused) in values { if (i == 0) { total = total + input; } else { total = total + v; } require(j + 1 < 4); } } require(total == 3 * input + 15);",
        "if (choose) { require(helper(input, choose) == input + 1); } else { require(helper(input, choose) == input + 2); }",
        "let k = 2; int n = input; if (choose) { n = n + k; } else { n = n + k * k; } require(n > input);",
        "let k = 2; int n = input; for (i) in 1..3 { n = n + i * k; } require(n == input + 6);",
        "require(helper(input, true) == input + 1); require(helper(input, false) == input + 2);",
        "int[3] values = [7, 9, 11]; let n = input; for (i, v) in values { let j = i + 1; if (choose && j < 3 && values[j] > 8) { n = n + values[j]; } else { n = n + 1; } } require(n > input);",
        "if (choose) { require(input + 100000000000000000 > 99999999999999990); } else { require(100000000000000000 - input > 99999999999999990); } require(input + 100000000000000000 < 100000000000000010);",
        "int n = input; for (i) in 0..3 { if (choose) { n = n + 100000000000000000; } else { n = n - 100000000000000000; } } if (choose) { require(n - input == 300000000000000000); } else { require(input - n == 300000000000000000); }",
    ].map(|body| (body, r#"
                int[2] values = [7, 9];
                for (i, v) in values { for (j, w) in values {
                    if (i + j == 1) { if (choose) { return input + 1; } else { return input + 2; } }
                } }
                return 0;
    "#)).into_iter().chain([
        ("require(helper(input, choose) == input);", "int n; if (choose) { if (true) { return input; } else { n = 9; } } else { n = input; } return n;"),
        ("require(helper(input, choose) == input);", "int n; if (choose) { n = input; } else { if (false) { n = 9; } else { return input; } } return n;"),
        ("require(helper(input, choose) == input);", "int n; if (choose) { for (2) { if (true) { return input; } else { n = 9; } } } else { n = input; } return n;"),
        ("require(helper(input, choose) == input);", "int n; int[2] values = [7, 9]; if (choose) { for (i, v) in values { if (i == 1) { return input; } else { n = input; } } } else { n = input; } return n;"),
        ("require(helper(input, choose) == input);", "ECPoint n; if (choose) { if (true) { return input; } else { n = {x: input, y: 9}; } } else { n = {x: input, y: 9}; } return n.x;"),
        ("require(helper(input, choose) - input + 1 == 100000000000000001);", "if (choose) { return input + 100000000000000000; } int[2] values = [7, 9]; for (i, v) in values { if (i == 1) { return 100000000000000000 + input; } } return 0;"),
    ]) {
        let source = format!(r#"contract C() {{
            private function helper(int input, bool choose) int {{
                {helper}
            }}
            function spend(int input, bool choose) {{
                require(choose == choose);
                {body}
                if (choose) {{ require(input > 0); }} else {{ require(input <= 0); }}
            }}
        }}"#);
        let optimized = asm(&source);
        let raw = arkade_asm_tokens(&compile_unoptimized(&source).unwrap(), "spend");
        for input in -3..=3 {
            for choose in [0, 1] {
                let witness = vec![choose, input];
                let expected = choose == i128::from(input > 0)
                    && (!body.contains("values[input % 3]") || input % 3 >= 0);
                assert_eq!(execute(&optimized, witness.clone()), expected, "optimized: input={input}, choose={choose}: {body}");
                assert_eq!(execute(&raw, witness), expected, "unoptimized: input={input}, choose={choose}: {body}");
            }
        }
    }
}

#[test]
fn folding_keeps_byte_size_failures_and_concatenation() {
    let source = "contract C() { function spend(bytes expected) { require(bytes32(int2bytes(1, 1)) == expected); } }";
    assert!(asm(source)
        .windows(3)
        .any(|tokens| tokens == ["OP_1", "32", "OP_EQUALVERIFY"]));
    let oversized = "00".repeat(521);
    let source = format!(
        "contract C() {{ function spend() {{ require(0x{oversized} == 0x{oversized}); }} }}"
    );
    let error = arkade_compiler::compile(&source).unwrap_err().to_string();
    assert!(
        error.contains("above the VM element limit of 520"),
        "{error}"
    );
    let source =
        "contract C() { function spend(bytes expected) { require(0x01 + 0x02 == expected); } }";
    assert!(asm(source).iter().any(|token| token == "0x0102"));
}

#[test]
fn an_arkade_script_that_only_checks_its_witness_is_not_empty() {
    for body in ["require(b);", "require(1 < 2); require((0 < 1 || b) && b);"] {
        let source = format!("contract C() {{ function spend(bool b) {{ {body} }} }}");
        assert_eq!(
            asm(&source),
            ["OP_DUP", "OP_0NOTEQUAL", "OP_OVER", "OP_EQUALVERIFY"],
            "{body}"
        );
    }
}

#[test]
fn a_pruned_return_leaves_no_return_guard() {
    let source = |dead: &str| {
        format!("contract C() {{ private function f(int x) int {{ {dead} require(x > 0); if (x > 5) {{ return 1; }} return 0; }} function spend(int x) {{ require(f(x) == 1); }} }}")
    };
    assert_eq!(asm(&source("if (1 > 2) { return 7; }")), asm(&source("")));
}

#[test]
fn a_pruned_return_in_a_loop_leaves_no_iteration_guard() {
    let source = |dead: &str| {
        format!("contract C() {{ private function f(int[3] xs, int x) int {{ for (i, v) in xs {{ {dead} require(v != x); }} if (x > 5) {{ return 1; }} return 0; }} function spend(int[3] xs, int x) {{ require(f(xs, x) == 1); }} }}")
    };
    assert_eq!(asm(&source("if (1 > 2) { return 7; }")), asm(&source("")));
}

#[test]
fn bytes_cheaper_to_compute_than_to_push_are_computed() {
    let source = "contract C() { const bytes32 FREE = 0x0000000000000000000000000000000000000000000000000000000000000000;
        function spend(bytes state) { require(state == FREE + FREE + FREE + FREE); } }";
    let tokens = arkade_asm_tokens(&compile(source).unwrap(), "spend");
    assert!(
        tokens.iter().all(|token| token.len() <= 2 + 64),
        "{tokens:?}"
    );
    assert_eq!(
        tokens.iter().filter(|token| *token == "OP_CAT").count(),
        3,
        "{tokens:?}"
    );
}

#[test]
fn bytes_kept_computed_go_once_their_use_folds() {
    let source = "contract C() { const bytes32 FREE = 0x0000000000000000000000000000000000000000000000000000000000000000;
        function spend(int a) { require(FREE + FREE + FREE + FREE == FREE + FREE + FREE + FREE); require(a == 1); } }";
    let tokens = arkade_asm_tokens(&compile(source).unwrap(), "spend");
    assert!(!tokens.iter().any(|token| token == "OP_CAT"), "{tokens:?}");
}

#[test]
fn a_require_that_fails_on_every_spend_is_rejected() {
    let source = |body: &str| {
        format!(
            "contract C(pubkey o) {{ const int K = 3;
             private function three() int {{ return 3; }}
             function spend(int x, signature s) {{ {body} require(x != three()); require(checkSig(s, o)); }} }}"
        )
    };
    for body in [
        "require(1 > 2);",
        "require(false);",
        "require(K > 5);",
        "int a = 2; int b = a + 1; require(b == 4);",
        "require(three() == 4);",
        "if (K == 3) { require(x > 0); require(K == 4); }",
        "require(sha256(0x01) == sha256(0x02));",
        "require(hash160(0x01) == ripemd160(0x01));",
        "require(sha256(0x01) != sha256(0x01));",
    ] {
        for compile in [compile, compile_unoptimized] {
            let error = compile(&source(body)).expect_err(body).to_string();
            assert!(error.contains("require always fails"), "{body}: {error}");
        }
    }
    for body in [
        "require(1 < 2);",
        "if (x > 0) { require(false); }",
        "if (x > 0) { require(x > 1); } else { require(false); }",
    ] {
        assert!(compile(&source(body)).is_ok(), "{body}");
    }
}

#[test]
fn an_identity_on_a_computed_number_leaves_the_number() {
    let source = |condition: &str| {
        format!("contract C() {{ function spend(int x, int y) {{ require({condition}); }} }}")
    };
    for (identity, number) in [
        ("(x + 1) + 0 == y", "x + 1 == y"),
        ("0 + (x + 1) == y", "x + 1 == y"),
        ("(x + 1) - 0 == y", "x + 1 == y"),
        ("(x + 1) * 1 == y", "x + 1 == y"),
        ("1 * (x + 1) == y", "x + 1 == y"),
        ("(x + 1) / 1 == y", "x + 1 == y"),
    ] {
        assert_eq!(asm(&source(identity)), asm(&source(number)), "{identity}");
    }
    for (zero, opcode) in [
        ("require((x + 1) * 0 == y);", "OP_MUL"),
        ("int a = x + 1; require(a - a == y);", "OP_SUB"),
    ] {
        let source = format!("contract C() {{ function spend(int x, int y) {{ {zero} }} }}");
        let tokens = asm(&source);
        assert!(
            !tokens.iter().any(|token| token == opcode),
            "{zero}: {tokens:?}"
        );
    }
    // A witness number is checked by the opcode that takes it, so the opcode stays.
    for kept in ["x + 0 == y", "x * 1 == y", "x * 0 == y", "x - x == y"] {
        assert!(
            asm(&source(kept)).len() > asm(&source("x == y")).len(),
            "{kept}"
        );
    }
}

#[test]
fn a_require_on_hashes_and_byte_operations_of_constants_folds() {
    let source = |body: &str| {
        format!("contract C() {{ function spend(int x) {{ {body} require(x == 7); }} }}")
    };
    for holds in [
        "require(sha256(0x01) != sha256(0x02));",
        "require(hash256(0x01) != sha256(0x01));",
        "require(sha256(sha256(0x01)) == hash256(0x01));",
        "require(sha1(0x01) != sha1(0x02));",
        "require(ripemd160(sha256(0x01)) == hash160(0x01));",
        "require(ripemd160(0x01) != hash160(0x01));",
        "require(substr(0x010203, 1, 1) == 0x02);",
        "require(left(0x0102, 1) == 0x01);",
        "require(right(0x0102, 1) == 0x02);",
        "require(bytes2int(0x0100) == 1);",
        "require(reverseBytes(0x0102) == 0x0201);",
        "require((0x0f & 0x3c) == 0x0c);",
        "require((0x0f | 0x3c) == 0x3f);",
        "require((0x0f ^ 0x3c) == 0x33);",
        "require(~0x0f == 0xf0);",
    ] {
        assert_eq!(asm(&source(holds)), asm(&source("")), "{holds}");
    }
    for fails in [
        "require(left(0x0102, 3) == 0x01);",
        "require(substr(0x0102, 1, 2) == 0x02);",
    ] {
        assert_ne!(asm(&source(fails)), asm(&source("")), "{fails}");
    }
}

#[test]
fn a_comparison_of_a_value_with_itself_folds_once_numbering_shows_it() {
    let source = |body: &str| {
        format!("contract C() {{ function spend(int x, bytes b) {{ require(x > 0); require(b != 0x01); {body} }} }}")
    };
    assert_eq!(asm(&source("require(b == b);")), asm(&source("")));
    let count = |body: &str, opcode: &str| {
        let tokens = asm(&source(body));
        tokens
            .iter()
            .filter(|token| token.starts_with(opcode))
            .count()
    };
    for (holds, opcode) in [
        ("require(sha256(b) == sha256(b));", "OP_EQUAL"),
        (
            "require(tx.outputs[0].value == tx.outputs[0].value);",
            "OP_NUMEQUAL",
        ),
        ("require((x + 1) == (x + 1));", "OP_NUMEQUAL"),
        ("require((x + 1) - (x + 1) == 0);", "OP_SUB"),
    ] {
        assert_eq!(count(holds, opcode), count("", opcode), "{holds}");
    }
    // A witness number is checked by the comparison that takes it.
    assert_ne!(asm(&source("require(x == x);")), asm(&source("")));
}

#[test]
fn a_branch_on_a_condition_an_enclosing_branch_decided_takes_its_arm() {
    let asm = |body: &str| {
        let source = format!(
            "contract C() {{ function spend(int x, int y) {{ require(x != y); {body} }} }}"
        );
        arkade_asm_tokens(&compile(&source).unwrap(), "spend")
    };
    for (nested, flat) in [
        (
            "if (x > 5) { if (x > 5) { require(y > 9); } }",
            "if (x > 5) { require(y > 9); }",
        ),
        (
            "if (x > 5) { require(y > 1); } else { if (x > 5) { require(y > 9); } else { require(y > 2); } }",
            "if (x > 5) { require(y > 1); } else { require(y > 2); }",
        ),
    ] {
        assert_eq!(asm(nested), asm(flat), "{nested}");
    }
}

#[test]
fn branches_that_compute_the_same_leave_no_branch() {
    let asm = |body: &str| {
        let source = format!("contract C() {{ function spend(int x, int y) {{ require(x != y); int r = 0; {body} require(r == 9); }} }}");
        arkade_asm_tokens(&compile(&source).unwrap(), "spend")
    };
    for same in [
        "if (x > 0) { r = y; } else { r = y; }",
        "if (x > 0) { r = y + 1; } else { r = y + 1; }",
        "if (x > 0) { require(y > 1); r = y; } else { require(y > 1); r = y; }",
    ] {
        let tokens = asm(same);
        assert!(
            !tokens.iter().any(|token| token == "OP_IF"),
            "{same}: {tokens:?}"
        );
    }
    let common = asm("if (x > 0) { r = y * 3; require(x > 7); } else { r = y * 3; }");
    assert_eq!(
        common.iter().filter(|token| *token == "OP_MUL").count(),
        1,
        "{common:?}"
    );
}

#[test]
fn a_branch_on_a_boolean_ifs_swap_many_times_compiles() {
    let swaps: String = (1..=40)
        .map(|k| format!("if (z > {k}) {{ p = q; }} else {{ q = p; }} "))
        .collect();
    asm(&format!(
        "contract C() {{ function spend(int x, int y, int z) {{ bool p = x > 0; bool q = y > 0; {swaps}if (p) {{ }} require(q); }} }}"
    ));
}

#[test]
fn a_branch_on_a_negated_boolean_branches_on_the_boolean() {
    for (params, condition, kept) in [
        ("int x", "!(x > 0)", "OP_GREATERTHAN"),
        ("bytes x, bytes y", "x != y", "OP_EQUAL"),
    ] {
        let source = format!(
            "contract C() {{ function spend({params}, int r) {{ int s = r; if ({condition}) {{ s = r * 3; }} else {{ s = r + 7; }} require(s > 9); }} }}"
        );
        let tokens = asm(&source);
        assert!(
            !tokens.iter().any(|token| token == "OP_NOT"),
            "{condition}: {tokens:?}"
        );
        assert!(
            tokens.iter().any(|token| token == kept),
            "{condition}: {tokens:?}"
        );
    }
}
