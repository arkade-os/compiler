use crate::common;
use crate::common::compile_unoptimized as compile;
use arkade_compiler::artifact::ContractJson;
use arkade_compiler::vm::OP_CHECKSIG;
use arkade_compiler::vm::{
    OP_ADD, OP_CAT, OP_CHECKSIGFROMSTACK, OP_NUMNOTEQUAL, OP_PUT, OP_VERIFY, OP_WITHIN,
};

fn contains_tokens(asm: &[String], expected: &[&str]) -> bool {
    asm.windows(expected.len()).any(|window| {
        window
            .iter()
            .map(String::as_str)
            .eq(expected.iter().copied())
    })
}

#[test]
fn declared_sizes_drive_input_expansion_per_array() {
    let output = compile(
        r#"
contract Sized(pubkey[2] owners) {
    function spend(signature[4] sigs, bytes32 msg) {
        require(checkSigFromStack(sigs[0], owners[1], msg));
        require(checkSigFromStack(sigs[1], owners[0], msg));
    }
}
"#,
    )
    .expect("sized arrays must compile");

    assert_eq!(
        output
            .parameters
            .iter()
            .map(|p| (p.name.as_str(), p.param_type.to_string()))
            .collect::<Vec<_>>(),
        vec![("owners", "pubkey[2]".to_string())],
        "constructor inputs keep one entry per source parameter, sized"
    );

    let inputs = common::arkade_inputs(&output, "spend");
    assert_eq!(
        inputs,
        vec!["sigs", "msg"],
        "Arkade Script inputs keep one entry per source parameter"
    );

    let asm = common::arkade_asm(&output, "spend");
    for placeholder in ["<owners.0>", "<owners.1>"] {
        assert!(
            asm.contains(placeholder),
            "constructor array expands to its declared size: {asm}"
        );
    }
    assert!(
        !asm.contains("<owners.2>"),
        "constructor array must not expand past its declared size: {asm}"
    );
}

#[test]
fn loops_unroll_once_per_declared_element() {
    let output = compile(
        r#"
contract Quorum(pubkey[5] oracles) {
    function attest(signature[5] sigs, bytes32 msg) {
        int valid = 0;
        for (i, sig) in sigs {
            if (checkSigFromStack(sig, oracles[i], msg)) {
                valid = valid + 1;
            }
        }
        require(valid >= 3);
    }
}
"#,
    )
    .expect("loop over a sized array must compile");

    let asm = common::arkade_asm_tokens(&output, "attest");
    assert_eq!(
        asm.iter()
            .filter(|token| token.as_str() == OP_CHECKSIGFROMSTACK)
            .count(),
        5,
        "loop unrolls once per declared element"
    );
}

#[test]
fn counted_loops_unroll_the_compile_time_constant_number_of_times() {
    let output = compile(
        r#"
contract Counted(pubkey owner) {
    const int ROUNDS = 2;

    function spend(signature sig) {
        for (ROUNDS + 1) {
            require(checkSig(sig, owner));
        }
        for (1 + 2) {
            require(checkSig(sig, owner));
        }
    }
}
"#,
    )
    .expect("counted loop must compile");

    let asm = common::arkade_asm_tokens(&output, "spend");
    assert_eq!(
        asm.iter()
            .filter(|token| token.as_str() == OP_CHECKSIG)
            .count(),
        6,
        "counted loop unrolls its body once per iteration"
    );
}

#[test]
fn loops_that_run_zero_times_do_not_compile() {
    let zero = "loop runs zero times, so its body never executes";
    // The body's signature check would vanish from the spend path.
    for header in ["for (0)", "for (N)", "for (i) in 2..2", "for (i) in N..N"] {
        let error = compile(&format!(
            "contract C(pubkey owner) {{
                const int N = 0;
                function spend(signature sig, int a) {{
                    require(a > 0);
                    {header} {{ require(checkSig(sig, owner)); }}
                }}
            }}"
        ))
        .expect_err(header)
        .to_string();
        assert!(error.contains(zero), "{header}: {error}");
    }
    let helper = |range: &str| {
        format!(
            "contract C() {{
                static function f(int a) int {{ for (i) in {range} {{ return a + i; }} }}
                function spend(int a) {{ require(f(a) == a); }}
            }}"
        )
    };
    compile(&helper("0..1")).expect("a non-empty range returns on every path");
    let error = compile(&helper("1..1")).expect_err("1..1").to_string();
    assert!(error.contains(zero), "{error}");
    // An array type is never empty, so neither is a loop over one.
    let error = compile(
        "contract C() { const int Z = 0; function spend(int[Z] xs) { for (i, x) in xs { require(x > i); } } }",
    )
    .expect_err("int[Z]")
    .to_string();
    assert!(
        error.contains("array size 'Z' must be a positive"),
        "{error}"
    );
}

#[test]
fn loops_unrolling_above_ten_thousand_iterations_do_not_compile() {
    let source = |body: &str| {
        format!(
            "contract C() {{
                static function f() {{ for (5001) {{}} }}
                function spend(int a, int[2] xs) {{ require(a > xs[0]); {body} }}
            }}"
        )
    };
    for body in [
        "for (10000) {}",
        "for (100) { for (i) in 0..100 {} }",
        "for (i, x) in xs { for (5000) {} }",
        "f();",
    ] {
        compile(&source(body)).expect(body);
    }
    for (body, total) in [
        ("for (10001) {}", 10001),
        ("for (i) in 0..10001 {}", 10001),
        ("for (101) { for (i) in 0..100 {} }", 10100),
        ("for (2) { if (a > 1) { for (5001) {} } }", 10002),
        ("for (i, x) in xs { f(); }", 10002),
        // Rejected before unrolling, which would not finish.
        ("for (1000000000) { for (1000000000) {} }", 1000000000),
    ] {
        let error = compile(&source(body)).expect_err(body).to_string();
        let expected = format!("loop unrolls {total} iterations");
        assert!(
            error.contains(&expected) && error.contains("above the limit of 10000"),
            "{body}: {error}"
        );
    }
    // The body writes what the iterable reads, so each use of `b` reads it again and runs `g`.
    let reread = |length: usize, body: &str| {
        format!(
            "struct P {{ int a; int[{length}] b; }}
            contract C() {{
                static function g(int a) int {{ for (5001) {{}} return a - a; }}
                function spend(P[2] ps, int a) {{
                    P[2] qs = ps;
                    for (j, b) in qs[g(a)].b {{ qs[0].a = a; {body} }}
                }}
            }}"
        )
    };
    compile(&reread(1, "require(b > a);")).expect("one use of b");
    for (length, body) in [(2, "require(b > a);"), (1, "for (2) { require(b > a); }")] {
        let error = compile(&reread(length, body)).expect_err(body).to_string();
        assert!(
            error.contains("loop unrolls 10002 iterations"),
            "{body}: {error}"
        );
    }
}

#[test]
fn counted_loop_rejects_non_constant_or_negative_counts() {
    for count in ["rounds", "-1"] {
        let error = compile(&format!(
            r#"
contract Counted() {{
    function spend(int rounds) {{
        for ({count}) {{
            require(true);
        }}
        require(true);
    }}
}}
"#
        ))
        .expect_err("invalid loop count must be rejected")
        .to_string();

        assert!(
            error.contains("loop count must be a non-negative integer compile-time constant"),
            "unexpected error: {error}"
        );
    }
}

#[test]
fn range_loops_fold_the_index_instead_of_materializing_an_iterable() {
    let source = |header: &str| {
        format!(
            r#"
contract Sum(pubkey owner) {{
    function spend(signature sig, bytes data, int total) {{
        require(checkSig(sig, owner));
        int sum = 0;
        {header} {{
            sum = sum + bytes2uint(substr(data, i, 1));
        }}
        require(sum == total);
    }}
}}
"#
        )
    };
    let range = arkade_compiler::compile(&source("for (i) in 0..8")).unwrap();
    let literal =
        arkade_compiler::compile(&source("for (i, unused) in [0, 0, 0, 0, 0, 0, 0, 0]")).unwrap();

    // The accumulator stays on top and each offset is a literal push.
    let read = |offset| [offset, "OP_1", "OP_SUBSTR", "0x00", "OP_CAT", "OP_BIN2NUM"];
    let mut expected = vec!["<owner>", "OP_CHECKSIGVERIFY", "OP_DUP"];
    expected.extend(read("OP_0"));
    expected.extend(["OP_0", "OP_ADD"]);
    for offset in ["OP_1", "OP_2", "OP_3", "OP_4", "OP_5", "OP_6"] {
        expected.push("OP_OVER");
        expected.extend(read(offset));
        expected.push("OP_ADD");
    }
    expected.push("OP_SWAP");
    expected.extend(read("OP_7"));
    expected.extend(["OP_ADD", "OP_NUMEQUAL"]);
    let asm = common::arkade_asm_tokens(&range, "spend");
    assert_eq!(common::after_guard(&asm), expected);
    let bytes = |output: &ContractJson| {
        let script = output.functions[0].arkade.as_ref().unwrap();
        script.costs[0].used
    };
    assert!(bytes(&range) <= bytes(&literal));
}

#[test]
fn range_loops_emit_the_body_once_per_index_from_start_to_end() {
    let looped = r#"
contract Ranges(pubkey owner) {
    const int N = 4;

    function spend(signature sig, int[4] xs) {
        for (i) in 1..N - 1 {
            require(xs[i] > i);
        }
        for (i) in 0..2 {
            for (j) in N - 2..N {
                require(xs[j - i] != j);
            }
        }
        require(checkSig(sig, owner));
    }
}
"#;
    let unrolled = r#"
contract Ranges(pubkey owner) {
    function spend(signature sig, int[4] xs) {
        require(xs[1] > 1);
        require(xs[2] > 2);
        require(xs[2 - 0] != 2);
        require(xs[3 - 0] != 3);
        require(xs[2 - 1] != 2);
        require(xs[3 - 1] != 3);
        require(checkSig(sig, owner));
    }
}
"#;
    assert_eq!(
        common::arkade_asm_tokens(&arkade_compiler::compile(looped).unwrap(), "spend"),
        common::arkade_asm_tokens(&arkade_compiler::compile(unrolled).unwrap(), "spend")
    );
    // Unoptimized, a loop index is a runtime-checked constant while a literal index is not.
    let (looped, unrolled) = (compile(looped).unwrap(), compile(unrolled).unwrap());
    for opcode in ["OP_GREATERTHAN", OP_NUMNOTEQUAL, OP_CHECKSIG] {
        assert_eq!(
            common::opcode_count_in_arkade(&looped, "spend", opcode),
            common::opcode_count_in_arkade(&unrolled, "spend", opcode),
            "{opcode}"
        );
    }
}

#[test]
fn range_loops_reject_invalid_bounds_and_index_misuse() {
    let bounds = "loop range bounds must be non-negative integer compile-time constants";
    for (body, expected) in [
        ("for (i) in 0..rounds { require(true); }", bounds),
        ("for (i) in 0..-1 { require(true); }", bounds),
        ("for (i) in -1..2 { require(true); }", bounds),
        (
            "for (i) in 0..18446744073709551616 { require(true); }",
            bounds,
        ),
        ("for (i) in 0..xs.length { require(true); }", bounds),
        (
            "for (i) in 3..2 { require(true); }",
            "loop range start 3 exceeds its end 2",
        ),
        (
            "for (i) in 0..2 { i = 1; }",
            "cannot assign to compile-time loop variable 'i'",
        ),
        (
            "for (i) in 0..2 { for (i) in 0..2 { require(true); } }",
            "loop variable 'i' in function 'spend' shadows an in-scope binding",
        ),
        (
            "for (rounds) in 0..2 { require(true); }",
            "loop variable 'rounds' in function 'spend' shadows an in-scope binding",
        ),
        (
            "for (i) in 0..2 { require(true); } require(i == 0);",
            "binding 'i' is undefined",
        ),
        (
            "int x; for (i) in 0..0 { x = 1; } require(x == 1);",
            "loop runs zero times",
        ),
    ] {
        let error = compile(&format!(
            "contract C() {{ function spend(int rounds, int[2] xs) {{
                require(rounds == xs[0]);
                {body}
            }} }}"
        ))
        .expect_err(body)
        .to_string();
        assert!(error.contains(expected), "{body}: {error}");
    }
}

#[test]
fn runtime_index_bound_check_uses_the_arrays_own_size() {
    let output = compile(
        r#"
contract Bounds() {
    function spend(int[7] values, int index) {
        require(values[index] >= 0);
    }
}
"#,
    )
    .expect("runtime index must compile");

    let asm = common::arkade_asm_tokens(&output, "spend");
    assert!(
        contains_tokens(&asm, &["OP_0", "OP_7", OP_WITHIN]),
        "bound check must compare against the declared size: {asm:?}"
    );
}

#[test]
fn literal_index_past_the_declared_size_is_rejected() {
    let error = compile(
        r#"
contract Bounds() {
    function spend(int[2] values, int expected) {
        require(values[2] == expected);
    }
}
"#,
    )
    .expect_err("index at the declared size must be rejected")
    .to_string();

    assert!(error.contains("out of range"), "unexpected error: {error}");
}

#[test]
fn constant_indexes_past_a_machine_word_are_out_of_range() {
    for source in [
        "contract C() { function spend(int[3] xs) { int i = 18446744073709551615; require(xs[i] == 1); } }",
        "struct P { int x; int y; }
         contract C() { function spend(P[3] ps) { int i = 9223372036854775808; require(ps[i].x == 1); } }",
    ] {
        let error = compile(source).expect_err(source).to_string();
        assert!(error.contains("out of range"), "unexpected error: {error}");
    }
}

#[test]
fn an_index_a_check_bounds_to_zero_compiles() {
    compile("contract C() { function spend(int i, int[2] xs) { require(within(i, 0, 0)); require(xs[i] == 1); } }")
        .expect("the read after a check that always fails is never reached");
}

#[test]
fn unsized_array_types_are_rejected() {
    let error = compile(
        r#"
contract Unsized(pubkey[] owners) {
    function spend(signature sig) {
        require(checkSig(sig, owners[0]));
    }
}
"#,
    )
    .expect_err("unsized array types must be rejected")
    .to_string();

    assert!(
        error.to_lowercase().contains("parse"),
        "unexpected error: {error}"
    );
}

#[test]
fn array_length_folds_to_a_literal() {
    let output = compile(
        r#"
contract Quorum(pubkey[5] oracles) {
    function spend(int[4] weights, int total) {
        require(total >= oracles.length + weights.length);
    }
}
"#,
    )
    .expect("arr.length must compile");

    let asm = common::arkade_asm_tokens(&output, "spend");
    assert!(
        contains_tokens(&asm, &["OP_5", "OP_4", OP_ADD]),
        "each .length folds to its declared size: {asm:?}"
    );
}

#[test]
fn length_on_a_non_array_is_rejected() {
    let error = compile(
        r#"
contract Scalar(int limit) {
    function spend(int amount) {
        require(amount >= limit.length);
    }
}
"#,
    )
    .expect_err("'.length' on a scalar must be rejected")
    .to_string();

    assert!(error.contains(".length"), "unexpected error: {error}");

    let error = compile(
        r#"
contract Group(bytes32 assetTxid) {
    function spend() {
        let g = tx.assetGroups.lookup({ txid: assetTxid, gidx: 0 });
        require(g.length == 1);
    }
}
"#,
    )
    .expect_err("'.length' on an AssetGroup must be rejected")
    .to_string();

    assert!(error.contains(".length"), "unexpected error: {error}");
}

#[test]
fn length_emits_the_same_assembly_as_its_equivalent() {
    let source = |body: &str| {
        format!(
            "struct Policy {{ pubkey key; }} contract C(Policy policy, bytes data, bytes32 assetTxid) {{ \
             const bytes TAG = 0x1234; \
             private function tagged(bytes value) bytes {{ return value + TAG; }} \
             function spend(signature sig) {{ {body} require(checkSig(sig, policy.key)); }} }}"
        )
    };
    let asm = |body: &str| {
        let output = compile(&source(body)).unwrap_or_else(|error| panic!("{body}: {error}"));
        common::arkade_asm_tokens(&output, "spend")
    };
    for (length, equivalent) in [
        ("require(data.length == 3);", "require(size(data) == 3);"),
        ("require(policy.key.length == 33);", "require(size(policy.key) == 33);"),
        ("require(sig.length == 64);", "require(size(sig) == 64);"),
        ("require(TAG.length == 0x00.length);", "require(size(TAG) == size(0x00));"),
        ("require(sha256(data).length == 32);", "require(size(sha256(data)) == 32);"),
        ("require(tagged(data).length == 5);", "require(size(tagged(data)) == 5);"),
        (
            "require(tx.outputs[0].script.program.length == 32);",
            "require(size(tx.outputs[0].script.program) == 32);",
        ),
        (
            "require(tx.inputs.length == tx.outputs.length);",
            "require(tx.numInputs == tx.numOutputs);",
        ),
        (
            "let g = tx.assetGroups.lookup({ txid: assetTxid, gidx: 0 }); require(g.inputs.length < g.outputs.length);",
            "let g = tx.assetGroups.lookup({ txid: assetTxid, gidx: 0 }); require(g.numInputs < g.numOutputs);",
        ),
        (
            "require(tx.assetGroups[1].inputs.length < tx.assetGroups[1].outputs.length);",
            "require(tx.assetGroups[1].numInputs < tx.assetGroups[1].numOutputs);",
        ),
    ] {
        assert_eq!(asm(length), asm(equivalent), "{length}");
    }
}

#[test]
fn local_arrays_bind_one_element_per_declared_slot() {
    let output = compile(
        r#"
contract Local(int limit) {
    function spend(int amount, int index) {
        int[3] weights = [1, 2, 5];
        require(amount * weights[index] >= limit + weights.length);
    }
}
"#,
    )
    .expect("local array must compile");

    let asm = common::arkade_asm_tokens(&output, "spend");
    assert!(
        contains_tokens(&asm, &["OP_5", "OP_2", "OP_1"]),
        "elements are pushed deepest-last so element 0 sits closest to the top: {asm:?}"
    );
    assert!(
        contains_tokens(&asm, &["OP_0", "OP_3", OP_WITHIN]),
        "runtime index into a local array is bounded by its declared size: {asm:?}"
    );
}

#[test]
fn local_array_elements_are_assignable_at_a_literal_index() {
    let output = compile(
        r#"
contract Local() {
    function spend(int amount) {
        int[2] weights = [1, 2];
        weights[0] = 4;
        require(amount >= weights[0]);
    }
}
"#,
    )
    .expect("element assignment must compile");

    let asm = common::arkade_asm_tokens(&output, "spend");
    assert_eq!(
        common::after_guard(&asm),
        ["OP_4", "OP_GREATERTHANOREQUAL"],
        "assignment overwrites the element in place"
    );
}

#[test]
fn array_element_assignment_accepts_runtime_index_expressions() {
    let output = compile(
        r#"
contract Local() {
    function spend(int amount, int index) {
        int[2] weights = [1, 2];
        weights[index + 1] = 4;
        require(amount >= weights[0]);
    }
}
"#,
    )
    .expect("runtime expression-index assignment must compile");

    let asm = common::arkade_asm_tokens(&output, "spend");
    assert!(
        contains_tokens(
            &asm,
            &[OP_ADD, "OP_0", "OP_PICK", "OP_0", "OP_2", OP_WITHIN, OP_VERIFY]
        ),
        "assignment must check the computed index against the array size: {asm:?}"
    );
    assert!(
        asm.iter().any(|token| token == OP_PUT),
        "assignment must write the computed stack depth with {OP_PUT}: {asm:?}"
    );
}

#[test]
fn array_literal_size_must_match_the_declaration() {
    let error = compile(
        r#"
contract Local() {
    function spend(int amount) {
        int[3] weights = [1, 2];
        require(amount >= weights[0]);
    }
}
"#,
    )
    .expect_err("element count mismatch must be rejected")
    .to_string();

    assert!(
        error.contains("int[3]") && error.contains("int[2]"),
        "unexpected error: {error}"
    );
}

#[test]
fn array_literals_are_rejected_outside_array_declarations() {
    let error = compile(
        r#"
contract Local() {
    function spend(int amount) {
        let weights = [1, 2];
        require(amount >= weights);
    }
}
"#,
    )
    .expect_err("array literal outside an array declaration must be rejected")
    .to_string();

    assert!(error.contains("array literal"), "unexpected error: {error}");
}

#[test]
fn iterating_tx_asset_groups_is_rejected() {
    let error = compile(
        r#"
contract Groups() {
    function spend() {
        for (k, group) in tx.assetGroups {
            require(group.sumOutputs >= group.sumInputs, "drained");
        }
    }
}
"#,
    )
    .expect_err("the asset group count is not known at compile time")
    .to_string();

    assert!(
        error.contains("cannot iterate 'tx.assetGroups'"),
        "unexpected error: {error}"
    );
}

#[test]
fn array_inputs_are_rejected_in_tapscript_functions() {
    let error = compile(
        r#"
contract Demo(pubkey owner) {
    function spend(signature sig) {
        require(checkSig(sig, owner));
    }

    function leaf(signature sig, signature[3] extras) tapscript {
        require(checkSig(sig, owner));
    }
}
"#,
    )
    .expect_err("array witnesses are not supported in tapscript functions")
    .to_string();

    assert!(
        error.contains("array witnesses are not supported"),
        "unexpected error: {error}"
    );
}

#[test]
fn array_literal_elements_are_substituted_inside_loops() {
    let output = compile(
        r#"
contract Local(int limit) {
    function spend(int[2] xs) {
        for (i, v) in xs {
            int[2] pair = [v, i];
            require(pair[0] + pair[1] >= limit);
        }
    }
}
"#,
    )
    .expect("loop variables inside an array literal must be unrolled");

    let asm = common::arkade_asm_tokens(&output, "spend");
    assert!(
        asm.iter().all(|token| !token.contains("$array:")),
        "internal bindings must not leak: {asm:?}"
    );
}

#[test]
fn array_literal_elements_are_rewritten_by_the_concat_pass() {
    let output = compile(
        r#"
contract Parts(bytes32 a, bytes32 b, bytes expected) {
    function spend(int amount) {
        bytes[2] parts = [a + b, a];
        require(parts[0] == expected);
        require(amount > 0);
    }
}
"#,
    )
    .expect("byte concatenation inside an array literal must compile");

    let asm = common::arkade_asm_tokens(&output, "spend");
    assert!(
        asm.iter().any(|token| token == OP_CAT),
        "adding two byte operands must emit {OP_CAT}, not arithmetic: {asm:?}"
    );
    assert!(
        !asm.iter().any(|token| token == OP_ADD),
        "byte concatenation must not emit {OP_ADD}: {asm:?}"
    );
}

#[test]
fn array_literal_element_types_must_match_the_declared_element_type() {
    let error = compile(
        r#"
contract Local(bytes32 h) {
    function spend(int amount, bytes32 other) {
        bytes32[2] xs = [h, 5];
        require(xs[1] == other);
        require(amount > 0);
    }
}
"#,
    )
    .expect_err("a heterogeneous array literal must be rejected")
    .to_string();

    assert!(
        error.contains("binding 'xs'")
            && error.contains("element 1: expected 'bytes32', got 'int'"),
        "unexpected error: {error}"
    );
}

#[test]
fn array_elements_use_scalar_type_widening() {
    compile(
        r#"
contract Local(bytes32 first, bytes32 second) {
    function spend(bytes expected) {
        bytes[2] values = [first, second];
        require(values[0] == expected);
    }
}
"#,
    )
    .expect("bytes32 array elements must widen to bytes");
}

#[test]
fn local_array_elements_are_assignable_at_a_nonzero_literal_index() {
    let output = compile(
        r#"
contract Local() {
    function spend(int amount) {
        int[3] weights = [1, 2, 3];
        weights[1] = 9;
        require(amount >= (weights[0] + weights[1]) + weights[2]);
    }
}
"#,
    )
    .expect("element assignment at a non-zero index must compile");

    let asm = common::arkade_asm_tokens(&output, "spend");
    assert!(
        contains_tokens(&asm, &["OP_1", "OP_9", OP_ADD, "OP_3", OP_ADD]),
        "the write must replace the element at its own depth, not index 0's: {asm:?}"
    );
}

#[test]
fn loops_evaluate_computed_arrays_once() {
    let source = r#"
struct Point { int x; int y; }
struct Shape { Point[2] points; }
contract Loops() {
    private function values(int v) int[2] { require(v != 7); return [v, v + 1]; }
    private function points(int v) Point[2] { return [{ x: v, y: v + 1 }, { x: v + 1, y: v + 2 }]; }
    private function shape(int v) Shape { return { points: points(v) }; }
    function spend(int v) {
        for (i, item) in values(v) { require(item == v + i); require(item >= v); }
        for (i, p) in points(v) { require(p.y == p.x + 1); }
        for (i, w) in [v, v + 1] { require(w == v + i); }
        for (i, p) in shape(v).points { for (j, q) in points(p.y) { require(q.x == p.y + j); } }
    }
}
"#;
    for output in [arkade_compiler::compile(source), compile(source)] {
        let output = output.expect("fixed-size array expressions are loop iterables");
        assert_eq!(
            common::opcode_count_in_arkade(&output, "spend", OP_NUMNOTEQUAL),
            1,
            "the helper runs once, not once per element or read: {:?}",
            common::arkade_asm_tokens(&output, "spend")
        );
    }

    for (iterable, expected) in [
        ("[v, true]", "element 1: expected 'int', got 'bool'"),
        ("[{ x: v }]", "cannot infer the element type"),
        (
            "[[v, 1], [2]]",
            "element 1: expected 2 array elements, got 1",
        ),
        ("abs(v)", "loop iterable has type 'int', expected array"),
    ] {
        let error = compile(&format!(
            "struct P {{ int x; }} contract C() {{ function spend(int v) {{ for (i, w) in {iterable} {{ require(i >= 0); }} }} }}"
        ))
        .expect_err(iterable)
        .to_string();
        assert!(error.contains(expected), "{iterable}: {error}");
    }
}

#[test]
fn a_loop_value_over_a_local_reads_its_element_at_each_use() {
    let source = "struct S { int[2] vals; } contract C() { function spend(int expected) {
        S[2] local = [{ vals: [1, 2] }, { vals: [3, 4] }];
        int k = 0;
        int total = 0;
        for (j, y) in local[k].vals { total = total + y; k = k + 1; }
        for (j, y) in local[0].vals { local[0].vals[1] = 100; total = total * 10 + y; }
        for (j, y) in local[1].vals { local[1].vals[j] = 7; total = total * 10 + y; }
        int v = 1;
        for (j, w) in [v, 5] { v = 9; total = total * 10 + w; }
        require(total == expected);
    } }";
    let output = arkade_compiler::compile(source).unwrap();
    assert_eq!(
        common::arkade_asm_tokens(&output, "spend")[..2],
        ["6107715", "OP_NUMEQUALVERIFY"]
    );
}

#[test]
fn a_tapscript_input_sized_by_a_constant_is_an_array() {
    let source = "contract C(bytes32 h) {
        const int N = 2;
        function leaf(bytes[N] p, signature s) tapscript {
            require(sha256(p) == h);
            require(checkSig(s, operator));
        }
    }";
    let error = compile(source)
        .expect_err("the leaf takes one item")
        .to_string();
    assert!(
        error.contains("input 'p' has array type 'bytes[N]'"),
        "{error}"
    );
}
