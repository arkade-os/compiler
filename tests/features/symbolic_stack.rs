use crate::common;
use crate::common::compile_unoptimized as compile;
use arkade_compiler::artifact::ArkadeScript;
use arkade_compiler::vm::{
    OP_ADD, OP_ELSE, OP_ENDIF, OP_GREATERTHAN, OP_GREATERTHANOREQUAL, OP_IF, OP_MUL, OP_NOTIF,
    OP_PICK, OP_PUT, OP_ROLL, OP_VERIFY, OP_WITHIN,
};

fn arkade_script(source: &str, function: &str) -> ArkadeScript {
    let output = compile(source).unwrap_or_else(|error| panic!("compile failed: {error}"));
    common::group(&output, function)
        .arkade
        .clone()
        .expect("function must have an Arkade Script")
}

/// Runs an integer-only Arkade Script with `inputs` in declaration order, the first on top.
/// Returns `None` when a verify fails.
fn run(asm: &[String], inputs: &[i64]) -> Option<Vec<i64>> {
    let mut stack: Vec<i64> = inputs.iter().rev().copied().collect();
    let mut branches: Vec<(bool, bool)> = Vec::new();
    let mut active = true;
    for token in asm {
        match token.as_str() {
            "OP_IF" | "OP_NOTIF" => {
                let taken = active && (stack.pop()? != 0) == (token == OP_IF);
                branches.push((active, taken));
                active = taken;
            }
            "OP_ELSE" => {
                let (parent, taken) = *branches.last()?;
                active = parent && !taken;
            }
            "OP_ENDIF" => active = branches.pop()?.0,
            _ if !active => {}
            "OP_PICK" | "OP_ROLL" => {
                let depth = usize::try_from(stack.pop()?).ok()?;
                let index = stack.len().checked_sub(depth + 1)?;
                let value = if token == OP_PICK {
                    stack[index]
                } else {
                    stack.remove(index)
                };
                stack.push(value);
            }
            "OP_DUP" => stack.push(*stack.last()?),
            "OP_2DUP" => {
                let pair = stack.get(stack.len().checked_sub(2)?..)?.to_vec();
                stack.extend(pair);
            }
            "OP_SWAP" => {
                let len = stack.len();
                stack.swap(len.checked_sub(1)?, len.checked_sub(2)?);
            }
            "OP_DROP" => drop(stack.pop()?),
            "OP_NIP" => drop(stack.remove(stack.len().checked_sub(2)?)),
            "OP_VERIFY" => (stack.pop()? != 0).then_some(())?,
            "OP_0NOTEQUAL" => {
                let value = stack.pop()?;
                stack.push(i64::from(value != 0));
            }
            "OP_WITHIN" => {
                let (max, min, value) = (stack.pop()?, stack.pop()?, stack.pop()?);
                stack.push(i64::from(min <= value && value < max));
            }
            "OP_ADD"
            | "OP_SUB"
            | "OP_MUL"
            | "OP_NUMEQUAL"
            | "OP_EQUALVERIFY"
            | "OP_GREATERTHAN"
            | "OP_GREATERTHANOREQUAL"
            | "OP_LESSTHAN"
            | "OP_LESSTHANOREQUAL" => {
                let (right, left) = (stack.pop()?, stack.pop()?);
                match token.as_str() {
                    "OP_ADD" => stack.push(left + right),
                    "OP_SUB" => stack.push(left - right),
                    "OP_MUL" => stack.push(left * right),
                    "OP_NUMEQUAL" => stack.push(i64::from(left == right)),
                    "OP_GREATERTHAN" => stack.push(i64::from(left > right)),
                    "OP_GREATERTHANOREQUAL" => stack.push(i64::from(left >= right)),
                    "OP_LESSTHAN" => stack.push(i64::from(left < right)),
                    "OP_LESSTHANOREQUAL" => stack.push(i64::from(left <= right)),
                    _ => (left == right).then_some(())?,
                }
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
    Some(stack)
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
fn optimization_can_be_disabled_for_assembly_checks() {
    let source = r#"
contract Shape(int limit) {
    function read() { require(limit == limit); }
    function write(int amount) {
        int[2] weights = [1, 2];
        weights[0] = 4;
        require(amount >= weights[0]);
    }
}
"#;
    let raw = compile(source).unwrap();
    assert_eq!(raw.format_version, 1);
    assert_eq!(
        serde_json::to_value(&raw).unwrap()["compiler"]["options"]["optimize"],
        false
    );
    assert_eq!(
        common::arkade_asm(&raw, "read"),
        "<limit> <limit> OP_NUMEQUAL"
    );
    assert_eq!(
        common::arkade_asm(&raw, "write"),
        "OP_4 OP_GREATERTHANOREQUAL"
    );

    let optimized = arkade_compiler::compile(source).unwrap();
    assert_eq!(
        serde_json::to_value(&optimized).unwrap()["compiler"]["options"]["optimize"],
        true
    );
    assert_eq!(
        common::arkade_asm(&optimized, "read"),
        "<limit> OP_DUP OP_NUMEQUAL"
    );
    assert_eq!(
        common::arkade_asm(&optimized, "write"),
        "OP_4 OP_GREATERTHANOREQUAL"
    );
}

#[test]
fn constructor_arguments_are_pushed_at_their_reads_and_inputs_read_by_depth() {
    let script = arkade_script(
        r#"
contract Frame(int left, int right) {
    function spend(int x, int y) {
        require((left + x) == (right + y));
        require(left != right);
    }
}
"#,
        "spend",
    );

    assert_eq!(
        script
            .inputs
            .iter()
            .map(|input| input.name.as_str())
            .collect::<Vec<_>>(),
        ["x", "y"]
    );
    assert_eq!(
        script.asm.join(" "),
        "<left> OP_ADD <right> OP_2 OP_ROLL OP_ADD OP_1 OP_ROLL OP_1 OP_ROLL OP_NUMEQUAL \
         OP_VERIFY <left> <right> OP_NUMNOTEQUAL",
        "x is read from the top and y by depth; constructor leaves are pushed at their reads"
    );
}

#[test]
fn nested_expression_reads_bindings_without_consuming_them() {
    let script = arkade_script(
        r#"
contract Nested() {
    function spend(int x, int y, int z) {
        let w = (bytes2int(int2bytes(x, 8)) + y) * z;
        require(w > x);
    }
}
"#,
        "spend",
    );

    assert!(script.asm.iter().any(|token| token == OP_MUL));
    assert!(script
        .asm
        .iter()
        .any(|token| token == OP_GREATERTHAN || token == "OP_LESSTHAN"));
    assert!(
        script
            .asm
            .iter()
            .filter(|token| token.as_str() == OP_PICK)
            .count()
            == 1,
        "only the first x read must use OP_PICK: {:?}",
        script.asm
    );
}

#[test]
fn reassignments_and_branch_scoped_locals_compile_to_one_leaf() {
    let output = compile(
        r#"
contract Mutate() {
    function spend(int value, bool choose) {
        let total = value + 1;
        total = total + 2;
        if (choose) {
            let branch = total * 3;
            total = total + branch;
        } else {
            let branch = total * 4;
            total = total + branch;
        }
        require(total > value);
    }
}
"#,
    )
    .expect("compile");

    assert_eq!(output.functions.len(), 1);
    let group = common::group(&output, "spend");
    assert_eq!(group.leaves.len(), 1);
    assert_eq!(group.leaves[0].name, "spend");
    assert_eq!(
        common::witness_names(&output, "spend", "spend"),
        ["operatorSig"]
    );
    assert!(group.leaves[0]
        .witness
        .iter()
        .all(|w| w.elem_type == "signature" && w.injected));
    assert_eq!(
        common::leaf_asm(&output, "spend", "spend"),
        "<OPERATOR_KEY:spend> OP_CHECKSIG"
    );
    let script = group.arkade.as_ref().expect("spend Arkade Script");
    assert_eq!(common::arkade_inputs(&output, "spend"), ["value", "choose"]);

    // total is 4 * (value + 3) when choosing, else 5 * (value + 3).
    for (value, choose, expected) in [
        (1, 1, Some(vec![1])),
        (1, 0, Some(vec![1])),
        (-4, 1, Some(vec![0])),
    ] {
        assert_eq!(
            run(&script.asm, &[value, choose]),
            expected,
            "{:?}",
            script.asm
        );
    }
    assert_eq!(
        run(&script.asm, &[1, 2]),
        None,
        "a non-canonical bool must fail"
    );
    let if_index = script
        .asm
        .iter()
        .position(|token| token == OP_IF)
        .expect("if");
    let else_index = script
        .asm
        .iter()
        .position(|token| token == OP_ELSE)
        .expect("else");
    let end_index = script
        .asm
        .iter()
        .position(|token| token == OP_ENDIF)
        .expect("endif");
    assert!(contains_tokens(
        &script.asm[if_index..else_index],
        &["OP_3", OP_MUL]
    ));
    assert!(contains_tokens(
        &script.asm[else_index..end_index],
        &["OP_4", OP_MUL]
    ));
}

#[test]
fn array_loop_values_remain_runtime_group_indices() {
    let script = arkade_script(
        r#"
contract GroupIndices() {
    function spend(AssetGroup[3] groups) {
        let total = 0;
        for (i, group) in groups {
            total = total + group.sumInputs + i;
        }
        require(total >= 0);
    }
}
"#,
        "spend",
    );

    assert_eq!(
        script
            .asm
            .iter()
            .filter(|token| token.as_str() == "OP_INSPECTASSETGROUPSUM")
            .count(),
        3
    );
    assert_eq!(
        script
            .asm
            .iter()
            .filter(|token| token.as_str() == OP_ROLL)
            .count(),
        6,
        "each unrolled group value must read its flattened input binding: {:?}",
        script.asm
    );
    assert!(script.asm.iter().all(|token| !token.contains("$array:")));
}

#[test]
fn runtime_array_indices_are_bounded_and_pick_by_computed_depth() {
    let output = compile(
        r#"
contract RuntimeIndex() {
    function spend(int[3] values, int index) {
        require(values[index] >= 0);
    }
}
"#,
    )
    .expect("compile");

    assert_eq!(output.functions.len(), 1);
    let group = common::group(&output, "spend");
    assert_eq!(group.leaves.len(), 1);
    assert_eq!(group.leaves[0].name, "spend");
    assert_eq!(
        common::witness_names(&output, "spend", "spend"),
        ["operatorSig"]
    );
    assert!(group.leaves[0]
        .witness
        .iter()
        .all(|w| w.elem_type == "signature" && w.injected));
    assert_eq!(
        common::leaf_asm(&output, "spend", "spend"),
        "<OPERATOR_KEY:spend> OP_CHECKSIG"
    );
    let script = group.arkade.as_ref().expect("spend Arkade Script");
    assert_eq!(common::arkade_inputs(&output, "spend"), ["values", "index"]);

    assert!(contains_tokens(
        &script.asm,
        &["OP_3", OP_PICK, "OP_0", "OP_3", OP_WITHIN, OP_VERIFY, "OP_3", OP_ROLL, OP_PICK,],
    ));
    for (index, expected) in [(0, Some(vec![1])), (1, Some(vec![0])), (2, Some(vec![1]))] {
        assert_eq!(run(&script.asm, &[5, -5, 0, index]), expected);
    }
    assert_eq!(run(&script.asm, &[5, -5, 0, 3]), None);
    assert_eq!(run(&script.asm, &[5, -5, 0, -1]), None);
}

#[test]
fn array_index_accepts_integer_expressions() {
    let script = arkade_script(
        r#"
contract ExpressionIndex() {
    function spend(int[3] values, int x, int y) {
        require(values[x * y + 3] >= 0);
    }
}
"#,
        "spend",
    );

    assert!(contains_tokens(&script.asm, &[OP_MUL, "OP_3", OP_ADD]));
    assert!(contains_tokens(
        &script.asm,
        &["OP_0", OP_PICK, "OP_0", "OP_3", OP_WITHIN, OP_VERIFY, OP_PICK]
    ));
    assert_eq!(run(&script.asm, &[5, -5, 0, 1, -2]), Some(vec![0]));
    assert_eq!(run(&script.asm, &[5, -5, 0, 1, -3]), Some(vec![1]));
    assert_eq!(run(&script.asm, &[5, -5, 0, 1, 0]), None);
}

#[test]
fn literal_array_indices_remain_static() {
    let script = arkade_script(
        r#"
contract StaticIndex() {
    function spend(int[3] values, int expected) {
        require(values[2] == expected);
    }
}
"#,
        "spend",
    );

    assert!(!script.asm.iter().any(|token| token == OP_WITHIN));
}

#[test]
fn leading_zero_array_indices_are_rejected() {
    let source = r#"
contract StaticIndex() {
    function spend(int[3] values, int expected) {
        require(values[01] == expected);
    }
}
"#;

    assert!(compile(source).is_err());
}

#[test]
fn runtime_array_indices_work_in_named_crypto_operands_and_loop_values() {
    let cases = [
        r#"
contract RuntimeIndex(pubkey[3] keys) {
    function spend(signature sig, bytes32 msg, int index) {
        require(checkSigFromStack(sig, keys[index], msg));
    }
}
"#,
        r#"
contract LoopValueIndex() {
    function spend(int[3] indices, int[3] values) {
        for (i, index) in indices {
            require(values[index] >= 0);
        }
    }
}
"#,
    ];

    for source in cases {
        compile(source).expect("runtime array index must compile");
    }
}

#[test]
fn runtime_array_index_must_be_an_integer() {
    let source = r#"
contract RuntimeIndex() {
    function spend(int[3] values, bytes index) {
        require(values[index] >= 0);
    }
}
"#;

    let error = compile(source)
        .expect_err("non-integer array index must be rejected")
        .to_string();
    assert!(
        error.contains("expected 'int'"),
        "unexpected error: {error}"
    );
}

#[test]
fn single_read_constructor_leaves_are_pushed_at_their_read() {
    for (source, expected) in [
        (
            "contract C(int k, int j) { function spend(bool c) { if (c) { require(k > 1); } else { require(k > 2); } require(j > 0); } }",
            "OP_0 OP_PICK OP_0NOTEQUAL OP_1 OP_PICK OP_EQUALVERIFY OP_IF <k> OP_1 OP_GREATERTHAN OP_VERIFY OP_ELSE <k> OP_2 OP_GREATERTHAN OP_VERIFY OP_ENDIF <j> OP_0 OP_GREATERTHAN",
        ),
        (
            "contract C(int k) { function spend(int a, int b) { require(over(a)); require(over(b)); } private function over(int v) bool { return v > k; } }",
            "<k> OP_GREATERTHAN OP_VERIFY <k> OP_GREATERTHAN",
        ),
        (
            "contract C(int k, pubkey owner) { function spend(signature s) { require(check(s, owner)); require(k > 0); } private function check(signature s, pubkey p) bool { return checkSig(s, p); } }",
            "<owner> OP_CHECKSIG OP_VERIFY <k> OP_0 OP_GREATERTHAN",
        ),
        (
            "struct S { int length; int[2] xs; } contract C(S s) { function spend() { require(s.length == 3); require(s.xs.length == 2); } }",
            "<s.length> OP_3 OP_NUMEQUAL OP_VERIFY OP_2 OP_2 OP_NUMEQUAL",
        ),
    ] {
        assert_eq!(arkade_script(source, "spend").asm.join(" "), expected, "{source}");
    }
}

#[test]
fn constructor_parameters_are_filtered_per_spending_path() {
    let output = compile(
        r#"
contract Paths(int unused, int left, int right, pubkey exitKey, int delay) {
    function first(int value) { require(value == left); }
    function second(int value) { require(value == right); }
    function neither() { require(true); }
    function exit(signature ownerSig) tapscript {
        require(older(delay));
        require(checkSig(ownerSig, exitKey));
    }
}
"#,
    )
    .expect("compile");
    assert_eq!(output.parameters.len(), 5);
    assert_eq!(output.functions.len(), 4);
    for (name, parameter) in [("first", "left"), ("second", "right")] {
        let group = common::group(&output, name);
        let script = group.arkade.as_ref().unwrap();
        assert_eq!(
            script.asm,
            format!("<{parameter}> OP_NUMEQUAL")
                .split_whitespace()
                .map(String::from)
                .collect::<Vec<_>>()
        );
        assert_eq!(common::arkade_inputs(&output, name), ["value"]);
        assert_eq!(group.leaves.len(), 1);
        assert_eq!(common::witness_names(&output, name, name), ["operatorSig"]);
        assert_eq!(
            common::leaf_asm(&output, name, name),
            format!("<OPERATOR_KEY:{name}> OP_CHECKSIG")
        );
    }
    assert_eq!(common::arkade_asm_tokens(&output, "neither"), ["OP_1"]);
    assert!(common::group(&output, "exit").arkade.is_none());
    assert_eq!(common::witness_names(&output, "exit", "exit"), ["ownerSig"]);
    assert_eq!(
        common::leaf_asm(&output, "exit", "exit"),
        "<delay> OP_CHECKSEQUENCEVERIFY OP_DROP <exitKey> OP_CHECKSIG"
    );
}

#[test]
fn constructor_references_cover_nested_bodies_and_named_operands() {
    let arkade_script = |source: &str, name: &str| {
        let output = arkade_compiler::compile_sources(
            "main.ark",
            &[
                ("main.ark".into(), source.into()),
                (
                    "policy.ark".into(),
                    "struct Policy { pubkey key; int[2] limits; }".into(),
                ),
                (
                    "child.ark".into(),
                    "import \"policy.ark\"; contract Child(Policy policy) { function spend() { require(tx.numOutputs == 1); } }".into(),
                ),
            ]
            .into_iter()
            .collect(),
        )
        .unwrap();
        common::group(&output, name).arkade.clone().unwrap()
    };
    for (parameters, inputs, body, expected) in [
        ("int limit, int alternate, bool choose", "int value",
         "let total = 0; if (choose) { total = limit; } else { total = alternate; } require(total > value);",
         vec!["<choose>", "<limit>", "<alternate>"]),
        ("int[2] values, int limit", "",
         "for (i, value) in values { require(value > limit); }",
         vec!["<limit>", "<values.0>", "<values.1>"]),
        ("int index, int amount", "",
         "int[2] values = [0, 0]; values[index] = amount; require(values[0] >= 0);",
         vec!["<index>", "<amount>"]),
        ("Policy policy", "int index",
         "require(policy.limits[index] > 0); require(policy.limits.length == 2);",
         vec!["<policy.limits.1>", "<policy.limits.0>"]),
        ("pubkey[2] keys, int index, bytes32 message", "signature sig",
         "require(checkSigFromStack(sig, keys[index], message));",
         vec!["<index>", "<keys.1>", "<keys.0>", "<message>"]),
        ("pubkey key", "signature sig",
         "if (checkSig(sig, key)) { require(true); } else { require(false); }",
         vec!["<key>"]),
        ("bytes32 digest, int deadline", "bytes preimage",
         "require(sha256(preimage) == digest); require(checkTime(deadline));",
         vec!["<digest>", "<deadline>"]),
        ("AssetGroup groupIndex, bytes32 txid, int gidx", "",
         "require(groupIndex.sumInputs >= 0); require(groupIndex.controlIs({ txid: txid, gidx: gidx }));",
         vec!["<groupIndex>", "<gidx>", "<txid>"]),
        ("Policy policy", "",
         "require(tx.outputs[0].script == new Child(policy));",
         vec![]),
    ] {
        let source = format!(
            "import \"policy.ark\"; import \"child.ark\"; contract C(int unused, Policy unusedPolicy, {parameters}, int unusedTail) {{ function spend({inputs}) {{ {body} }} }}"
        );
        let actual = arkade_script(&source, "spend");
        let placeholders = actual.asm.iter().filter(|token| token.starts_with('<') && !token.starts_with("<CONTRACT:")).map(String::as_str).collect::<Vec<_>>();
        assert_eq!(placeholders, expected, "{body}");
        let baseline = arkade_script(&source.replace("int unused, Policy unusedPolicy, ", "").replace(", int unusedTail", ""), "spend");
        assert_eq!(actual.asm, baseline.asm, "{body}");
        if body.contains("new Child") {
            assert!(actual.asm.contains(&"<CONTRACT:Child(<policy.key>,<policy.limits.0>,<policy.limits.1>)>".to_string()));
        }
    }
}

#[test]
fn final_use_liveness_keeps_repeated_reads_and_assignment_targets() {
    for (body, expected) in [
        (
            "require(x + x == y);",
            "OP_0 OP_PICK OP_1 OP_ROLL OP_ADD OP_1 OP_ROLL OP_1 OP_ROLL OP_NUMEQUAL",
        ),
        (
            "require(x == y); x = 7; require(true);",
            "OP_1 OP_ROLL OP_1 OP_ROLL OP_NUMEQUAL OP_VERIFY OP_1",
        ),
        (
            "x = x + 1; require(x == y);",
            "OP_1 OP_ADD OP_1 OP_ROLL OP_1 OP_ROLL OP_NUMEQUAL",
        ),
    ] {
        let source = format!("contract FinalUse() {{ function spend(int x, int y) {{ {body} }} }}");
        assert_eq!(
            arkade_script(&source, "spend").asm.join(" "),
            expected,
            "{body}"
        );
    }
}

#[test]
fn short_circuit_operands_are_read_inside_their_branch() {
    for (body, expected) in [
        (
            "require(x == y || z > 0);",
            "OP_1 OP_ROLL OP_1 OP_ROLL OP_NUMEQUAL OP_IF OP_1 OP_ELSE OP_0 OP_PICK OP_0 OP_GREATERTHAN OP_ENDIF OP_NIP",
        ),
        (
            "require(z > 0 || z < x); require(y == 1);",
            "OP_2 OP_PICK OP_0 OP_GREATERTHAN OP_IF OP_1 OP_ELSE OP_2 OP_PICK OP_1 OP_PICK OP_LESSTHAN OP_ENDIF OP_NIP OP_VERIFY OP_1 OP_NUMEQUAL OP_NIP",
        ),
    ] {
        let source =
            format!("contract ShortCircuit() {{ function spend(int x, int y, int z) {{ {body} }} }}");
        assert_eq!(arkade_script(&source, "spend").asm.join(" "), expected, "{body}");
    }
}

#[test]
fn top_binding_reassignment_keeps_branch_layouts() {
    let script = arkade_script(
        r#"
contract BranchReplace() {
    function spend(int x, bool choose) {
        if (choose) {
            x = x + 1;
        } else {
            x = 7;
        }
        require(x > 0);
    }
}
"#,
        "spend",
    );

    let if_index = script.asm.iter().position(|token| token == OP_IF).unwrap();
    let else_index = script
        .asm
        .iter()
        .position(|token| token == OP_ELSE)
        .unwrap();
    let end_index = script
        .asm
        .iter()
        .position(|token| token == OP_ENDIF)
        .unwrap();
    assert!(contains_tokens(
        &script.asm[if_index..else_index],
        &["OP_0", OP_PICK, "OP_1", OP_ADD]
    ));
    assert_eq!(&script.asm[else_index + 1..end_index], ["OP_7"]);
    assert!(!script.asm.iter().any(|token| token == OP_PUT));
    assert_eq!(
        &script.asm[end_index + 1..],
        ["OP_NIP", "OP_0", OP_GREATERTHAN]
    );
    for (x, choose, expected) in [(-1, 1, 0), (0, 1, 1), (-9, 0, 1)] {
        assert_eq!(run(&script.asm, &[x, choose]), Some(vec![expected]));
    }
}

#[test]
fn final_use_after_a_private_call_consumes_the_caller_binding() {
    let script = arkade_script(
        r#"
contract Framed() {
    function spend(int x, int y) {
        require(double(x) > 0);
        require(double(x) == y);
        require(x >= 1);
    }
    private function double(int v) int {
        return v * 2;
    }
}
"#,
        "spend",
    );

    assert_eq!(
        script
            .asm
            .windows(4)
            .filter(|tokens| *tokens == ["OP_0", OP_PICK, "OP_2", OP_MUL])
            .count(),
        2,
        "each helper invocation should read the caller slot directly: {:?}",
        script.asm,
    );
    assert!(script
        .asm
        .iter()
        .all(|token| token != OP_PUT && token != "OP_NIP"));
    assert!(
        script.asm.ends_with(&[
            OP_VERIFY.to_string(),
            "OP_1".to_string(),
            OP_GREATERTHANOREQUAL.to_string()
        ]),
        "the caller's final read after a call must consume the slot: {:?}",
        script.asm
    );
}

#[test]
fn readonly_private_arguments_alias_caller_slots_but_mutated_arguments_copy() {
    let script = arkade_script(
        r#"
contract C() {
    function spend(int x) {
        let earlier = x + 1;
        require(outer(x) == earlier + x - 1);
        require(bump(x) == x + 1);
    }
    private function outer(int v) int { return inner(v); }
    private function inner(int w) int { return w * 2; }
    private function bump(int v) int { if (v > 0) { v = v + 1; } return v; }
}
"#,
        "spend",
    );

    assert_eq!(&script.asm[..4], ["OP_0", OP_PICK, "OP_1", OP_ADD]);
    assert!(contains_tokens(
        &script.asm,
        &["OP_1", OP_PICK, "OP_2", OP_MUL]
    ));
    // bump writes its copy; the caller's `x + 1` still reads the original x.
    assert!(contains_tokens(
        &script.asm,
        &[
            "OP_0",
            OP_PICK,
            "OP_0",
            OP_GREATERTHAN,
            OP_IF,
            "OP_0",
            OP_PICK,
            "OP_1",
            OP_ADD,
            OP_ELSE,
            "OP_0",
            OP_PICK,
            OP_ENDIF,
            "OP_1",
            OP_ROLL,
            "OP_1",
            OP_ADD
        ]
    ));
    assert_eq!(run(&script.asm, &[3]), Some(vec![1]));
    assert_eq!(run(&script.asm, &[-3]), Some(vec![0]));
}

#[test]
fn readonly_constructor_argument_preserves_constructor_access() {
    let script = arkade_script(
        r#"
contract C(int base) {
    function spend() { require(sum(base) == base * 2); }
    private function sum(int value) int { return value + base; }
}
"#,
        "spend",
    );

    assert_eq!(
        &script.asm[..6],
        ["<base>", "<base>", OP_ADD, "<base>", "OP_2", OP_MUL]
    );
}

#[test]
fn struct_and_field_arguments_compile_alike() {
    let source = |call: &str, parameters: &str, id: &str| {
        format!(
            r#"
contract C(AssetId id) {{
    function spend() {{
        require({call} > 0);
        require(tx.outputs[0].assets.lookup(id) > 0);
    }}
    private function held(int index, {parameters}) int {{
        let row = tx.inputs[index].assets.tryLookup({id});
        if (row.found) {{ return row.amount; }}
        return 0;
    }}
}}
"#
        )
    };
    let whole = arkade_script(&source("held(0, id)", "AssetId a", "a"), "spend");
    let fields = arkade_script(
        &source(
            "held(0, id.txid, id.gidx)",
            "bytes32 txid, int gidx",
            "AssetId { txid: txid, gidx: gidx }",
        ),
        "spend",
    );

    assert_eq!(whole.asm, fields.asm);
    assert_eq!(
        &whole.asm[..4],
        ["OP_0", "<id.txid>", "<id.gidx>", "OP_INSPECTINASSETLOOKUP"]
    );
}

#[test]
fn helpers_writing_a_struct_field_copy_the_argument() {
    let script = arkade_script(
        r#"
contract C() {
    function spend(AssetId id, int expected) {
        require(bump(id) == expected);
        require(id.gidx == expected - 1);
    }
    private function bump(AssetId a) int {
        a.gidx = a.gidx + 1;
        return a.gidx;
    }
}
"#,
        "spend",
    );

    // The write lands on a copy, so the second require compares the original gidx.
    assert_eq!(
        script.asm.join(" "),
        "OP_SIZE 32 OP_EQUALVERIFY OP_DROP OP_0 OP_PICK OP_1 OP_ADD OP_2 OP_PICK OP_NUMEQUAL \
         OP_VERIFY OP_1 OP_ROLL OP_1 OP_SUB OP_1 OP_ROLL OP_1 OP_ROLL OP_NUMEQUAL"
    );
}

#[test]
fn caller_top_slot_rebinding_ignores_same_named_helper_locals() {
    let script = arkade_script(
        r#"
contract C() {
    function spend(int y, bool c) {
        let x = y;
        x = helper(y, c);
        require(x > 0);
    }
    private function helper(int y, bool c) int {
        let x = y + 1;
        if (c) { require(x > 0); }
        return 5;
    }
}
"#,
        "spend",
    );

    assert!(contains_tokens(
        &script.asm,
        &[OP_IF, "OP_0", OP_PICK, "OP_0", OP_GREATERTHAN, OP_VERIFY]
    ));
    let end = script
        .asm
        .iter()
        .rposition(|token| token == OP_ENDIF)
        .unwrap();
    assert_eq!(&script.asm[end + 1..], ["OP_5", "OP_0", OP_GREATERTHAN]);
    assert_eq!(run(&script.asm, &[-1, 0]), Some(vec![1]));
    assert_eq!(run(&script.asm, &[-1, 1]), None);
}

#[test]
fn else_if_compiles_as_the_nested_else_block() {
    let contract = |body: &str| {
        format!("contract C() {{ function spend(int x, int y) {{ {body} require(y > 0); }} }}")
    };
    let chained = contract(
        "if (x == 1) { y = y + 1; } else if (x == 2) { y = y * 2; } else { require(x > 2); }",
    );
    let nested = contract(
        "if (x == 1) { y = y + 1; } else { if (x == 2) { y = y * 2; } else { require(x > 2); } }",
    );
    for compile in [compile, arkade_compiler::compile] {
        let asm = |source: &str| common::arkade_asm(&compile(source).unwrap(), "spend");
        assert_eq!(asm(&chained), asm(&nested));
        assert_eq!(asm(&chained).matches(OP_IF).count(), 2, "{}", asm(&chained));
    }
}

#[test]
fn an_if_that_only_runs_its_else_arm_is_a_notif() {
    let script = arkade_script(
        "contract C() { function spend(int a, int b) { int r = a; if (a > b) { } else { r = b * 3; } require(r > 0); } }",
        "spend",
    );
    assert!(
        script.asm.iter().any(|token| token == OP_NOTIF),
        "{:?}",
        script.asm
    );
    assert!(
        !script.asm.iter().any(|token| token == OP_ELSE),
        "{:?}",
        script.asm
    );
    for (a, b, holds) in [(5, 1, 1), (-5, 1, 1), (-5, -9, 0), (-9, -5, 0)] {
        assert_eq!(run(&script.asm, &[a, b]), Some(vec![holds]), "{a} {b}");
    }
}

#[test]
fn the_code_both_arms_of_an_if_end_on_runs_once_after_it() {
    let source = "contract C() { function spend(int a, int b) { int r = 0; if (a > b) { r = a * 3; } else { r = b * 5; } require(r > 7); } }";
    let output = arkade_compiler::compile(source).expect("compiles");
    let script = common::group(&output, "spend")
        .arkade
        .clone()
        .expect("spend");
    let muls = script.asm.iter().filter(|token| *token == OP_MUL).count();
    assert_eq!(muls, 1, "{:?}", script.asm);
    for (a, b, holds) in [(3, 1, 1), (2, 1, 0), (1, 2, 1), (-1, 1, 0)] {
        assert_eq!(run(&script.asm, &[a, b]), Some(vec![holds]), "{a} {b}");
    }
}
