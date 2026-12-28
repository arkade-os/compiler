use crate::common;
use crate::common::compile_unoptimized as compile;
use crate::common::*;

#[test]
fn nested_private_calls_preserve_constructor_scope_and_public_abi() {
    let output = compile(r#"
struct Policy { int minimum; int[2] limits; }
contract Vault(Policy policy, pubkey owner) {
    function spend(signature sig, int amount) {
        authorize(sig);
        require(sufficient(amount + 1));
    }
    private function sufficient(int amount) bool {
        return amount >= minimum();
    }
    private function minimum() int {
        if (policy.minimum > policy.limits[0]) { return policy.minimum; }
        return policy.limits[0];
    }
    private function authorize(signature sig) {
        require(checkSig(sig, owner));
    }
    function exit(signature sig) tapscript { require(older(blocks(10))); require(checkSig(sig, owner)); }
}
"#).expect("nested calls");
    let warnings = feature_warnings(&output);
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(
        output
            .functions
            .iter()
            .map(|g| g.name.as_str())
            .collect::<Vec<_>>(),
        ["spend", "exit"]
    );
    assert_eq!(arkade_inputs(&output, "spend"), ["sig", "amount"]);
    assert_eq!(witness_names(&output, "spend", "spend"), ["operatorSig"]);
    let asm = arkade_asm_tokens(&output, "spend");
    assert_eq!(
        after_guard(&asm).join(" "),
        "<owner> OP_CHECKSIG OP_VERIFY OP_1 OP_ADD \
         <policy.minimum> <policy.limits.0> OP_GREATERTHAN \
         OP_IF <policy.minimum> OP_ELSE <policy.limits.0> OP_ENDIF \
         OP_1 OP_ROLL OP_1 OP_ROLL OP_GREATERTHANOREQUAL"
    );
    assert!(!asm.iter().any(|s| s == "<policy.limits.1>"));
    assert!(asm.iter().all(|s| !s.contains('$') && s != "OP_RETURN"));
    assert_eq!(
        leaf_asm(&output, "spend", "spend"),
        "<OPERATOR_KEY:spend> OP_CHECKSIG"
    );
}

#[test]
fn constructor_pruning_follows_only_reachable_private_calls() {
    let output = compile(
        r#"
contract C(int retained, int unused) {
    function spend() { require(outer() > 0); }
    function independent() { require(true); }
    private function outer() int { return inner(); }
    private function inner() int { return retained; }
    private function uncalled() int { return unused; }
}
"#,
    )
    .expect("constructor references in nested helpers");
    assert_eq!(output.parameters.len(), 2);
    let spend = arkade_asm_tokens(&output, "spend");
    assert_eq!(after_guard(&spend)[0], "<retained>");
    assert!(!spend.iter().any(|token| token == "<unused>"));
    let independent = arkade_asm_tokens(&output, "independent");
    assert!(!independent.iter().any(|token| token.starts_with('<')));
}

#[test]
fn composite_arguments_and_results_and_native_result_structs() {
    let output = compile(
        r#"
struct Pair { int left; int[2] right; }
struct Wrapped { Pair pair; ECPoint point; }
contract Composite(Pair initial) {
    private function copy(Pair value) Pair { return value; }
    private function make(int x) Pair { return { left: x, right: [x + 1, x + 2] }; }
    private function values(int[2] items) int[2] { items[0] = items[0] + 1; return items; }
    private function point(ECPoint base, int n) ECPoint { return ecMul(base, n, 0); }
    private function xCoordinate(ECPoint point) int { return point.x; }
    function spend(int amount, ECPoint base) {
        Pair nested = { left: amount, right: values([amount, amount + 1]) };
        Wrapped wrapped = { pair: make(amount), point: point(base, amount) };
        require(nested.right[0] == amount + 1);
        require(wrapped.pair.left == amount);
        Pair pair = copy(make(amount));
        let other = copy(initial);
        int[2] result = values(pair.right);
        let point = point(base, amount);
        require(xCoordinate(point) >= 0);
        require(result[0] == pair.right[0] + 1);
        require(other.left == initial.left);
    }
}
"#,
    )
    .expect("composite calls");
    assert!(
        common::feature_warnings(&output).is_empty(),
        "{:?}",
        output.warnings
    );
    assert_eq!(output.functions.len(), 1);
    assert!(arkade_asm_tokens(&output, "spend")
        .iter()
        .any(|s| s == "OP_ROLL"));
    assert!(arkade_asm_tokens(&output, "spend")
        .iter()
        .any(|s| s == "OP_ECMUL"));
}

#[test]
fn statements_after_an_if_whose_arms_both_return_compile() {
    compile(
        "contract C() {
            private function f(bool c) int {
                int x;
                if (c) { x = 1; return x; } else { return 2; }
                return x;
            }
            function spend(bool c, int r) { require(f(c) == r); }
        }",
    )
    .expect("the unreachable return is skipped");
}

#[test]
fn branched_composite_return_moves_result_slots() {
    let output = compile(
        r#"
struct Pair { int left; int right; }
contract C() {
    function spend(bool choose, Pair a, Pair b) {
        Pair result = select(choose, a, b);
        require(result.left >= 0);
    }
    private function select(bool choose, Pair a, Pair b) Pair {
        if (choose) { return a; }
        return b;
    }
}
"#,
    )
    .expect("branched composite return");
    // `a` lies above `b`, so the taken branch moves it down over `b`'s slots.
    assert_eq!(
        after_guard(&arkade_asm_tokens(&output, "spend")).join(" "),
        "OP_0 OP_PICK OP_0NOTEQUAL OP_1 OP_PICK OP_EQUALVERIFY \
         OP_IF OP_1 OP_PUT OP_1 OP_PUT OP_ELSE OP_DROP OP_DROP OP_ENDIF \
         OP_NIP OP_0 OP_GREATERTHANOREQUAL"
    );
}

#[test]
fn helper_requirements_count_on_all_paths_including_expression_calls() {
    for body in [
        "checked();",
        r#"@allow(unused-variable, "kept") let value = checkedValue(); value = value + 1;"#,
        "require(predicate());",
    ] {
        compile(&format!(
            r#"
contract Guards() {{
    function spend() {{ {body} }}
    private function checked() {{ require(true); }}
    private function checkedValue() int {{ checked(); return 1; }}
    private function predicate() bool {{ return true; }}
}}
"#
        ))
        .unwrap_or_else(|error| panic!("{body}: {error}"));
    }
    for helper in [
        "private function checked(bool skip) { if (skip) { return; } require(true); }",
        "private function checked(bool skip) { if (skip) { require(true); return; } }",
        "private function checked(bool skip) { return; require(true); }",
    ] {
        let source =
            format!("contract C() {{ function spend(bool skip) {{ checked(skip); }} {helper} }}");
        let error = compile(&source).expect_err("unguarded return").to_string();
        assert!(error.contains("spending path with no require"), "{error}");
    }
}

#[test]
fn invalid_function_signatures_calls_and_returns_are_rejected() {
    let cases = [
        ("function spend() bool { return true; }", "Arkade Script function 'spend' cannot declare a return type"),
        ("function spend() { require(true); return; }", "only allowed in private"),
        ("function spend() { missing(); require(true); }", "unknown function"),
        ("function spend() { require(true); spend(); }", "entrypoint and cannot be called"),
        ("function spend() { helper(); } private function helper() bool { return true; }", "must be used"),
        ("function spend() { require(helper()); } private function helper() { require(true); }", "does not return a value"),
        ("function spend() { helper(); require(true); } private function helper(int x) {}", "expects 1 arguments"),
        ("function spend() { helper(true); require(true); } private function helper(int x) {}", "expected 'int', got 'bool'"),
        ("function spend() { require(true); } private function helper() bool { return 1; }", "expected 'bool', got 'int'"),
        ("function spend() { require(true); } private function helper() int { return; }", "must return a value"),
        ("function spend() { require(true); } private function helper() { return 1; }", "cannot return a value"),
        ("function spend() { require(true); } private function helper(bool x) int { if (x) { return 1; } }", "every path"),
        ("function spend() { require(true); } private function helper() Missing { return 1; }", "unknown type"),
        ("function spend() { require(true); } private function helper() int { return helper(); }", "recursive function call"),
        ("function spend() { require(true); } private function a() { b(); } private function b() { a(); }", "recursive function call"),
        ("function spend(int x) { require(helper()); } private function helper() bool { return x > 0; }", "undefined"),
        ("function spend() { require(true); } private function helper() { let x = 1; let x = 2; }", "shadows"),
        ("function spend() { require(true); } private function helper() int[2] { return [1]; }", "expected 2 array elements"),
        ("function spend() { require(true); } private function helper() int[2] { return [1, true]; }", "expected 'int', got 'bool'"),
        ("function spend() { require(true); } private function checkSig() {}", "reserved"),
        ("function spend() { require(true); } function helper() internal {}", "unknown type 'internal'"),
        ("privatefunction spend() { require(true); }", "Parse error"),
        ("function spend() { require(true); } private function helper() tapscript {}", "cannot be private"),
    ];
    for (body, expected) in cases {
        let error = compile(&format!("contract C() {{ {body} }}"))
            .expect_err(body)
            .to_string();
        assert!(
            error.contains(expected),
            "{body}: expected {expected}, got {error}"
        );
    }
}

#[test]
fn tapscript_cannot_call_private_helpers() {
    for body in [
        "function exit(signature sig) tapscript { helper(); require(checkSig(sig, owner)); }",
        "function exit(signature sig) tapscript { require(helper()); require(checkSig(sig, owner)); }",
    ] {
        let source = format!("contract C(pubkey owner) {{ function spend() {{ require(true); }} private function helper() bool {{ return true; }} {body} }}");
        assert!(compile(&source).is_err(), "{body}");
    }
}

const TWEAKED: &str = r#"
struct Split { int fee; int[2] parts; }
contract C(pubkey owner, pubkey backup, bytes32 hash, int limit) {
    function first(int x) { require(x > limit); }
    private function check(Split split, int[2] extra, bool high) {
        require(split.fee + split.parts[1] + extra[0] >= limit, "low");
        if (high) { require(extra[1] > limit); }
    }
    private function untweaked(int x) { require(x > limit); }
    function last(int x) { untweaked(x); }
    function claim(bytes32 preimage, signature operatorSig) tapscript {
        require(sha256(preimage) == hash);
        require(checkSig(operatorSig, tweak(operator, check)));
    }
    function late(signature ownerSig, signature backupSig) tapscript {
        require(older(blocks(10)));
        require(checkMultisig([owner, tweak(backup, check)], [ownerSig, backupSig]));
    }
}
"#;

#[test]
fn a_tweaked_private_function_compiles_like_a_public_one_whether_or_not_it_is_called() {
    let call = "untweaked(x); check(Split { fee: x, parts: [x, 2] }, [x, 4], true);";
    let compilers: [fn(&str) -> Result<_, _>; 2] = [compile, arkade_compiler::compile];
    for compile in compilers {
        let private = compile(TWEAKED).expect("tweaked private function");
        let public = compile(&TWEAKED.replace("private function check", "function check"))
            .expect("tweaked public function");
        assert_eq!(private.code_hash, public.code_hash);
        let names: Vec<_> = private.functions.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(names, ["first", "check", "last"]);
        assert_eq!(arkade_inputs(&private, "check"), ["split", "extra", "high"]);

        let called =
            compile(&TWEAKED.replace("untweaked(x);", call)).expect("called and tweaked function");
        assert_eq!(
            arkade_asm_tokens(&called, "check"),
            arkade_asm_tokens(&private, "check")
        );
        let copy = TWEAKED
            .replace("untweaked(x);", &call.replace("check(", "copied("))
            .replace(
                "private function untweaked",
                r#"private function copied(Split split, int[2] extra, bool high) {
                    require(split.fee + split.parts[1] + extra[0] >= limit, "low");
                    if (high) { require(extra[1] > limit); }
                }
                private function untweaked"#,
            );
        assert_eq!(
            arkade_asm_tokens(&called, "last"),
            arkade_asm_tokens(&compile(&copy).expect("untweaked copy"), "last")
        );
    }
}

#[test]
fn a_private_function_has_only_the_leaves_that_tweak_to_it() {
    let source = |leaf: &str| {
        format!("contract C(pubkey owner, int limit) {{ private function pay(int x) {{ require(x > limit); }} function exit(signature s) tapscript {{ require(older(blocks(9))); require(checkSig(s, owner)); }} {leaf} }}")
    };
    for (leaf, name, asm) in [
        (
            "function late(signature s) tapscript { require(older(blocks(10))); require(checkSig(s, tweak(operator, pay))); }",
            "late",
            "10 OP_CHECKSEQUENCEVERIFY OP_DROP <OPERATOR_KEY:pay> OP_CHECKSIG",
        ),
        (
            "function pay(signature s) tapscript { require(older(blocks(10))); require(checkSig(s, tweak(operator, pay))); }",
            "pay",
            "10 OP_CHECKSEQUENCEVERIFY OP_DROP <OPERATOR_KEY:pay> OP_CHECKSIG",
        ),
        (
            "function pay(signature s) tapscript { require(checkSig(s, tweak(operator, pay))); }",
            "pay",
            "<OPERATOR_KEY:pay> OP_CHECKSIG",
        ),
        (
            "function both(signature o, signature s) tapscript { require(checkMultisig([owner, tweak(operator, pay)], [o, s])); }",
            "both",
            "<owner> OP_CHECKSIGVERIFY <OPERATOR_KEY:pay> OP_CHECKSIG",
        ),
    ] {
        let output = compile(&source(leaf)).unwrap_or_else(|error| panic!("{leaf}: {error}"));
        let names: Vec<_> = output.functions.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(names, ["pay", "exit"], "{leaf}");
        assert_eq!(group(&output, "pay").leaves.len(), 1, "{leaf}");
        assert_eq!(leaf_asm(&output, "pay", name), asm, "{leaf}");
    }
    let output = compile(&source("")).expect("untweaked private function");
    assert_eq!(output.functions.len(), 1);
}

#[test]
fn invalid_tweaks_to_private_functions_are_rejected() {
    let leaf = "function leaf(signature s) tapscript { require(checkSig(s, tweak(operator, f))); }";
    for (body, expected) in [
        (
            format!("static function f(int x) {{ require(x > 5); }} {leaf}"),
            "line 1, column 79: tapscript `leaf` cannot bind to `f`, which is static and so has no Arkade Script of its own",
        ),
        (
            format!("private function f(int x) bool {{ return x > 5; }} {leaf}"),
            "line 1, column 83: tapscript `leaf` cannot bind to `f`, which returns a value and so has no Arkade Script of its own",
        ),
        (
            "static function f(int x) { require(x > 5); } function f(signature s) tapscript { require(checkSig(s, operator)); }".into(),
            "tapscript `f` cannot bind to `f`, which is static",
        ),
        (
            "private function f(int x) { require(x > 5); } function f(signature s) tapscript { require(checkSig(s, operator)); }".into(),
            "function-bound tapscript `f` must tweak a key to `f`",
        ),
        (
            format!("private function g(int x) {{ require(x > 5); }} {leaf}"),
            "tweak(operator, f) in tapscript `leaf`: no function named `f`",
        ),
        (
            format!("private function f(int x) {{ require(x > 5); if (x > 9) {{ return; }} require(x > limit); }} {leaf}"),
            "line 1, column 82: return is only allowed in private functions that no tapscript tweaks a key to: 'f'",
        ),
        (
            format!("private function f(int x) {{ if (x > 5) {{ require(x < limit); }} }} {leaf}"),
            "line 1, column 42: function 'f' has a spending path with no require()",
        ),
    ] {
        let source = format!("contract C(int limit) {{ {body} }}");
        let error = compile(&source).expect_err(&body).to_string();
        assert!(error.contains(expected), "{body}: expected {expected}, got {error}");
    }
}

#[test]
fn calls_and_returns_reject_nested_expression_type_errors() {
    let error = compile(
        r#"
struct Flag { bool value; }
contract C() {
    function spend() { check(1 == true); }
    private function check(bool value) { require(value); }
    private function array() bool[1] { return [1 == true]; }
    private function flag() Flag { return { value: 1 == true }; }
}
"#,
    )
    .expect_err("type mismatches are rejected")
    .to_string();
    for (line, column) in [(4, 30), (6, 48), (7, 52)] {
        assert!(
            error.contains(&format!(
                "line {line}, column {column}: comparison '==' is not defined between 'int' and 'bool'"
            )),
            "{error}"
        );
    }
}

#[test]
fn early_returns_in_nested_loops_and_void_helpers_compile() {
    let output = compile(
        r#"
contract Early(int minimum) {
    private function first(int[2] values) int {
        for (i, value) in values {
            for (j, candidate) in values {
                if (candidate >= minimum) { return candidate + i + j; }
            }
        }
        return minimum;
    }
    private function checked(bool skip) {
        require(true);
        if (skip) { return; }
        require(false);
    }
    function spend(int[2] values, bool skip) {
        let returnValue = first(values);
        checked(skip);
        require(returnValue >= minimum);
    }
}
"#,
    )
    .expect("early returns");
    let warnings = feature_warnings(&output);
    assert!(warnings.is_empty(), "{warnings:?}");
}
