//! CashScript-style type-system error detection tests.
//!
//! CashScript pioneered compile-time type checking for smart contract languages
//! that compile to Bitcoin Script.  These tests verify that the Arkade type
//! checker surfaces the same class of errors:
//!
//! - **Swapped arguments** — `checkSig(pubkey, sig)` instead of `checkSig(sig, pubkey)`.
//! - **Undeclared variable** — assigning to a name never declared.
//! - **Numeric types** — comparing BigNum introspection values with plain `int` values.
//! - **Wrong hash type** — passing an `int` where `bytes32` is expected.
//! - **Non-boolean if condition** — using an integer expression as a branch condition.
//!
//! Type errors are fatal; `ContractJson.warnings` carries only non-type issues.

use crate::common;
use arkade_compiler::artifact::ContractJson;
use arkade_compiler::compile;
use std::collections::BTreeMap;

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn compile_ok(source: &str) -> ContractJson {
    compile(source).unwrap_or_else(|e| panic!("unexpected compile error: {e}"))
}

fn compile_error(source: &str) -> String {
    compile(source)
        .expect_err("contract must fail validation")
        .to_string()
}

// ─── Swapped sig / pubkey ─────────────────────────────────────────────────────

#[test]
fn swapped_checksig_args_are_rejected() {
    // The contract declares `pubkey sig, signature owner` — the *names* clearly
    // describe the types but are passed in the wrong order to checkSig.
    let source = r#"
contract Swapped(pubkey owner) {
    function spend(pubkey sig, signature ownerSig) {
        require(checkSig(sig, ownerSig));
    }
}"#;
    // sig is pubkey, ownerSig is signature → arguments are swapped
    let error = compile_error(source);
    assert!(
        error.contains("expected 'signature'"),
        "swapped checkSig arguments must be rejected: {error}"
    );
}

#[test]
fn correct_checksig_order_produces_no_type_warning() {
    let source = r#"
contract Correct(pubkey owner) {
    function spend(signature ownerSig) {
        require(checkSig(ownerSig, owner));
    }
}"#;
    compile_ok(source);
}

// ─── Undeclared variable assignment ──────────────────────────────────────────

#[test]
fn assignment_to_undeclared_variable_is_rejected() {
    let source = r#"
contract UndeclaredAssign(pubkey owner) {
    function spend(signature ownerSig) {
        undeclaredVar = 42;
        require(checkSig(ownerSig, owner));
    }
}"#;
    let error = compile_error(source);
    assert!(
        error.contains("assignment to undeclared variable 'undeclaredVar'"),
        "assignment to an undeclared variable must be rejected: {error}"
    );
}

#[test]
fn assignment_to_declared_let_binding_produces_no_warning() {
    let source = r#"
contract DeclaredAssign(pubkey owner) {
    function spend(signature ownerSig) {
        let x = 1;
        x = 2;
        require(x == 2);
        require(checkSig(ownerSig, owner));
    }
}"#;
    compile_ok(source);
}

// ─── Introspection / int comparison ──────────────────────────────────────────

#[test]
fn introspected_value_vs_int_comparison_produces_no_type_warning() {
    let source = r#"
contract MixedTypes(pubkey owner, int minValue) {
    function spend(signature ownerSig) {
        require(tx.inputs[0].value >= minValue);
        require(checkSig(ownerSig, owner));
    }
}"#;
    compile_ok(source);
}

#[test]
fn integer_equality_across_widths_produces_no_type_warning() {
    // Equality between int params/literals and numeric introspection values is
    // well-defined, exactly like ordered comparisons.
    let source = r#"
contract IntEquality(pubkey owner, int expectedValue, int expectedVersion) {
    function spend(signature ownerSig) {
        require(tx.inputs[0].value == expectedValue);
        require(tx.version == expectedVersion);
        require(tx.version == 2);
        require(checkSig(ownerSig, owner));
    }
}"#;
    compile_ok(source);
}

#[test]
fn introspected_value_comparison_produces_no_type_warning() {
    // Introspected values are emitted as BigNums.
    let source = r#"
contract SameTypes(pubkey owner) {
    function spend(signature ownerSig) {
        require(tx.inputs[0].value >= tx.outputs[0].value);
        require(checkSig(ownerSig, owner));
    }
}"#;
    compile_ok(source);
}

// ─── Wrong hash type ─────────────────────────────────────────────────────────

#[test]
fn non_bytes32_hash_param_is_rejected() {
    // sha256(preimage) == hashVal where hashVal is declared as `int`.
    let source = r#"
contract BadHashType(pubkey owner, int hashVal) {
    function claim(bytes32 preimage) {
        require(sha256(preimage) == hashVal);
    }
}"#;
    let error = compile_error(source);
    assert!(
        error.contains("comparison '==' is not defined between 'bytes32' and 'int'"),
        "wrong hash type must be rejected: {error}"
    );
}

#[test]
fn bytes32_hash_param_produces_no_type_warning() {
    let source = r#"
contract CorrectHashType(pubkey owner, bytes32 hashVal) {
    function claim(bytes32 preimage) {
        require(sha256(preimage) == hashVal);
    }
}"#;
    compile_ok(source);
}

// ─── Non-boolean if condition ─────────────────────────────────────────────────

#[test]
fn non_boolean_if_condition_is_rejected() {
    // `tx.inputs[0].value` is an int, not bool — using it as an if condition.
    let source = r#"
contract NonBoolCond(pubkey owner) {
    function spend(signature ownerSig) {
        if (tx.inputs[0].value) {
            require(checkSig(ownerSig, owner));
        } else {
            require(checkSig(ownerSig, owner));
        }
    }
}"#;
    let error = compile_error(source);
    assert!(
        error.contains("if condition has type 'int', expected bool"),
        "non-boolean if condition must be rejected: {error}"
    );
}

#[test]
fn checksig_expr_if_condition_is_valid() {
    // checkSig(...) as a condition returns bool — no warning expected.
    let source = r#"
contract BoolCond(pubkey owner) {
    function spend(signature ownerSig, signature altSig) {
        if (checkSig(ownerSig, owner)) {
            require(checkSig(ownerSig, owner));
        } else {
            require(checkSig(altSig, owner));
        }
    }
}"#;
    compile_ok(source);
}

// ─── Stack-unsafe type errors are fatal ───────────────────────────────────────

#[test]
fn stack_unsafe_type_errors_are_fatal() {
    let source = r#"
contract MultiTypeError(pubkey owner, int badHash) {
    function spend(pubkey sigSwapped, signature ownerSwapped) {
        require(checkSig(sigSwapped, ownerSwapped));
        require(sha256(sigSwapped) == badHash);
    }
}"#;
    let error = compile_error(source);
    assert!(
        error.contains("expected 'signature'"),
        "signature argument errors must stop compilation: {error}"
    );
}

// ─── checkSigFromStack argument order ────────────────────────────────────────

#[test]
fn swapped_checksigfromstack_args_are_rejected() {
    // checkSigFromStack(pubkey, sig, msg) — first two are swapped
    let source = r#"
contract SwappedCsfs(pubkey owner) {
    function spend(pubkey sigSwapped, signature pkSwapped, bytes32 msg) {
        require(checkSigFromStack(sigSwapped, pkSwapped, msg));
    }
}"#;
    let error = compile_error(source);
    assert!(
        error.contains("expected 'signature'"),
        "swapped checkSigFromStack arguments must be rejected: {error}"
    );
}

// ─── Warnings remain available to callers without entering artifacts ─────────

#[test]
fn warnings_are_not_serialized_in_artifacts() {
    // `minVal` is never read, which warns without failing compilation.
    let source = r#"
contract HasWarnings(pubkey owner, int minVal) {
    function spend(signature ownerSig) {
        require(checkSig(ownerSig, owner));
    }
}"#;
    let output = compile_ok(source);
    assert!(
        output.warnings.iter().any(|w| w.starts_with("warning[")),
        "warnings must be tagged with warning[...] prefix; got: {:?}",
        output.warnings
    );
    let json = serde_json::to_string(&output).expect("serialize to JSON");
    assert!(
        !json.contains("\"warnings\""),
        "warnings must stay out of serialized artifacts"
    );
}

// ─── CashScript-parity strictness ────────────────────────────────────────────

#[test]
fn cashscript_parity_rejections() {
    for (body, expected) in [
        (
            "require(true + 1 == a);",
            "arithmetic '+' operand has type 'bool'",
        ),
        ("require(a / 0 == 1);", "division by zero"),
        ("require(a % 0 == 1);", "modulo by zero"),
        (
            "require(a == b);",
            "comparison '==' is not defined between 'int' and 'bytes'",
        ),
        (
            "require(h20 == h32);",
            "comparison '==' is not defined between 'bytes20' and 'bytes32'",
        ),
        (
            "require(flag == 1);",
            "comparison '==' is not defined between 'bool' and 'int'",
        ),
        (
            "int unread = a; require(a == 1);",
            "variable 'unread' in function 'spend' is never used",
        ),
        (
            "int bytes = a; require(bytes == 1);",
            "'bytes' uses a reserved keyword or type name",
        ),
    ] {
        let source = format!("contract Strict(bytes20 h20, bytes32 h32, bool flag) {{ function spend(int a, bytes b) {{ require(h20 == b && h32 == b && flag && a == a && b == b); {body} }} }}");
        let error = compile_error(&source);
        assert!(error.contains(expected), "{body}: {error}");
    }
    let error = compile_error(
        "contract Strict(pubkey owner) { function spend() { require(true); } function spend(signature sig, bytes extra) tapscript { require(checkSig(sig, owner)); } }",
    );
    assert!(
        error.contains("input 'extra' in tapscript 'spend' is never used"),
        "{error}"
    );
    let unused_param = compile_error(
        "contract Strict(pubkey owner) { function spend(signature sig, int amount) { require(checkSig(sig, owner)); } }",
    );
    assert!(
        unused_param.contains("parameter 'amount' of function 'spend' is never used"),
        "{unused_param}"
    );
}

#[test]
fn let_is_reserved_in_variable_names() {
    for source in [
        "contract Demo() { function spend() { int let = 5; require(let == 5); } }",
        "contract Demo() { function spend() { int let; let = 5; require(let == 5); } }",
        "contract Demo() { function spend() { let let = 5; require(let == 5); } }",
        "contract Demo(int let) { function spend() { require(let == 5); } }",
        "contract Demo() { function spend(int let) { require(let == 5); } }",
        "contract Demo(pubkey owner) { function spend(signature let) tapscript { require(checkSig(let, owner)); } }",
        "contract Demo() { function spend() { int[1] values = [5]; for (let, value) in values { require(let == 0 && value == 5); } } }",
        "contract Demo() { function spend() { int[1] values = [5]; for (index, let) in values { require(index == 0 && let == 5); } } }",
    ] {
        let error = compile_error(source);
        assert!(
            error.contains("'let' uses a reserved keyword or type name"),
            "{source}: {error}"
        );
    }
    compile_ok(
        "contract Demo() { function spend() { int letter = 5; int let_value; let_value = letter; require(let_value == 5); } }",
    );
}

#[test]
fn cashscript_parity_acceptances() {
    let output = compile_ok(
        "contract Strict(pubkey owner, bytes key, int unused) { function spend(signature sig) { require(owner == key); require(checkSig(sig, owner)); } }",
    );
    assert_eq!(
        common::feature_warnings(&output),
        ["warning[unused-parameter]: line 1, column 46: constructor parameter 'unused' is never used (main.ark)"]
    );
}

// ─── Casts ───────────────────────────────────────────────────────────────────

#[test]
fn casts_narrow_bytes_and_check_sized_lengths() {
    let output = compile_ok(
        r#"
contract Casts(pubkey owner, int gidx) {
    function spend(signature sig, bytes data) {
        bytes32 id = bytes32(substr(data, 0, 32));
        bytes20 short = bytes20(substr(data, 32, 20));
        pubkey key = pubkey(substr(data, 52, 32));
        require(tx.outputs[0].assets.lookup({ txid: id, gidx: gidx }) > 0);
        require(short != 0x00);
        require(checkSig(sig, key));
        require(bytes32Of(data) == id);
    }
    private function bytes32Of(bytes value) bytes32 { return sha256(value); }
}"#,
    );
    let asm = common::arkade_asm(&output, "spend");
    assert!(asm.contains("OP_SUBSTR OP_SIZE 32 OP_EQUALVERIFY"), "{asm}");
    assert!(asm.contains("OP_SUBSTR OP_SIZE 20 OP_EQUALVERIFY"), "{asm}");
    assert_eq!(
        asm.matches("OP_SIZE").count(),
        2,
        "pubkey casts are unchecked: {asm}"
    );

    for (cast, source_type) in [
        ("bytes32(n)", "int"),
        ("bytes20(h)", "bytes32"),
        ("pubkey(n)", "int"),
    ] {
        let error = compile_error(&format!(
            "contract Casts(pubkey owner, bytes32 h) {{ function spend(int n) {{ let x = {cast}; require(x == x && n == n && h == h && owner == owner); }} }}"
        ));
        assert!(
            error.contains(&format!("cannot cast '{source_type}'")),
            "{cast}: {error}"
        );
    }
}

#[test]
fn int_casts_fold_hex_literals_and_convert_bools() {
    let output = compile_ok(
        r#"
contract HexCasts(pubkey owner) {
    const int MAX = int(0x7fffffffffffffff);
    function spend(signature sig, int n, bool flag) {
        require(n <= MAX && n >= int(0x0100) && n != int(0x00));
        require(n * 2 < int(0xFFffffffffffffffff));
        require(int(flag) == 1);
        require(bool(n) == flag);
        require(checkSig(sig, owner));
    }
}"#,
    );
    let asm =
        common::arkade_asm(&output, "spend").replace("0x74797065 OP_INSPECTINTENTMESSAGE", "");
    for expected in [
        "9223372036854775807 OP_LESSTHANOREQUAL",
        "4722366482869645213695 OP_LESSTHAN",
        "256 OP_GREATERTHANOREQUAL",
        "0 OP_NUMNOTEQUAL",
    ] {
        assert!(asm.contains(expected), "{expected}: {asm}");
    }
    assert_eq!(
        asm.matches("OP_0NOTEQUAL").count(),
        3,
        "the bool witness check, and int(bool) and bool(int) normalize: {asm}"
    );
    assert!(!asm.contains("0x"), "hex casts fold away: {asm}");

    for (source, message) in [
        ("require(int(data) == n);", "cannot cast 'bytes' to 'int'"),
        ("require(int(\"ab\") == n);", "cannot cast 'bytes' to 'int'"),
        (
            "require(bool(data) == flag);",
            "cannot cast 'bytes' to 'bool'",
        ),
    ] {
        let error = compile_error(&format!(
            "contract E() {{ function spend(bytes data, int n, bool flag) {{ {source} require(data == data && n == n && flag == flag); }} }}"
        ));
        assert!(error.contains(message), "{source}: {error}");
    }
    let error = compile_error(
        "contract F() { function spend(int n) { require(n == n); } private function int(int a) int { return a; } }",
    );
    assert!(
        error.contains("function 'int' uses a reserved keyword or type name"),
        "{error}"
    );
    let asm = common::arkade_asm(
        &compile_ok(
            "contract G() { const int BIG = int(0x8000000000000000); function spend(int n) { require(n < BIG); } }",
        ),
        "spend",
    );
    assert!(asm.contains("9223372036854775808 OP_LESSTHAN"), "{asm}");
}

#[test]
fn bytes_casts_convert_scalars_and_widen_bytes() {
    let output = compile_ok(
        r#"
contract BytesCasts(pubkey owner) {
    function spend(signature sig, int n, bytes data, bytes20 h20, bytes32 h32, bool flag) {
        bytes encoded = bytes(n + 1);
        require(encoded + bytes(-128) == data);
        require(sha256(bytesOf(n)) == h32);
        require(bytes(0) == "");
        require(bytes(false) == "" && bytes(true) == 0x01);
        require(bytes(flag) == encodeBool(flag));
        require(bytes(n > 0) == 0x01);
        require(bytes(data) == data && bytes(h20) == h20 && bytes(h32) == h32);
        require(bytes(owner) == owner && bytes(sig) == sig);
        require(checkSig(sig, owner));
    }
    private function bytesOf(int value) bytes { return bytes(value); }
    private function encodeBool(bool value) bytes { return bytes(value); }
}"#,
    );
    let asm = common::arkade_asm(&output, "spend");
    assert_eq!(asm.matches("OP_BIN2NUM").count(), 4, "{asm}");
    // `bytes(n > 0)` needs no normalization: the comparison already leaves 0 or 1.
    assert!(
        asm.contains("OP_0 OP_GREATERTHAN 0x01 OP_EQUALVERIFY"),
        "{asm}"
    );
    assert_eq!(asm.matches("OP_0NOTEQUAL").count(), 2, "{asm}");
    assert!(!asm.contains("OP_NUM2BIN"), "{asm}");
    // Only the h20 and h32 witness inputs are width-checked; widening casts add none.
    assert_eq!(asm.matches("OP_SIZE").count(), 2, "{asm}");
    assert_eq!(
        common::arkade_inputs(&output, "spend"),
        ["sig", "n", "data", "h20", "h32", "flag"]
    );
    let group = common::group(&output, "spend");
    assert!(!group.leaves.is_empty());
    assert!(group.leaves.iter().all(|leaf| !leaf
        .asm
        .iter()
        .any(|op| op == "OP_BIN2NUM" || op == "OP_0NOTEQUAL")));

    let error = compile_error(
        "contract C() { function spend(AssetGroup value) { require(bytes(value) == 0x01); } }",
    );
    assert!(
        error.contains("cannot cast 'AssetGroup' to 'bytes'"),
        "{error}"
    );
    let error = compile_error(
        "contract C() { function spend() { require(true); } private function bytes(int n) bytes { return int2bytes(n, 1); } }",
    );
    assert!(
        error.contains("function 'bytes' uses a reserved keyword or type name"),
        "{error}"
    );
}

#[test]
fn same_type_casts_are_no_ops() {
    let output = compile_ok(
        r#"
contract SameType(pubkey owner) {
    function spend(signature sig, int n, bool flag, bytes20 h) {
        let x = int(42);
        require(int(n) + x == 43);
        require(bool(flag) && bool(2));
        require(bytes20(h) == h);
        require(checkSig(sig, owner));
    }
}"#,
    );
    let asm = common::arkade_asm(&output, "spend");
    assert_eq!(
        asm.matches("OP_0NOTEQUAL").count(),
        1,
        "only the flag witness check converts; bool(flag) adds none: {asm}"
    );
    assert_eq!(
        asm.matches("OP_SIZE").count(),
        1,
        "only the witness input h is checked; bytes20(bytes20) adds none: {asm}"
    );
}

#[test]
fn sized_witness_inputs_check_width_at_entry() {
    let source = "contract C(bytes32 d) { function spend(bytes20 a, int n, bytes32[2] xs, bytes raw) { require(hash160(a) == hash160(raw)); require(sha256(xs[0]) == d); require(sha256(xs[1]) == d); require(n > 0); } }";
    let asm = common::arkade_asm(&common::compile_unoptimized(source).unwrap(), "spend");
    // First input on top.
    assert!(
        asm.starts_with(&format!("{} OP_SIZE 20 OP_EQUALVERIFY OP_2 OP_ROLL OP_SIZE 32 OP_EQUALVERIFY OP_3 OP_ROLL OP_SIZE 32 OP_EQUALVERIFY ", common::PROOF_GUARD)),
        "{asm}"
    );
    assert_eq!(asm.matches("OP_SIZE").count(), 3, "{asm}");
    let optimized = common::arkade_asm(&compile_ok(source), "spend");
    assert_eq!(optimized.matches("OP_SIZE").count(), 3, "{optimized}");
}

#[test]
fn bool_witness_inputs_must_be_canonical_at_entry() {
    let source = "struct Flag { bool value; } contract C() { function spend(bool flag, Flag f, bool[2] fs) { require(flag); require(f.value != true); require(fs[0] != fs[1]); } }";
    let asm = common::arkade_asm(&common::compile_unoptimized(source).unwrap(), "spend");
    assert!(
        asm.starts_with(&format!(
            "{} OP_0 OP_PICK OP_0NOTEQUAL OP_1 OP_PICK OP_EQUALVERIFY \
             OP_1 OP_PICK OP_0NOTEQUAL OP_2 OP_PICK OP_EQUALVERIFY \
             OP_2 OP_PICK OP_0NOTEQUAL OP_3 OP_PICK OP_EQUALVERIFY \
             OP_3 OP_PICK OP_0NOTEQUAL OP_4 OP_PICK OP_EQUALVERIFY ",
            common::PROOF_GUARD
        )),
        "{asm}"
    );
    let optimized = common::arkade_asm(&compile_ok(source), "spend");
    assert_eq!(optimized.matches("OP_0NOTEQUAL").count(), 4, "{optimized}");
}

#[test]
fn pubkeys_and_signatures_widen_to_bytes_in_bindings_and_arguments() {
    compile_ok(
        "contract Widen(pubkey owner) { function spend(signature sig, bytes data) { bytes key = owner; require(same(sig, data) || key == data || owner + sig == data); require(checkSig(sig, owner)); } private function same(bytes a, bytes b) bool { return a == b; } }",
    );
}

#[test]
fn a_pubkey_stored_as_bytes_widens_wherever_values_merge() {
    for body in [
        "bytes key = data; if (i > 0) { key = owner; } require(key == data);",
        "bytes[2] keys = [data, data]; keys[i] = owner; require(keys[0] == data);",
        "bytes[2] keys = [data, data]; keys[0] = owner; require(keys[i] == data);",
    ] {
        compile_ok(&format!(
            "contract Widen(pubkey owner) {{ function spend(int i, bytes data) {{ {body} }} }}"
        ));
    }
}

#[test]
fn signature_byte_casts_add_no_opcodes() {
    let asm = |value| {
        let output = common::compile_unoptimized(&format!(
            "contract Widen() {{ function spend(signature sig, bytes data) {{ require({value} == data); }} }}"
        ))
        .unwrap();
        assert_eq!(common::arkade_inputs(&output, "spend"), ["sig", "data"]);
        common::arkade_asm_tokens(&output, "spend")
    };
    let expected = asm("sig");
    for cast in ["bytes(sig)", "pubkey(sig)"] {
        assert_eq!(asm(cast), expected, "{cast}");
    }
}

// ─── Hash widths, builtin operands, and diagnostics ─────────────────────────

#[test]
fn hash_comparisons_expect_the_digest_width() {
    for (hash_fn, digest, wrong) in [
        ("sha256", "bytes32", "bytes20"),
        ("hash256", "bytes32", "bytes20"),
        ("hash160", "bytes20", "bytes32"),
        ("ripemd160", "bytes20", "bytes32"),
    ] {
        let contract_source = |ty: &str| {
            format!("contract H({ty} h, pubkey k) {{ function spend(bytes p, signature s) {{ require({hash_fn}(p) == h); require(checkSig(s, k)); }} }}")
        };
        compile_ok(&contract_source(digest));
        compile_ok(&contract_source("bytes"));
        let error = compile_error(&contract_source(wrong));
        assert!(
            error.contains(&format!(
                "comparison '==' is not defined between '{digest}' and '{wrong}'"
            )),
            "{error}"
        );
    }
    let tapscript = |ty: &str| {
        format!("contract H({ty} h, pubkey k) {{ function spend() {{ require(h == h); }} function claim(bytes p, signature s, signature ss) tapscript {{ require(hash160(p) == h); require(checkMultisig([k, operator], [s, ss])); }} }}")
    };
    compile_ok(&tapscript("bytes20"));
    let error = compile_error(&tapscript("bytes32"));
    assert!(
        error.contains("hash160 value `h` has type 'bytes32', expected bytes20"),
        "{error}"
    );
}

#[test]
fn tapscript_timelocks_must_be_int() {
    for (ty, ok) in [("int", true), ("bytes", false), ("bytes32", false)] {
        let source = format!("contract T(pubkey owner, {ty} delay) {{ function spend() {{ require(delay == delay); }} function exit(signature sig) tapscript {{ require(older(delay)); require(checkSig(sig, owner)); }} }}");
        match compile(&source) {
            Ok(_) => assert!(ok, "{ty} timelock accepted"),
            Err(error) => assert!(
                !ok && error
                    .to_string()
                    .contains(&format!("timelock `delay` has type '{ty}', expected 'int'")),
                "{ty}: {error}"
            ),
        }
    }
}

#[test]
fn builtin_operands_are_type_checked() {
    for (expression, expected) in [
        (
            "substr(i, 0, 1) == d",
            "substr operand has type 'int', expected 'bytes'",
        ),
        (
            "substr(d, k, 1) == d",
            "substr operand has type 'bytes', expected 'int'",
        ),
        (
            "cat(i, d) == d",
            "cat operand has type 'int', expected 'bytes'",
        ),
        (
            "bytes2int(i) == 1",
            "bytes2int operand has type 'int', expected 'bytes'",
        ),
        (
            "int2bytes(d, 4) == d",
            "int2bytes operand has type 'bytes', expected 'int'",
        ),
        (
            "reverseBytes(i) == d",
            "reverseBytes operand has type 'int', expected 'bytes'",
        ),
        (
            "size(i) == 1",
            "size operand has type 'int', expected 'bytes'",
        ),
        (
            "sighash(k) == m",
            "sighash operand has type 'bytes', expected 'int'",
        ),
        (
            "digest(i, 0) == d",
            "digest operand has type 'int', expected 'bytes'",
        ),
        (
            "size(tx.packet(k)) > 0",
            "tx.packet operand has type 'bytes', expected 'int'",
        ),
        (
            "tx.inputs[k].value > 0",
            "tx.inputs[] operand has type 'bytes', expected 'int'",
        ),
        (
            "tx.outputs[d].value > 0",
            "tx.outputs[] operand has type 'bytes', expected 'int'",
        ),
        (
            "checkSigFromStack(s, k, i)",
            "checkSigFromStack operand has type 'int', expected 'bytes'",
        ),
    ] {
        let source = |condition: &str| {
            format!("contract T(pubkey k) {{ function f(signature s, int i, bytes d, bytes32 m) {{ require(i == i && d == d && m == m); require({condition}); require(checkSig(s, k)); }} }}")
        };
        let error = compile_error(&source(expression));
        assert!(error.contains(expected), "{expression}: {error}");
    }
    compile_ok("contract T(pubkey k) { function f(signature s, int i, bytes d, bytes32 m) { require(substr(tx.packet(16), i, 4) == d && cat(d, m) == d && bytes2int(d) == i && int2bytes(i, 4) == d && reverseBytes(k) == d && size(m) == 32 && sighash(0) == m && digest(d, 1) == d && tx.inputs[i].value > 0); require(checkSigFromStack(s, k, m)); require(checkSig(s, k)); } }");
}

#[test]
fn casts_accept_byte_expressions() {
    let output = compile_ok(
        "contract T(pubkey k) { function f(signature s, bytes a, bytes b, bytes32 m) { bytes32 x = bytes32(a + b); require(x == m); require(checkSig(s, k)); } }",
    );
    let asm = common::arkade_asm(&output, "f");
    assert!(asm.contains("OP_CAT OP_SIZE 32 OP_EQUALVERIFY"), "{asm}");
}

#[test]
fn unused_locals_are_checked_per_declaration() {
    let source = |else_read: &str| {
        format!("contract T(pubkey k) {{ function f(signature s, int i) {{ if (i > 0) {{ int x = 1; require(x == 1); }} else {{ int x = 2; require({else_read}); }} require(checkSig(s, k)); }} }}")
    };
    compile_ok(&source("x == 2"));
    let error = compile_error(&source("true"));
    assert!(
        error.contains("variable 'x' in function 'f' is never used"),
        "{error}"
    );
}

#[test]
fn a_parameter_read_only_by_dead_locals_is_never_used() {
    let source = |body: &str| {
        format!("contract T(pubkey k, int limit, int[2] values) {{ function f(signature s, int amount) {{ {body} require(checkSig(s, k)); }} }}")
    };
    let allow = r#"@allow(unused-variable, "kept")"#;
    for body in [
        format!("{allow} int unused = amount;"),
        format!("let a = amount; {allow} let b = a;"),
        format!("if (limit > 0) {{ {allow} let t = amount; }}"),
        format!("for (2) {{ {allow} let t = amount; }}"),
        format!("if (limit > 0) {{ {allow} let t = amount; }} if (limit > 1) {{ let t = limit; require(t > 2); }}"),
        format!("if (limit > 0) {{ {allow} let v = amount; }} for (i, v) in values {{ require(v > i); }}"),
        "int x = amount; x = x + 1;".to_string(),
    ] {
        let error = compile_error(&source(&body));
        assert!(
            error.contains("parameter 'amount' of function 'f' is never used"),
            "{body}: {error}"
        );
    }
    compile_ok(&source(
        "int x = limit; for (2) { require(x < 100); x = x + amount; }",
    ));
    let files = BTreeMap::from([
        ("main.ark".to_string(), "import \"fees.ark\";\ncontract C(pubkey k) { function f(signature s, int amount) { require(Fees.fee(amount) == 1); require(checkSig(s, k)); } }".to_string()),
        ("fees.ark".to_string(), "library Fees { function fee(int n) int { let unused = n; return 1; } }".to_string()),
    ]);
    let error = arkade_compiler::compile_sources("main.ark", &files)
        .unwrap_err()
        .to_string();
    assert!(
        error.starts_with("fees.ark: validation error")
            && error.contains("parameter 'n' of function 'fee' is never used"),
        "{error}"
    );
}

#[test]
fn parse_errors_name_tokens_not_grammar_rules() {
    let error = compile_error(
        "contract T(pubkey k) { function f(signature s) { require(checkSig(s, k)) } }",
    );
    assert!(
        error.contains("expected ';'") && !error.contains("_op"),
        "{error}"
    );
}

#[test]
fn a_folded_expression_checks_its_logical_operands() {
    let spend = |body: &str| {
        compile(&format!(
            "contract C(pubkey owner) {{ function spend(signature s, int n) {{ {body} require(checkSig(s, owner)); }} }}"
        ))
    };
    let tunnel = |script: &str| {
        format!("require(this.tunnel(0, {{ script: {script}, value: true, assets: true }})); require(n > 0);")
    };
    for body in [
        "for (1 || 3) { require(n > 0); }".to_string(),
        "for (i) in (0 && 1)..(7 || 2) { require(n > i); }".to_string(),
        tunnel("true || 1"),
        tunnel("1 || true"),
    ] {
        assert!(spend(&body).is_err(), "{body}");
    }
    spend("for (1 + 2) { require(n > 0); }").unwrap();
    spend(&tunnel("true || false")).unwrap();
    spend(&tunnel("true || (1 / 0 == 0)")).unwrap();
}
