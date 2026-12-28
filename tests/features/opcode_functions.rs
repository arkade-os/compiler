use crate::common;
use crate::common::compile_unoptimized as compile;
use arkade_compiler::vm::{
    OP_0, OP_1, OP_ADD, OP_CAT, OP_CHECKSIGFROMSTACK, OP_DIGEST, OP_ECADD, OP_ECMUL,
    OP_ECMULSCALARVERIFY, OP_ECPAIRING, OP_MODEXP, OP_NEGATE, OP_ROLL, OP_SHA256FINALIZE,
    OP_SHA256INITIALIZE, OP_SHA256UPDATE, OP_SIGHASH, OP_SUB, OP_TWEAKVERIFY,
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
fn utility_builtins_emit_native_opcodes_and_validate_signatures() {
    use crate::common::{arkade_asm_tokens, opcode_count_in_arkade};
    for (name, args, result, wrong_result, opcode) in [
        ("abs", vec!["n"], "int", "bool", "OP_ABS"),
        ("min", vec!["n", "m"], "int", "bool", "OP_MIN"),
        ("max", vec!["n", "m"], "int", "bool", "OP_MAX"),
        (
            "within",
            vec!["n", "m", "upper"],
            "bool",
            "int",
            "OP_WITHIN",
        ),
        ("left", vec!["data", "n"], "bytes", "bytes32", "OP_LEFT"),
        ("right", vec!["data", "n"], "bytes", "bytes32", "OP_RIGHT"),
        ("sha1", vec!["data"], "bytes20", "bytes32", "OP_SHA1"),
    ] {
        let params = args
            .iter()
            .map(|arg| format!("{} {arg}", if *arg == "data" { "bytes" } else { "int" }))
            .collect::<Vec<_>>()
            .join(", ");
        let source = |args: &[&str], result: &str| {
            format!("contract C() {{ function spend({params}) {{ {result} r = {name}({}); require(r == r); }} }}", args.join(", "))
        };
        for optimize in [false, true] {
            let output = if optimize {
                arkade_compiler::compile(&source(&args, result))
            } else {
                compile(&source(&args, result))
            }
            .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(opcode_count_in_arkade(&output, "spend", opcode), 1);
            assert!(arkade_asm_tokens(&output, "spend")
                .iter()
                .all(|token| !token.contains('$')));
        }
        for index in 0..args.len() {
            let mut invalid = args.clone();
            invalid[index] = "true";
            let error = compile(&source(&invalid, result)).unwrap_err().to_string();
            assert!(
                error.contains(&format!("{name} operand has type 'bool'")),
                "{error}"
            );
        }
        for invalid in [
            args[..args.len() - 1].to_vec(),
            [args.as_slice(), &["n"]].concat(),
        ] {
            let error = compile(&source(&invalid, result)).unwrap_err().to_string();
            assert!(error.contains(&format!("expected {name}(")), "{error}");
        }
        assert!(
            compile(&source(&args, wrong_result)).is_err(),
            "{name} result type"
        );
    }
}

#[test]
fn utility_builtins_compose_in_helpers_and_preserve_the_arkade_script_abi() {
    use crate::common::{arkade_asm_tokens, arkade_inputs, group, leaf_asm, witness_names};
    let source = r#"
contract C() {
    private function bounded(int n, int limit) int { return max(0, min(abs(n), limit)); }
    private function fingerprint(bytes data, int count) bytes20 {
        return sha1(left(data, count) + right(data, count));
    }
    function spend(int n, int limit, bytes32 data, int count, bytes20 expected) {
        require(within(bounded(n, limit), 0, limit + 1));
        require(fingerprint(data, count) == expected);
    }
}
"#;
    for output in [
        compile(source).unwrap(),
        arkade_compiler::compile(source).unwrap(),
    ] {
        let asm = arkade_asm_tokens(&output, "spend");
        assert!(contains_tokens(&asm, &["OP_CAT", "OP_SHA1"]), "{asm:?}");
        for opcode in [
            "OP_ABS",
            "OP_MIN",
            "OP_MAX",
            "OP_WITHIN",
            "OP_LEFT",
            "OP_RIGHT",
        ] {
            assert!(asm.iter().any(|token| token == opcode), "{asm:?}");
        }
        assert_eq!(
            arkade_inputs(&output, "spend"),
            ["n", "limit", "data", "count", "expected"]
        );
        assert_eq!(group(&output, "spend").leaves.len(), 1);
        assert_eq!(witness_names(&output, "spend", "spend"), ["operatorSig"]);
        assert_eq!(
            leaf_asm(&output, "spend", "spend"),
            "<OPERATOR_KEY:spend> OP_CHECKSIG"
        );
    }
    let error = arkade_compiler::compile(
        "contract C() { function spend(bytes data, bytes20 hash, signature sig) tapscript { require(sha1(data) == hash); require(checkSig(sig, operator)); } }"
    ).unwrap_err().to_string();
    assert!(
        error.contains("`sha1(...)` is only available in Arkade Script functions"),
        "{error}"
    );
}
// ─── Streaming SHA256 ──────────────────────────────────────────────────

#[test]
fn test_sha256_initialize() {
    let code = r#"
        contract StreamingHasher(pubkey owner) {
            function initHash(signature ownerSig, bytes32 initialData) {
                require(checkSig(ownerSig, owner));
                let ctx = sha256Initialize(initialData);
                require(ctx == ctx);
            }
        }
    "#;

    let result = compile(code);
    assert!(
        result.is_ok(),
        "Failed to parse sha256Initialize: {:?}",
        result.err()
    );

    let output = result.unwrap();
    let asm_str = common::arkade_asm(&output, "initHash");
    assert!(
        asm_str.contains(OP_SHA256INITIALIZE),
        "Expected {OP_SHA256INITIALIZE} in ASM: {asm_str}"
    );

    let error = compile(&code.replace("let ctx", "bytes32 ctx"))
        .expect_err("a streaming context is not a digest")
        .to_string();
    assert!(
        error.contains("declares type 'bytes32' but initializer has type 'bytes'"),
        "{error}"
    );
}

#[test]
fn test_sha256_update() {
    let code = r#"
        contract StreamingHasher(pubkey owner) {
            function updateHash(signature ownerSig, bytes ctx, bytes32 chunk) {
                require(checkSig(ownerSig, owner));
                let newCtx = sha256Update(ctx, chunk);
                require(newCtx == newCtx);
            }
        }
    "#;

    let result = compile(code);
    assert!(
        result.is_ok(),
        "Failed to parse sha256Update: {:?}",
        result.err()
    );

    let output = result.unwrap();
    let asm_str = common::arkade_asm(&output, "updateHash");
    assert!(
        asm_str.contains(OP_SHA256UPDATE),
        "Expected {OP_SHA256UPDATE} in ASM: {asm_str}"
    );
}

#[test]
fn test_sha256_finalize() {
    let code = r#"
        contract StreamingHasher(pubkey owner) {
            function finalizeHash(signature ownerSig, bytes ctx, bytes32 lastChunk) {
                require(checkSig(ownerSig, owner));
                bytes32 hash = sha256Finalize(ctx, lastChunk);
                require(hash == hash);
            }
        }
    "#;

    let result = compile(code);
    assert!(
        result.is_ok(),
        "Failed to parse sha256Finalize: {:?}",
        result.err()
    );

    let output = result.unwrap();
    let asm_str = common::arkade_asm(&output, "finalizeHash");
    assert!(
        asm_str.contains(OP_SHA256FINALIZE),
        "Expected {OP_SHA256FINALIZE} in ASM: {asm_str}"
    );
}

#[test]
fn test_digest() {
    let code = r#"
        contract RuntimeDigest(int hashType) {
            function hash(bytes data) {
                let hash = digest(data, hashType);
                require(hash == hash);
            }
        }
    "#;

    let output = compile(code).expect("compile digest");
    let asm = common::arkade_asm_tokens(&output, "hash");
    assert!(
        common::after_guard(&asm).starts_with(&["<hashType>".to_string(), OP_DIGEST.to_string()]),
        "Expected ordered {OP_DIGEST} operand reads in ASM: {asm:?}"
    );
}

// digest's data operand is parsed as an additive expression, so a `+` under it
// is byte concatenation and must not fall through to arithmetic.
#[test]
fn test_digest_concatenates_bytes_operands() {
    let code = r#"
        contract DigestConcat(bytes32 a, bytes32 b, int hashType) {
            function hash() {
                let h = digest(a + b, hashType);
                require(h == a);
            }
        }
    "#;

    let output = compile(code).expect("compile digest over a concatenation");
    let asm = common::arkade_asm_tokens(&output, "hash");
    assert!(
        contains_tokens(&asm, &["<a>", "<b>", OP_CAT, "<hashType>", OP_DIGEST]),
        "Expected digest operands to be concatenated; asm: {asm:?}"
    );
    assert!(
        !asm.iter().any(|token| token == OP_ADD),
        "bytes32 + bytes32 must not compile to arithmetic; asm: {asm:?}"
    );
}

// ─── Arithmetic ────────────────────────────────────────────────────────

#[test]
fn test_unary_minus_negates() {
    let code = r#"
        contract ArithmeticOps(pubkey owner) {
            function negateValue(signature ownerSig, int value) {
                require(checkSig(ownerSig, owner));
                let negated = -value;
                require(negated == negated);
            }
        }
    "#;

    let output = compile(code).expect("compile unary minus");
    let asm = common::arkade_asm_tokens(&output, "negateValue");
    assert!(
        contains_tokens(&asm, &["OP_CHECKSIG", "OP_VERIFY", OP_NEGATE]),
        "Expected unary `-` to read its operand and emit {OP_NEGATE}; asm: {asm:?}"
    );
}

// A loop body is unrolled by substituting the index into every operand, so the
// negation has to carry the substitution through rather than keep `<i>`.
#[test]
fn test_unary_minus_substitutes_loop_index() {
    let code = r#"
        contract LoopNeg(pubkey owner) {
            function f(int[3] amounts) {
                for (i, amt) in amounts {
                    let d = -i;
                    require(d <= 0);
                }
            }
        }
    "#;

    let output = compile(code).expect("compile negated loop index");
    let asm = common::arkade_asm(&output, "f");
    for k in 0..3 {
        assert!(
            asm.contains(&format!("{k} {OP_NEGATE}")),
            "Expected iteration {k} to negate the literal index; asm: {asm}"
        );
    }
}

// `a - b` must stay a subtraction: the leading-minus rule is optional, so the
// binary operator has to win when an operand precedes it.
#[test]
fn test_binary_minus_still_subtracts() {
    let code = r#"
        contract ArithmeticOps(int a, int b) {
            function diff() {
                let d = a - b;
                require(d >= 0);
            }
        }
    "#;

    let output = compile(code).expect("compile subtraction");
    let asm = common::arkade_asm_tokens(&output, "diff");
    assert!(
        contains_tokens(&asm, &["<a>", "<b>", OP_SUB]),
        "Expected a binary subtraction; asm: {asm:?}"
    );
    assert!(
        !asm.iter().any(|token| token == OP_NEGATE),
        "Binary `-` must not emit {OP_NEGATE}; asm: {asm:?}"
    );
}

#[test]
fn test_mod_exp() {
    let code = r#"
        contract ArithmeticOps(int modulus) {
            function calculate(int base, int exponent) {
                let result = modExp(base, exponent, modulus);
                require(result >= 0);
            }
        }
    "#;

    let output = compile(code).expect("compile modExp");
    let asm = common::arkade_asm_tokens(&output, "calculate");
    assert!(
        contains_tokens(&asm, &[OP_1, OP_ROLL, "<modulus>", OP_MODEXP]),
        "Expected ordered {OP_MODEXP} operand reads in ASM: {asm:?}"
    );
}

// ─── Elliptic Curve ────────────────────────────────────────────────────

#[test]
fn test_ec_add_returns_typed_point() {
    let code = r#"
        contract EllipticCurve(int curveId) {
            function add(ECPoint p, ECPoint q) {
                ECPoint result = ecAdd(p, q, curveId);
                require(result.x >= 0);
                require(result.y >= 0);
            }
        }
    "#;

    let output = compile(code).expect("ecAdd returns ECPoint");
    let asm = common::arkade_asm_tokens(&output, "add");
    assert!(
        contains_tokens(&asm, &["OP_3", OP_ROLL, "<curveId>", OP_ECADD]),
        "{asm:?}"
    );
    // The deeper result is the x field, the first one checked.
    assert!(
        contains_tokens(
            &asm,
            &[OP_ECADD, OP_1, OP_ROLL, OP_0, "OP_GREATERTHANOREQUAL"]
        ),
        "EC point output must be normalized to struct field order: {asm:?}"
    );
}

#[test]
fn test_ec_operands_are_type_checked() {
    let compile_spend = |statement: &str| {
        compile(&format!(
            "struct Other {{ int x; int y; }}
            contract EllipticCurve() {{
                function spend(
                    ECPoint p, ECPoint q, Other other, int x, bytes data, bytes32 scalar, pubkey key,
                    ECPoint[2] g1, G2Point[2] g2
                ) {{
                    {statement}
                }}
            }}"
        ))
    };
    for (statement, message) in [
        (
            "require(ecAdd(x, q, 0) == p);",
            "ecAdd operand has type 'int', expected 'ECPoint'",
        ),
        (
            "require(ecAdd(p, other, 0) == p);",
            "ecAdd operand has type 'Other', expected 'ECPoint'",
        ),
        (
            "require(ecAdd(p, q, data) == p);",
            "ecAdd operand has type 'bytes', expected 'int'",
        ),
        (
            "require(ecMul(x, 1, 0) == p);",
            "ecMul operand has type 'int', expected 'ECPoint'",
        ),
        (
            "require(ecMul(p, data, 0) == p);",
            "ecMul operand has type 'bytes', expected 'int'",
        ),
        (
            "require(ecMul(p, 1, data) == p);",
            "ecMul operand has type 'bytes', expected 'int'",
        ),
        (
            "require(ecPairing(p, g2, 2));",
            "ecPairing operand has type 'ECPoint', expected 'ECPoint[1]'",
        ),
        (
            "require(ecPairing(g1, p, 2));",
            "ecPairing operand has type 'ECPoint', expected 'G2Point[2]'",
        ),
        (
            "require(ecPairing(g1, g2, key));",
            "ecPairing operand has type 'bytes', expected 'int'",
        ),
        (
            "require(ecMulScalarVerify(x, key, key));",
            "ecMulScalarVerify operand has type 'int', expected 'bytes32'",
        ),
        (
            "require(ecMulScalarVerify(scalar, x, key));",
            "ecMulScalarVerify operand has type 'int', expected 'bytes'",
        ),
        (
            "require(tweakVerify(key, scalar, key));",
            "tweakVerify operand has type 'bytes', expected 'bytes32'",
        ),
        (
            "require(tweakVerify(scalar, x, key));",
            "tweakVerify operand has type 'int', expected 'bytes32'",
        ),
        (
            "require(tweakVerify(scalar, scalar, x));",
            "tweakVerify operand has type 'int', expected 'bytes'",
        ),
    ] {
        let error = compile_spend(statement)
            .expect_err(&format!("{statement} must be rejected"))
            .to_string();
        assert!(
            error.contains(message),
            "{statement}: unexpected error: {error}"
        );
    }
    compile_spend(
        "require(ecAdd(p, q, 0) == ecMul(p, 2, 0));
        require(other.x == x);
        require(ecPairing(g1, g2, 2));
        require(ecMulScalarVerify(scalar, key, key));
        require(tweakVerify(scalar, scalar, key));
        require(ecMulScalarVerify(scalar, data, scalar));
        require(tweakVerify((bytes32(data)), scalar, data));",
    )
    .expect("well-typed EC operands compile");
}

#[test]
fn test_ec_operands_accept_point_values() {
    let output = compile(
        r#"
        struct Keys { ECPoint base; int scalar; }
        contract EllipticCurve(ECPoint generator) {
            private function double(ECPoint p) ECPoint { return ecAdd(p, p, 0); }
            function spend(Keys keys) {
                let sum = ecAdd((double(keys.base)), (ecMul(generator, keys.scalar, 0)), 0);
                require(sum.x >= 0);
            }
        }
    "#,
    )
    .expect("ECPoint bindings, fields, helper results, and native results are points");
    let asm = common::arkade_asm_tokens(&output, "spend");
    assert!(
        contains_tokens(
            &asm,
            &[
                "<generator.x>",
                "<generator.y>",
                "OP_4",
                OP_ROLL,
                OP_0,
                OP_ECMUL
            ]
        ),
        "{asm:?}"
    );
    assert!(
        contains_tokens(
            &asm,
            &[OP_0, OP_ECADD, "OP_DROP", OP_0, "OP_GREATERTHANOREQUAL"]
        ),
        "sum.x is the deeper ecAdd result: {asm:?}"
    );
}

#[test]
fn test_ec_operands_accept_point_literals() {
    let spend = |body: &str| {
        format!(
            "contract EllipticCurve() {{ function spend(ECPoint p, int a, int b) {{ {body} }} }}"
        )
    };
    let source = spend(
        "let sum = ecAdd(p, {y: max(a, b), x: abs(a)}, 0);
        let product = ecMul({x: sum.y, y: a + b}, 7, 1);
        require(product.x == sum.x);",
    );
    for output in [
        compile(&source).unwrap(),
        arkade_compiler::compile(&source).unwrap(),
    ] {
        let asm = common::arkade_asm_tokens(&output, "spend");
        // Each field is evaluated once, first field deepest, whatever the source order.
        let at = |opcode: &str| {
            assert_eq!(asm.iter().filter(|token| *token == opcode).count(), 1);
            asm.iter().position(|token| token == opcode)
        };
        assert!(at("OP_ABS") < at("OP_MAX"), "{asm:?}");
        assert!(at("OP_MAX") < at(OP_ECADD), "{asm:?}");
        assert!(at(OP_ADD) < at(OP_ECMUL), "{asm:?}");
        assert!(contains_tokens(&asm, &[OP_0, OP_ECADD]), "{asm:?}");
        assert!(contains_tokens(&asm, &["OP_7", OP_1, OP_ECMUL]), "{asm:?}");
    }
    for (body, message) in [
        (
            "require(ecAdd(p, {x: a}, 0) == p);",
            "ecAdd operand: missing field 'y'",
        ),
        (
            "require(ecAdd(p, {x: a, y: b, x: a}, 0) == p);",
            "ecAdd operand: duplicate field 'x'",
        ),
        (
            "require(ecMul({x: a, y: b, z: a}, 1, 0) == p);",
            "ecMul operand: unknown field 'z'",
        ),
        (
            "require(ecMul({x: true, y: b}, 1, 0) == p);",
            "ecMul operand, field 'x': expected 'int', got 'bool'",
        ),
        (
            "require(ecMul(p, {x: a, y: b}, 0) == p);",
            "ecMul operand: expected 'int', got 'unknown'",
        ),
    ] {
        let source = spend(body);
        for result in [compile(&source), arkade_compiler::compile(&source)] {
            let error = result.expect_err(body).to_string();
            assert!(error.contains(message), "{body}: {error}");
        }
    }
}

#[test]
fn test_native_result_type_must_match_declaration() {
    let error = compile(
        r#"
        contract EllipticCurve(int curveId) {
            function add(ECPoint p, ECPoint q) {
                AssetId result = ecAdd(p, q, curveId);
                require(result.gidx >= 0);
            }
        }
    "#,
    )
    .expect_err("ECPoint cannot initialize AssetId")
    .to_string();

    assert!(
        error.contains("declares type 'AssetId' but initializer has type 'ECPoint'"),
        "unexpected error: {error}"
    );
}

#[test]
fn test_ec_mul_infers_point_type() {
    let code = r#"
        contract EllipticCurve(int curveId) {
            function multiply(ECPoint p, int scalar) {
                let result = ecMul(p, scalar, curveId);
                require(result.x >= 0);
                require(result.y >= 0);
            }
        }
    "#;

    let output = compile(code).expect("ecMul infers ECPoint");
    let asm = common::arkade_asm_tokens(&output, "multiply");
    assert!(
        contains_tokens(
            &asm,
            &[OP_ECMUL, OP_1, OP_ROLL, OP_0, "OP_GREATERTHANOREQUAL"]
        ),
        "EC point output must be normalized to struct field order: {asm:?}"
    );
}

#[test]
fn test_inferred_point_fields_keep_their_types_during_concat_rewrite() {
    let error = compile(
        r#"
        contract EllipticCurve(int curveId) {
            function multiply(ECPoint p, int scalar, bytes suffix) {
                let result = ecMul(p, scalar, curveId);
                require(result.x + suffix == suffix);
            }
        }
    "#,
    )
    .expect_err("numeric ECPoint field needs an explicit byte width")
    .to_string();

    assert!(
        error.contains("cannot concatenate bytes with the left `int` operand"),
        "unexpected error: {error}"
    );
}

#[test]
fn test_ec_pairing_takes_aligned_point_arrays() {
    let output = compile(
        r#"
        struct Proof { ECPoint[2] g1; G2Point[2] g2; }
        contract EllipticCurve() {
            function pair(ECPoint[2] g1, G2Point[2] g2, Proof[2] proofs, int index) {
                require(ecPairing(g1, g2, 2));
                require(ecPairing(proofs[index].g1, proofs[index].g2, 2));
            }
        }
    "#,
    )
    .expect("ecPairing accepts bindings and struct-array fields");
    let asm = common::arkade_asm_tokens(&output, "pair");
    assert_eq!(
        asm.iter().filter(|token| *token == OP_ECPAIRING).count(),
        2,
        "{asm:?}"
    );
    assert!(
        contains_tokens(&asm, &["OP_2", "OP_2", OP_ECPAIRING]),
        "pair count must precede the curve id: {asm:?}"
    );

    let error = compile(
        r#"
        contract EllipticCurve() {
            function mismatched(ECPoint[2] g1, G2Point[3] g2) { require(ecPairing(g1, g2, 2)); }
            function many(ECPoint[17] g1, G2Point[17] g2) { require(ecPairing(g1, g2, 2)); }
        }
    "#,
    )
    .expect_err("misaligned and oversized pairings are rejected")
    .to_string();
    assert!(
        error.contains("ecPairing operand has type 'G2Point[3]', expected 'G2Point[2]'"),
        "{error}"
    );
    assert!(
        error.contains("ecPairing supports at most 16 pairs, got 17"),
        "{error}"
    );
    let error = compile(
        "contract C(G2Point[1] g2) { function f() { require(ecPairing([{x: 1, y: 2}], g2, 2)); } }",
    )
    .expect_err("point struct literals need a typed declaration")
    .to_string();
    assert!(
        error.contains("struct literals may only initialize typed struct declarations"),
        "{error}"
    );
}

#[test]
fn test_ec_pairing_evaluates_computed_point_arrays_once() {
    for compile in [arkade_compiler::compile, compile] {
        let output = compile(
            r#"
            contract EllipticCurve(ECPoint[2] g1, G2Point[2] g2) {
                private function points(int n) ECPoint[2] { require(n == 1234); return g1; }
                private function lines(int n) G2Point[2] { require(n == 5678); return g2; }
                function pair(int n) { require(ecPairing(points(n), lines(n), 2)); }
                function second(int n) { require(ecPairing(g1, lines(n), 2)); }
            }
        "#,
        )
        .expect("ecPairing accepts helper results on either side");
        for (function, markers) in [("pair", &["1234", "5678"][..]), ("second", &["5678"])] {
            let asm = common::arkade_asm_tokens(&output, function);
            let evaluated: Vec<_> = asm
                .iter()
                .filter(|token| markers.contains(&token.as_str()))
                .collect();
            assert_eq!(
                evaluated, markers,
                "each helper runs once, G1 first: {asm:?}"
            );
            assert!(
                contains_tokens(&asm, &["OP_2", "OP_2", OP_ECPAIRING]),
                "{asm:?}"
            );
        }
    }
}

#[test]
fn modexp_group_index_and_sha256_builtins_reject_mistyped_operands() {
    for (params, statement, expected) in [
        (
            "pubkey owner",
            "let r = modExp(owner, 2, 3);",
            "modExp operand has type 'bytes', expected 'int'",
        ),
        (
            "pubkey owner",
            "let r = tx.assetGroups[owner].sumInputs;",
            "tx.assetGroups[] operand has type 'bytes', expected 'int'",
        ),
        (
            "pubkey owner",
            "let r = tx.assetGroups[0].outputs[owner].amount;",
            "asset group inputs/outputs operand has type 'bytes', expected 'int'",
        ),
        (
            "int x",
            "let r = sha256(x);",
            "sha256 operand has type 'int', expected 'bytes'",
        ),
        (
            "int x",
            "let r = sha256Initialize(x);",
            "sha256Initialize operand has type 'int', expected 'bytes'",
        ),
        (
            "bytes ctx, int x",
            "let r = sha256Update(ctx, x);",
            "sha256Update operand has type 'int', expected 'bytes'",
        ),
        (
            "bytes ctx, int x",
            "let r = sha256Finalize(ctx, x);",
            "sha256Finalize operand has type 'int', expected 'bytes'",
        ),
    ] {
        let source = format!("contract Grouped({params}) {{ function spend() {{ {statement} }} }}");
        let error = compile(&source).expect_err(&source).to_string();
        assert!(error.contains(expected), "{statement}: {error}");
    }
}

#[test]
fn bytes32_operands_accept_only_32_byte_literals() {
    let word = format!("0x{}", "01".repeat(32));
    let short = format!("0x{}", "01".repeat(31));
    for (params, statement) in [
        (
            "pubkey p, pubkey q",
            "require(ecMulScalarVerify(LIT, p, q));",
        ),
        ("bytes32 p, pubkey q", "require(tweakVerify(p, LIT, q));"),
    ] {
        let source = |literal: &str| {
            let statement = statement.replace("LIT", literal);
            format!("contract Grouped({params}) {{ function spend() {{ {statement} }} }}")
        };
        compile(&source(&word)).unwrap_or_else(|error| panic!("{statement}: {error}"));
        let error = compile(&source(&short)).expect_err(statement).to_string();
        assert!(
            error.contains("operand has type 'bytes', expected 'bytes32'"),
            "{statement}: {error}"
        );
    }
}

#[test]
fn verify_builtins_are_true_as_values_and_only_check_in_require() {
    for (params, call, check) in [
        (
            "bytes32 p, bytes32 k, bytes q",
            "tweakVerify(p, k, q)",
            &[OP_TWEAKVERIFY][..],
        ),
        (
            "bytes32 k, bytes p, bytes q",
            "ecMulScalarVerify(k, p, q)",
            &[OP_ECMULSCALARVERIFY],
        ),
        (
            "signature s, pubkey p, bytes32 m",
            "checkSigFromStackVerify(s, p, m)",
            &[OP_CHECKSIGFROMSTACK, "OP_VERIFY"],
        ),
    ] {
        let source = format!(
            "contract C() {{ function spend({params}, bool flag) {{ if (flag) {{ require({call}); }} \
             else {{ let ok = {call}; require(ok || flag); }} }} }}"
        );
        let optimized =
            arkade_compiler::compile(&source).unwrap_or_else(|error| panic!("{call}: {error}"));
        let asm = common::arkade_asm_tokens(&optimized, "spend");
        assert!(
            contains_tokens(&asm, &[check, &["OP_ELSE"]].concat()),
            "{call} inside require pushes nothing: {asm:?}"
        );
        let output = compile(&source).unwrap_or_else(|error| panic!("{call}: {error}"));
        let asm = common::arkade_asm_tokens(&output, "spend");
        assert!(
            contains_tokens(&asm, &[check, &[OP_1]].concat()),
            "{call} as a value pushes true: {asm:?}"
        );
    }
}

// ─── Signatures ────────────────────────────────────────────────────────

#[test]
fn test_sighash() {
    let code = r#"
        contract SignatureHash(int hashType) {
            function hashCurrentInput() {
                let hash = sighash(hashType);
                require(hash == hash);
            }
        }
    "#;

    let output = compile(code).expect("compile sighash");
    let asm = common::arkade_asm_tokens(&output, "hashCurrentInput");
    assert!(
        contains_tokens(&asm, &["<hashType>", OP_SIGHASH]),
        "Expected ordered {OP_SIGHASH} operand read in ASM: {asm:?}"
    );
}

#[test]
fn test_check_sig_from_stack_verify() {
    let code = r#"
        contract CryptoOps(pubkey owner) {
            function verifyMessageSig(signature ownerSig, signature msgSig, pubkey signer, bytes32 message) {
                require(checkSig(ownerSig, owner));
                require(checkSigFromStackVerify(msgSig, signer, message));
            }
        }
    "#;

    let output =
        compile(code).expect("checkSigFromStackVerify is a valid self-verifying requirement");
    let asm = common::arkade_asm(&output, "verifyMessageSig");
    assert!(
        asm.contains(OP_CHECKSIGFROMSTACK),
        "expected {OP_CHECKSIGFROMSTACK} in Arkade Script ASM: {asm}"
    );
}

// ─── Workflows ─────────────────────────────────────────────────────────

#[test]
fn test_streaming_hash_full_workflow() {
    let code = r#"
        contract StreamingHashWorkflow(pubkey owner, bytes32 expectedHash) {
            function computeHash(signature ownerSig, bytes32 chunk1, bytes32 chunk2, bytes32 chunk3) {
                require(checkSig(ownerSig, owner));
                let ctx = sha256Initialize(chunk1);
                let ctx2 = sha256Update(ctx, chunk2);
                let hash = sha256Finalize(ctx2, chunk3);
                require(hash == expectedHash);
            }
        }
    "#;

    let result = compile(code);
    assert!(
        result.is_ok(),
        "Failed to parse streaming hash workflow: {:?}",
        result.err()
    );

    let output = result.unwrap();
    let asm_str = common::arkade_asm(&output, "computeHash");
    assert!(
        asm_str.contains(OP_SHA256INITIALIZE),
        "Expected {OP_SHA256INITIALIZE} in ASM: {asm_str}"
    );
    assert!(
        asm_str.contains(OP_SHA256UPDATE),
        "Expected {OP_SHA256UPDATE} in ASM: {asm_str}"
    );
    assert!(
        asm_str.contains(OP_SHA256FINALIZE),
        "Expected {OP_SHA256FINALIZE} in ASM: {asm_str}"
    );
}

#[test]
fn unary_negation_precedence_and_spend_shape() {
    for (expression, expected) in [
        ("--1", "OP_1NEGATE OP_NEGATE"),
        ("-(-1)", "OP_1NEGATE OP_NEGATE"),
        ("1 - -2 * 3", "-2 OP_3 OP_MUL OP_1 OP_1 OP_ROLL OP_SUB"),
        ("-(1 + 2) * 3", "OP_1 OP_2 OP_ADD OP_NEGATE OP_3 OP_MUL"),
        ("!true", "OP_1 OP_NOT"),
        ("!false", "OP_0 OP_NOT"),
        ("!!true", "OP_1 OP_NOT OP_NOT"),
        ("!!false", "OP_0 OP_NOT OP_NOT"),
        ("!(1 < 2)", "OP_1 OP_2 OP_LESSTHAN OP_NOT"),
        ("!true != false", "OP_1 OP_NOT OP_0 OP_NUMNOTEQUAL"),
        ("int2bytes(-1, 4)", "OP_1NEGATE OP_4 OP_NUM2BIN"),
        ("modExp(-2, 3, 5)", "-2 OP_3 OP_5 OP_MODEXP"),
    ] {
        let source = format!(
            "contract Unary() {{ function spend() {{ let result = {expression}; @allow(self-comparison, \"any result type\") require(result == result); }} }}"
        );
        let output = compile(&source).unwrap_or_else(|error| panic!("{expression}: {error}"));
        assert!(
            common::feature_warnings(&output).is_empty(),
            "{expression}: {:?}",
            output.warnings
        );
        let asm = common::arkade_asm_tokens(&output, "spend");
        assert!(
            contains_tokens(&asm, &expected.split_whitespace().collect::<Vec<_>>()),
            "{expression}: {asm:?}"
        );
        assert_eq!(output.functions.len(), 1);
        assert_eq!(common::group(&output, "spend").leaves.len(), 1);
        assert!(common::arkade_inputs(&output, "spend").is_empty());
        assert_eq!(
            common::witness_names(&output, "spend", "spend"),
            ["operatorSig"]
        );
        assert_eq!(
            common::leaf_asm(&output, "spend", "spend"),
            "<OPERATOR_KEY:spend> OP_CHECKSIG"
        );
    }
}

#[test]
fn unary_negation_in_loops_and_conditions() {
    let output = compile(
        r#"
        contract Unary() {
            function spend(bool[2] flags) {
                for (i, flag) in flags {
                    if (!flag) { require(!!flag == false); }
                    let encoded = int2bytes(-(i + 1), 4);
                    require(size(encoded) == 4);
                }
            }
        }
    "#,
    )
    .expect("negated loop operands compile");
    assert!(
        common::feature_warnings(&output).is_empty(),
        "{:?}",
        output.warnings
    );
    let tokens = common::arkade_asm_tokens(&output, "spend");
    let tokens = common::after_guard(&tokens);
    let asm = tokens.join(" ");
    for index in 0..2 {
        assert!(
            asm.contains(&format!("OP_{index} OP_1 OP_ADD OP_NEGATE OP_4 OP_NUM2BIN")),
            "{asm}"
        );
    }
    assert_eq!(tokens.iter().filter(|op| *op == "OP_NOT").count(), 6);
    assert!(!asm.contains("<flag>") && !asm.contains("<i>"), "{asm}");
}

#[test]
fn unary_negation_rejects_invalid_operand_types() {
    for (params, expression, expected) in [
        ("bool value", "-value", "expected 'int'"),
        ("bytes value", "-value", "expected 'int'"),
        ("int value", "!value", "expected 'bool'"),
        ("bytes value", "!value", "expected 'bool'"),
        ("bool value", "int2bytes(-value, 4)", "expected 'int'"),
        ("int value", "int2bytes(-(value == 1), 4)", "expected 'int'"),
        ("bool value", "modExp(-value, 2, 3)", "expected 'int'"),
        ("bool value", "!-value", "expected 'int'"),
        ("int value", "-!value", "expected 'bool'"),
        ("bool[2] value", "-value[0]", "expected 'int'"),
        ("int[2] value", "!value[0]", "expected 'bool'"),
    ] {
        let source = format!("contract Unary() {{ function spend({params}) {{ let result = {expression}; require(true); }} }}");
        let error = compile(&source).expect_err(&source).to_string();
        assert!(
            error.contains("unary '") && error.contains(expected),
            "{expression}: {error}"
        );
    }
}

#[test]
fn unary_negation_preserves_literal_index_bounds() {
    for (index, valid) in [
        ("--1", true),
        ("---0", true),
        ("---1", false),
        ("--2", false),
    ] {
        let source = format!("contract Unary() {{ function spend(int[2] values) {{ require(values[{index}] == 0); }} }}");
        let result = compile(&source);
        if valid {
            result.expect(&source);
        } else {
            assert!(
                result.unwrap_err().to_string().contains("out of range"),
                "{index}"
            );
        }
    }
}

#[test]
fn unary_negation_remains_unsupported_in_l1_tapscripts() {
    for condition in [
        "!checkSig(sig, owner)",
        "-checkSig(sig, owner)",
        "!!checkSig(sig, owner)",
    ] {
        let source = format!("contract Unary(pubkey owner) {{ function spend(signature sig) tapscript {{ require({condition}); }} }}");
        let error = compile(&source).expect_err(&source).to_string();
        assert!(
            error.contains("unsupported compound expression in tapscript"),
            "{error}"
        );
    }
}

#[test]
fn unary_negation_in_builtin_atom_arguments() {
    for (statement, expected) in [
        (
            "let result = int2bytes(-(-1), 4);",
            "OP_1NEGATE OP_NEGATE OP_4 OP_NUM2BIN",
        ),
        (
            "let result = int2bytes(-value, 4);",
            "OP_NEGATE OP_4 OP_NUM2BIN",
        ),
        (
            "let result = modExp(--value, 2, 3);",
            "OP_NEGATE OP_NEGATE OP_2 OP_3 OP_MODEXP",
        ),
        (
            "let result = ecAdd(point, point, --1);",
            "OP_1NEGATE OP_NEGATE OP_1 OP_PICK OP_3 OP_PICK OP_3 OP_ROLL OP_4 OP_ROLL OP_4 OP_ROLL OP_ECADD",
        ),
        (
            "let result = ecMul(point, -3, 0);",
            "OP_1 OP_ROLL -3 OP_0 OP_ECMUL",
        ),
        (
            "let result = ecPairing(g1s, g2s, --2);",
            "-2 OP_NEGATE OP_1 OP_ROLL OP_2 OP_ROLL OP_3 OP_ROLL OP_4 OP_ROLL OP_5 OP_ROLL OP_6 OP_ROLL OP_1 OP_7 OP_ROLL OP_ECPAIRING",
        ),
        (
            "let result = sighash(--1);",
            "OP_1NEGATE OP_NEGATE OP_SIGHASH",
        ),
        (
            "let result = digest(data, --1);",
            "OP_1NEGATE OP_NEGATE OP_1 OP_ROLL OP_1 OP_ROLL OP_DIGEST",
        ),
        (
            "let result = substr(data, -(value + 1), (2 * 3));",
            "OP_1 OP_ADD OP_NEGATE OP_2 OP_3 OP_MUL OP_2 OP_ROLL OP_2 OP_ROLL OP_2 OP_ROLL OP_SUBSTR",
        ),
        (
            "let result = int2bytes(-(value + 1), (2 + 2));",
            "OP_1 OP_ADD OP_NEGATE OP_2 OP_2 OP_ADD OP_1 OP_ROLL OP_1 OP_ROLL OP_NUM2BIN",
        ),
        (
            "require(tweakVerify(scalar, scalar, (pubkey(data + data))));",
            "OP_CAT",
        ),
        (
            "let result = substr(data, --0, 1);",
            "OP_0 OP_NEGATE OP_1 OP_ROLL OP_1 OP_ROLL OP_1 OP_SUBSTR",
        ),
        (
            "let result = tx.packet(--1);",
            "OP_1NEGATE OP_NEGATE OP_INSPECTPACKET",
        ),
        (
            "let result = tx.inputs[0].packet(--1);",
            "OP_1NEGATE OP_NEGATE OP_0 OP_INSPECTINPUTPACKET",
        ),
    ] {
        let params = [
            ("value", "int value"),
            ("data", "bytes data"),
            ("point", "ECPoint point"),
            ("scalar", "bytes32 scalar"),
            ("g1s", "ECPoint[1] g1s"),
            ("g2s", "G2Point[1] g2s"),
        ]
        .iter()
        .filter(|(name, _)| statement.contains(name))
        .map(|(_, param)| *param)
        .collect::<Vec<_>>()
        .join(", ");
        let read = if statement.starts_with("let") {
            "require(result == result);"
        } else {
            ""
        };
        let source =
            format!("contract Unary() {{ function spend({params}) {{ {statement} {read} }} }}");
        let output = compile(&source).unwrap_or_else(|error| panic!("{statement}: {error}"));
        let asm = common::arkade_asm_tokens(&output, "spend");
        assert!(
            contains_tokens(&asm, &expected.split_whitespace().collect::<Vec<_>>()),
            "{statement}: {asm:?}"
        );
    }
}

#[test]
fn logical_negation_preserves_nested_expressions() {
    let output = compile(
        r#"
        struct State { bool enabled; }
        contract Unary(pubkey owner) {
            function spend(State state, signature sig, bytes left, bytes right) {
                require(!state.enabled);
                require(!(left + right == left));
                require(!checkSig(sig, owner));
            }
        }
    "#,
    )
    .expect("nested logical operands compile");
    let warnings = common::feature_warnings(&output);
    let [warning] = warnings.as_slice() else {
        panic!("{warnings:?}");
    };
    assert!(warning.contains("checkSig fails the spend on an invalid non-empty signature"));
    let asm = common::arkade_asm_tokens(&output, "spend");
    assert!(asm.iter().any(|token| token == "OP_CAT"), "{asm:?}");
    assert!(
        contains_tokens(&asm, &["OP_EQUAL", "OP_NOT", "OP_VERIFY"]),
        "{asm:?}"
    );
    assert!(
        asm.ends_with(&["OP_CHECKSIG".into(), "OP_NOT".into()]),
        "{asm:?}"
    );
}

#[test]
fn unrolled_loop_bodies_concatenate_bytes_and_drop_same_type_casts() {
    let output = compile(
        "contract C(bytes32 h) { function spend(bytes[2] xs) { for (i, x) in xs { require(sha256(x + h) == h); require(int(i) < 2); } } }",
    )
    .expect("loop compiles");
    let asm = common::arkade_asm_tokens(&output, "spend");
    let count = |opcode: &str| asm.iter().filter(|token| *token == opcode).count();
    assert_eq!(count("OP_CAT"), 2, "{asm:?}");
    assert_eq!(count("OP_ADD"), 0, "{asm:?}");
    assert_eq!(count("OP_0NOTEQUAL"), 0, "{asm:?}");
}

#[test]
fn helper_results_concatenate_and_drop_same_type_casts() {
    let output = compile(
        "contract C(bytes32 h) { function spend() { require(sha256(f() + g()) == h); require(bytes32(k()) == h); } private function f() bytes { return h; } private function g() bytes { return h; } private function k() bytes32 { return h; } }",
    )
    .expect("helpers compile");
    let asm = common::arkade_asm_tokens(&output, "spend");
    let count = |opcode: &str| asm.iter().filter(|token| *token == opcode).count();
    assert_eq!(count("OP_CAT"), 1, "{asm:?}");
    assert_eq!(count("OP_ADD"), 0, "{asm:?}");
    assert_eq!(count("OP_SIZE"), 0, "{asm:?}");
}

#[test]
fn grouped_builtin_operands_reject_implicit_byte_conversion() {
    let error = compile("contract Grouped() { function spend(bytes data, bytes32 k, pubkey q) { require(ecMulScalarVerify(k, (pubkey(data + 1)), q)); } }")
        .expect_err("grouped operands must validate concatenation types")
        .to_string();
    assert!(error.contains("cannot concatenate bytes"), "{error}");
}

#[test]
fn builtin_arguments_are_general_expressions() {
    for (statement, expected) in [
        (
            "require(cat(sha256(a), b) == b);",
            &["OP_SHA256", "OP_CAT"][..],
        ),
        (
            "require(bytes2int(reverseBytes(substr(a, 0, 4))) == 7);",
            &["OP_SUBSTR", "OP_REVERSEBYTES", "OP_BIN2NUM"],
        ),
        (
            "require(substr(a, n + 1, 2) == a);",
            &["OP_ADD", "OP_SUBSTR"],
        ),
    ] {
        let source = format!(
            "contract Calls(bytes a, bytes b, int n) {{ function spend() {{ {statement} }} }}"
        );
        let output = compile(&source).unwrap_or_else(|error| panic!("{statement}: {error}"));
        let asm = common::arkade_asm_tokens(&output, "spend");
        let mut rest = asm.iter();
        assert!(
            expected.iter().all(|op| rest.any(|token| token == op)),
            "{statement}: expected {expected:?} in order in {asm:?}"
        );
    }
}

#[test]
fn bitwise_and_shift_operators_emit_their_opcodes_by_precedence() {
    for (params, statement, expected) in [
        (
            "bytes f",
            "require(f & 0x0f == 0x01);",
            &["OP_AND", "OP_EQUAL"][..],
        ),
        (
            "bytes a, bytes b, bytes c",
            "require((a | b ^ c & a) == b);",
            &["OP_AND", "OP_XOR", "OP_OR", "OP_EQUAL"],
        ),
        ("bytes a", "require(~a == a);", &["OP_INVERT", "OP_EQUAL"]),
        (
            "int n, int k",
            "require(n + 1 << 2 > k >> 1);",
            &["OP_ADD", "OP_LSHIFT", "OP_RSHIFT", "OP_GREATERTHAN"],
        ),
        (
            "int n, int k",
            "require(n + k % 2 == 1);",
            &["OP_MOD", "OP_ADD", "OP_NUMEQUAL"],
        ),
    ] {
        let source = format!("contract Ops({params}) {{ function spend() {{ {statement} }} }}");
        let output = compile(&source).unwrap_or_else(|error| panic!("{statement}: {error}"));
        let asm = common::arkade_asm_tokens(&output, "spend");
        let mut rest = asm.iter();
        assert!(
            expected.iter().all(|op| rest.any(|token| token == op)),
            "{statement}: expected {expected:?} in order in {asm:?}"
        );
    }
}

#[test]
fn bitwise_and_shift_operators_check_operands() {
    for (statement, expected) in [
        (
            "require((n & d) == d);",
            "bytewise '&' operand has type 'int', expected 'bytes'",
        ),
        (
            "require(~n == d);",
            "unary '~' operand has type 'int', expected 'bytes'",
        ),
        (
            "require((h ^ h20) == h);",
            "bytewise '^' operands must have equal lengths, got 32 and 20 bytes",
        ),
        (
            "require((h | 0x0f) == h);",
            "bytewise '|' operands must have equal lengths, got 32 and 1 bytes",
        ),
        (
            "require(d << 1 == d);",
            "shift '<<' operand has type 'bytes', expected 'int'",
        ),
        ("require(n >> -1 == n);", "shift count must not be negative"),
        (
            "bytes32 r = ~d; require(r == h);",
            "declares type 'bytes32' but initializer has type 'bytes'",
        ),
    ] {
        let source = format!(
            "contract Ops(bytes32 h, bytes20 h20, bytes d, int n) {{ function spend() {{ {statement} }} }}"
        );
        let error = compile(&source).expect_err(statement).to_string();
        assert!(error.contains(expected), "{statement}: {error}");
    }
}

#[test]
fn bytewise_results_keep_a_known_operand_width() {
    compile(
        "contract Ops(bytes32 h, bytes20 h20, bytes d) { function spend() {
            bytes32 mixed = d ^ h;
            bytes20 inverted = ~h20;
            require(mixed == h);
            require(inverted == h20);
        } }",
    )
    .expect("a fixed-width operand fixes the result width");
}

#[test]
fn crypto_hash_builtins_are_values_with_computed_operands() {
    use crate::common::{arkade_asm_tokens, arkade_inputs, group, leaf_asm, witness_names};
    for (name, ty, opcode) in [
        ("sha256", "bytes32", "OP_SHA256"),
        ("hash256", "bytes32", "OP_HASH256"),
        ("hash160", "bytes20", "OP_HASH160"),
        ("ripemd160", "bytes20", "OP_RIPEMD160"),
    ] {
        let source = format!(
            r#"
contract H({ty} expected) {{
    private function hash(bytes data) {ty} {{ return {name}(data); }}
    function spend(bytes data, bool fallback) {{
        {ty} h = {name}(cat(data, ""));
        h = {name}(substr(data, 0, size(data)));
        require(h != {name}(data + "!"));
        let valid = fallback || {name}(data) == expected;
        require(valid);
        require({name}({name}(data)) == hash(data));
    }}
}}
"#
        );
        let output = compile(&source).unwrap_or_else(|error| panic!("{name}: {error}"));
        let asm = arkade_asm_tokens(&output, "spend");
        assert!(
            asm.iter().filter(|token| token.as_str() == opcode).count() >= 7,
            "{asm:?}"
        );
        assert!(asm.iter().any(|token| token == "OP_SUBSTR"));
        assert!(asm.iter().any(|token| token == "OP_CAT"));
        assert!(asm.iter().any(|token| token == "OP_IF"));
        assert_eq!(arkade_inputs(&output, "spend"), ["data", "fallback"]);
        assert_eq!(group(&output, "spend").leaves.len(), 1);
        assert_eq!(witness_names(&output, "spend", "spend"), ["operatorSig"]);
        assert_eq!(
            leaf_asm(&output, "spend", "spend"),
            "<OPERATOR_KEY:spend> OP_CHECKSIG"
        );
    }
}

#[test]
fn crypto_signature_builtins_accept_computed_operands_and_return_values() {
    use crate::common::arkade_asm_tokens;
    let output = compile(
        r#"
contract C(pubkey first, pubkey second) {
    private function keys(pubkey a, pubkey b) pubkey[2] { return [a, b]; }
    private function signed(signature sig, pubkey key, bytes data) bool {
        return checkSigFromStack(sig, key, sha256(data));
    }
    function spend(signature a, signature b, bytes data, int threshold, bool fallback) {
        pubkey[2] keyList = [first, second];
        signature[2] sigList = [a, b];
        let valid = checkMultisig(keyList, sigList);
        valid = checkMultisig(keys(first, second), [signature(a), signature(b)], 1);
        if (valid) { require(checkSig(signature(a), pubkey(first))); }
        else { require(checkSig(signature(b), pubkey(second))); }
        require(checkMultisig([pubkey(first), pubkey(second)], [a, b], threshold) || fallback);
        require(checkMultisig([first, second], [a, b], 1) == true);
        require(signed(a, first, data) || checkSigFromStack(b, second, sha256(data)));
        require(checkSigFromStackVerify(signature(a), pubkey(first), sha256(data)));
    }
}
"#,
    )
    .expect("generic signature expressions");
    let asm = arkade_asm_tokens(&output, "spend");
    assert_eq!(
        asm.iter()
            .filter(|token| token.as_str() == "OP_CHECKSIGADD")
            .count(),
        4
    );
    assert_eq!(
        asm.iter()
            .filter(|token| token.as_str() == "OP_CHECKSIGFROMSTACK")
            .count(),
        3
    );
    assert_eq!(asm.iter().filter(|token| *token == "OP_SHA256").count(), 3);
    // Signature, then message, then key.
    for check in [
        &[
            "OP_1",
            "OP_PICK",
            "OP_1",
            "OP_ROLL",
            "<first>",
            "OP_CHECKSIGFROMSTACK",
        ][..],
        &[
            "OP_2",
            "OP_PICK",
            "OP_1",
            "OP_ROLL",
            "<second>",
            "OP_CHECKSIGFROMSTACK",
        ],
        &[
            "OP_1",
            "OP_ROLL",
            "<first>",
            "OP_CHECKSIGFROMSTACK",
            "OP_VERIFY",
        ],
        &[
            "OP_4",
            "OP_PICK",
            "OP_1",
            "OP_3",
            "OP_WITHIN",
            "OP_VERIFY",
            "OP_4",
            "OP_ROLL",
            "OP_GREATERTHANOREQUAL",
        ],
    ] {
        assert!(contains_tokens(&asm, check), "{check:?}: {asm:?}");
    }
    assert!(asm.iter().all(|token| !token.contains('$')));
}

#[test]
fn crypto_builtins_keep_operand_and_verify_validation() {
    for body in [
        "require(hash256(1) == data);",
        "require(hash160(data) == hash256(data));",
        "require(checkSig(data, key));",
        "require(checkSigFromStack(sig, key, 1));",
        "require(checkMultisig([key], 1));",
        "require(checkMultisig([key], [sig, sig]));",
        "require(checkMultisig([key, 1], [sig, sig]));",
        "require(checkMultisig([key, key], [sig, 1]));",
        "require(checkMultisig([key], [sig], true));",
        "require(checkMultisig([key], [sig], 0));",
        "require(checkMultisig([key], [sig], 2));",
    ] {
        let source = format!("contract C(pubkey key) {{ function spend(signature sig, bytes data) {{ require(checkSig(sig, key)); require(size(data) >= 0); {body} }} }}");
        assert!(compile(&source).is_err(), "{body}");
    }
}

#[test]
fn crypto_multisig_pairs_helper_returned_keys_and_signatures() {
    use crate::common::{arkade_asm_tokens, arkade_inputs, group, leaf_asm, witness_names};
    let output = compile(
        r#"
contract C(pubkey first, pubkey second) {
    private function keys_helper() pubkey[2] { return [first, second]; }
    private function sigs_helper(signature a, signature b) signature[2] { return [a, b]; }
    function spend(signature a, signature b) {
        require(checkMultisig(keys_helper(), sigs_helper(a, b)));
    }
}
"#,
    )
    .expect("both multisig arrays can be helper results");
    assert_eq!(arkade_inputs(&output, "spend"), ["a", "b"]);
    assert_eq!(group(&output, "spend").leaves.len(), 1);
    assert_eq!(witness_names(&output, "spend", "spend"), ["operatorSig"]);
    assert_eq!(
        leaf_asm(&output, "spend", "spend"),
        "<OPERATOR_KEY:spend> OP_CHECKSIG"
    );

    // This models this contract's stack operations; extend it if its emitted opcodes change.
    let mut stack = vec!["b".to_string(), "a".to_string()];
    let mut checks = 0;
    for token in common::after_guard(&arkade_asm_tokens(&output, "spend")) {
        match token.as_str() {
            "OP_PICK" | "OP_ROLL" => {
                let depth = stack.pop().unwrap().parse::<usize>().unwrap();
                let index = stack.len() - depth - 1;
                let value = if token == "OP_PICK" {
                    stack[index].clone()
                } else {
                    stack.remove(index)
                };
                stack.push(value);
            }
            "OP_NIP" => {
                stack.remove(stack.len() - 2);
            }
            "OP_CHECKSIG" | "OP_CHECKSIGADD" => {
                let key = stack.pop().unwrap();
                let count = if token == "OP_CHECKSIGADD" {
                    stack.pop().unwrap().parse::<usize>().unwrap()
                } else {
                    0
                };
                let signature = stack.pop().unwrap();
                assert_eq!(
                    (key.as_str(), signature.as_str()),
                    [("first", "a"), ("second", "b")][checks]
                );
                stack.push((count + 1).to_string());
                checks += 1;
            }
            "OP_NUMEQUAL" => {
                let right = stack.pop().unwrap();
                let left = stack.pop().unwrap();
                stack.push(usize::from(left == right).to_string());
            }
            "OP_VERIFY" => {
                assert_eq!(stack.pop().unwrap(), "1");
            }
            _ if token.starts_with("OP_") => {
                stack.push(
                    token
                        .strip_prefix("OP_")
                        .unwrap()
                        .parse::<usize>()
                        .expect("supported numeric opcode")
                        .to_string(),
                );
            }
            _ if token.starts_with('<') && token.ends_with('>') => {
                stack.push(token[1..token.len() - 1].to_string());
            }
            _ => panic!("unexpected opcode {token}"),
        }
    }
    assert_eq!(checks, 2);
    assert_eq!(stack, ["1"]);
}

#[test]
fn merkle_root_pushes_operands_in_vm_order() {
    let output = compile(
        r#"contract M(bytes32 root) { function spend(bytes leaf, bytes proof) {
            require(merkleRoot("leaf", "branch", proof, leaf) == root);
        } }"#,
    )
    .expect("merkleRoot compiles");
    let asm = common::arkade_asm_tokens(&output, "spend");
    assert_eq!(
        common::after_guard(&asm),
        "0x6c656166 0x6272616e6368 OP_3 OP_ROLL OP_3 OP_ROLL OP_MERKLEBRANCHROOT <root> OP_EQUAL"
            .split_whitespace()
            .collect::<Vec<_>>()
    );

    assert_eq!(common::arkade_inputs(&output, "spend"), ["leaf", "proof"]);
    assert_eq!(
        common::leaf_asm_tokens(&output, "spend", "spend"),
        ["<OPERATOR_KEY:spend>", "OP_CHECKSIG"]
    );
    assert_eq!(
        common::witness_names(&output, "spend", "spend"),
        ["operatorSig"]
    );

    for (args, expected) in [
        (
            "5, \"b\", proof, leaf",
            "operand has type 'int', expected 'bytes'",
        ),
        (
            "\"\", 5, proof, leaf",
            "operand has type 'int', expected 'bytes'",
        ),
        (
            "\"\", \"b\", 5, leaf",
            "operand has type 'int', expected 'bytes'",
        ),
        (
            "\"\", \"b\", proof, 5",
            "operand has type 'int', expected 'bytes'",
        ),
        (
            "\"\", \"b\", proof",
            "expected merkleRoot(leafTag, branchTag, proof, leaf)",
        ),
        (
            "\"\", \"b\", proof, leaf, leaf",
            "expected merkleRoot(leafTag, branchTag, proof, leaf)",
        ),
    ] {
        let source = format!("contract M(bytes32 root) {{ function spend(bytes leaf, bytes proof) {{ require(merkleRoot({args}) == root); }} }}");
        let error = compile(&source).expect_err(args).to_string();
        assert!(error.contains(expected), "{args}: {error}");
    }
}

#[test]
fn bytes2uint_appends_a_pushed_zero_byte() {
    let output = compile(
        "contract U() { function spend(bytes data, int n) { require(bytes2uint(data) == n); } }",
    )
    .unwrap();
    let asm = common::arkade_asm_tokens(&output, "spend");
    assert!(
        contains_tokens(&asm, &["0x00", "OP_CAT", "OP_BIN2NUM"]),
        "{asm:?}"
    );
}

#[test]
fn a_bytes_constant_operand_has_the_width_of_its_value() {
    let compile = |mask: &str| {
        compile(&format!(
            "contract Ops(bytes32 h) {{ const bytes MASK = 0x{mask}; function spend() {{ require((MASK & h) == h); }} }}"
        ))
    };
    let error = compile("01").unwrap_err().to_string();
    assert!(
        error.contains("bytewise '&' operands must have equal lengths, got 1 and 32 bytes"),
        "{error}"
    );
    compile(&"0f".repeat(32)).unwrap();
}
