use crate::common;
use arkade_compiler::compile;

use crate::common::{arkade_asm_tokens, arkade_inputs, compile_unoptimized, group};

#[test]
fn sized_byte_literals_work_in_bindings_and_calls_without_size_checks() {
    for width in [20, 32] {
        let ty = format!("bytes{width}");
        let hex = format!("0x{}", "00".repeat(width));
        for literal in [
            hex,
            format!("\"{}\"", "a".repeat(width)),
            format!("\"{}\"", "ž".repeat(width / 2)),
        ] {
            let source = format!(
                r#"
                struct Value {{ {ty} hash; }}
                contract Demo() {{
                    const bytes HASH = {literal};
                    private function echo({ty} hash) {ty} {{ return hash; }}
                    private function fixed() {ty} {{ return {literal}; }}
                    function spend({ty} expected) {{
                        let inferred = {literal};
                        {ty} hash = inferred;
                        hash = {literal};
                        {ty}[2] hashes = [{literal}, HASH];
                        Value value = {{ hash: {literal} }};
                        bytes widened = {literal};
                        pubkey key = pubkey({literal});
                        require(hash == expected);
                        require(echo(inferred) == expected);
                        require(echo({literal}) == expected);
                        require(fixed() == expected);
                        require(hashes[1] == value.hash);
                        require(widened == key);
                        require({ty}({literal}) == expected);
                    }}
                }}
                "#
            );
            for out in [compile(&source), compile_unoptimized(&source)] {
                let out = out.unwrap_or_else(|error| panic!("{ty} {literal}: {error}"));
                let asm = arkade_asm_tokens(&out, "spend");
                // Only the `expected` witness input is width-checked.
                assert_eq!(
                    asm.iter().filter(|token| *token == "OP_SIZE").count(),
                    1,
                    "{asm:?}"
                );
                assert!(asm.iter().any(|token| token == "OP_EQUAL"), "{asm:?}");
                assert_eq!(arkade_inputs(&out, "spend"), ["expected"]);
                assert_eq!(group(&out, "spend").leaves.len(), 1);
            }
        }
    }
}

#[test]
fn sized_byte_literals_reject_other_widths_and_implicit_signatures() {
    for (ty, width) in [
        ("bytes20", 19),
        ("bytes20", 21),
        ("bytes20", 32),
        ("bytes32", 20),
        ("bytes32", 31),
        ("bytes32", 33),
        ("signature", 64),
    ] {
        let literal = format!("0x{}", "00".repeat(width));
        assert!(compile(&format!(
            "contract Demo() {{ function spend() {{ {ty} value = {literal}; require(value == value); }} }}"
        )).is_err(), "accepted {ty} = {literal}");
    }
}

#[test]
fn bytes_literals_encode_exact_bytes() {
    for (literal, expected) in [
        (r#""hello""#, "0x68656c6c6f"),
        (r#""ž🙂""#, "0xc5bef09f9982"),
        (
            r#""\"\\\/\b\f\n\r\t\u0000\u017e\uD83D\uDE42""#,
            "0x225c2f080c0a0d0900c5bef09f9982",
        ),
        (r#""""#, "OP_0"),
        (
            r#""// <injected> OP_DROP""#,
            "0x2f2f203c696e6a65637465643e204f505f44524f50",
        ),
        ("0xdeadbeef", "0xdeadbeef"),
        ("0xDEADbeef", "0xdeadbeef"),
        ("0x000180", "0x000180"),
    ] {
        let out = compile(&format!(
            "contract Demo() {{ function spend(bytes expected) {{ bytes x = {literal}; require(x == expected); }} }}"
        )).unwrap_or_else(|error| panic!("{literal}: {error}"));
        let asm = arkade_asm_tokens(&out, "spend");
        assert_eq!(asm[0], expected, "{literal}: {asm:?}");
        assert!(asm.iter().any(|token| token == "OP_EQUAL"));
        assert_eq!(arkade_inputs(&out, "spend"), ["expected"]);
        assert_eq!(group(&out, "spend").leaves.len(), 1);
    }
}

#[test]
fn bytes_literals_work_through_expressions_and_named_operands() {
    let source = r#"
        struct Pair { bytes first; bytes second; }
        contract Demo(pubkey key, bytes32 hash) {
            const bytes MESSAGE = "hello";
            private function echo(bytes data) bytes { return data; }
            function spend(signature sig) {
                bytes x = "hello";
                x = 0xDEADBEEF;
                let y = "he" + 0x6c6c6f;
                bytes[2] values = ["hello", 0xDEADBEEF];
                Pair pair = { first: "hello", second: 0xDEADBEEF };
                require(values[0] == pair.first);
                require(echo("hello") == y);
                require(x != "hello");
                require("hello" == MESSAGE);
                require(size("") == 0);
                require(substr("hello", 0, 2) == 0x6865);
                require(cat("he", 0x6c6c6f) == y);
                require(bytes2int(0x01) == 1);
                require(reverseBytes(0x0001) == 0x0100);
                require(sha256("hello") == hash);
                require(sha256(y) == 0x00);
                require(sha256(y + "!") == 0x00);
                require(hash160("hello") == 0x00);
                require(hash256(MESSAGE) == 0x00);
                require(ripemd160("hello") == "digest");
                let ctx = sha256Initialize("he");
                ctx = sha256Update(ctx, "ll");
                require(sha256Finalize(ctx, 0x6f) == hash);
                require(digest("hello", 1) == hash);
                require(checkSigFromStack(sig, key, "thirty-two bytes of message text"));
                let valid = checkSigFromStack(sig, key, 0x7468697274792d74776f206279746573206f66206d6573736167652074657874);
                require(valid);
                require(checkSigFromStackVerify(sig, key, sha256(MESSAGE)));
            }
        }
    "#;
    let out = compile(source).expect("byte expressions compile");
    let asm = arkade_asm_tokens(&out, "spend");
    // Appending "!" to a copy of the pushed "hello" is shorter than pushing "hello!".
    assert!(
        !asm.iter().any(|token| token == "0x68656c6c6f21"),
        "{asm:?}"
    );
    assert!(asm.iter().any(|token| token == "0x21"), "{asm:?}");
    let unoptimized = compile_unoptimized(source).expect("byte expressions compile");
    assert!(arkade_asm_tokens(&unoptimized, "spend")
        .iter()
        .any(|token| token == "OP_CAT"));
    for opcode in [
        "OP_SUBSTR",
        "OP_BIN2NUM",
        "OP_REVERSEBYTES",
        "OP_SHA256",
        "OP_HASH160",
        "OP_HASH256",
        "OP_RIPEMD160",
        "OP_SHA256INITIALIZE",
        "OP_SHA256UPDATE",
        "OP_SHA256FINALIZE",
        "OP_DIGEST",
        "OP_CHECKSIGFROMSTACK",
    ] {
        assert!(asm.iter().any(|token| token == opcode), "missing {opcode}");
    }
    assert!(!asm
        .iter()
        .any(|token| token.contains("MESSAGE") || token.contains("hello")));
}

#[test]
fn bytes_literals_reject_malformed_syntax_and_wrong_types() {
    for literal in [
        "0x",
        "0x0",
        "0xabc",
        "0xgg",
        "0x001g",
        "0x00_ff",
        "0x00 11",
        "0XFF",
        r#""\q""#,
        r#""\uD800""#,
        r#""\uDC00""#,
        r#""unterminated"#,
    ] {
        assert!(compile(&format!("contract Demo() {{ function spend() {{ bytes x = {literal}; require(x == x); }} }}")).is_err(), "accepted {literal}");
    }
    for statement in [
        "int x = 0x01;",
        "bool x = \"true\";",
        "bytes32 x = 0x00;",
        "let x = -0x01;",
        "let x = !\"hello\";",
        "let x = \"a\" + 1;",
        "require(checkSigFromStack(0x00, key, \"message\"));",
    ] {
        assert!(
            compile(&format!(
                "contract Demo(pubkey key) {{ function spend() {{ {statement} require(true); }} }}"
            ))
            .is_err(),
            "accepted {statement}"
        );
    }
    for condition in ["0x01 == 1", r#""a" < "b""#] {
        let error = compile(&format!(
            "contract Demo() {{ function spend() {{ require({condition}); }} }}"
        ))
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("comparison") && error.contains("bytes"),
            "{error}"
        );
    }
}

#[test]
fn bytes_literals_in_tapscript_hash_keep_witness_shape() {
    let out = compile(
        r#"
        contract Demo(pubkey owner) {
            function claim(bytes preimage, signature sig) tapscript {
                require(hash160(preimage) == 0x0000000000000000000000000000000000000000);
                require(older(144));
                require(checkSig(sig, owner));
            }
        }
    "#,
    )
    .expect("literal hash in tapleaf");
    let group = group(&out, "claim");
    assert!(group.arkade.is_none());
    assert_eq!(group.leaves.len(), 1);
    let leaf = &group.leaves[0];
    assert_eq!(
        &leaf.asm[..4],
        [
            "OP_HASH160",
            "0x0000000000000000000000000000000000000000",
            "OP_EQUAL",
            "OP_VERIFY"
        ]
    );
    assert_eq!(
        leaf.witness
            .iter()
            .map(|input| input.name.as_str())
            .collect::<Vec<_>>(),
        ["preimage", "sig"]
    );
}

#[test]
fn bytes_literals_compound_hash_comparisons() {
    for rhs in [r#""he" + 0x6c6c6f"#, "0x6865 + suffix", "sha256(suffix)"] {
        let out =
            compile(&format!(
            "contract Demo() {{ function spend({}) {{ require(sha256(\"hello\") == {rhs}); }} }}",
            if rhs.contains("suffix") { "bytes suffix" } else { "" }
        ))
            .unwrap_or_else(|error| panic!("{rhs}: {error}"));
        let hashed = common::feature_warnings(&out)
            .iter()
            .all(|warning| warning.starts_with("warning[hashed-comparison]"));
        assert!(
            hashed && common::feature_warnings(&out).is_empty() != rhs.starts_with("sha256"),
            "{:?}",
            out.warnings
        );
        assert!(arkade_asm_tokens(&out, "spend")
            .iter()
            .any(|token| token == "OP_EQUAL"));
    }
}

#[test]
fn bytes_literals_validate_escapes_in_all_string_contexts() {
    for source in [
        r#"import "\uD800.ark"; contract Demo() { function spend() { require(true); } }"#,
        r#"contract Demo() { function spend() { require(true, "\uD800"); } }"#,
        r#"contract Demo(pubkey owner) { function exit(signature sig) tapscript {
            require(older(144), "\uD800"); require(checkSig(sig, owner));
        } }"#,
    ] {
        let error = compile(source).expect_err("unpaired surrogate must fail");
        assert!(
            error.to_string().contains("Invalid string literal"),
            "{error}"
        );
    }
}
