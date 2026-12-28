use crate::common;
use arkade_compiler::compile;
use arkade_compiler::vm::{OP_ADD, OP_CAT, OP_NUM2BIN, OP_SHA256};

// `+` between bytes-like values should compile to OP_CAT, not OP_ADD.
// An int operand carries no width of its own, so the contract states one with
// int2bytes; the compiler never inserts a conversion on its own.
const CONCAT_CODE: &str = r#"
contract Mix(
  pubkey  signer,
  bytes32 ticker,
  int     price,
  int     time
) {
  function check(signature sig) {
    require(checkSig(sig, signer), "bad sig");
    let msg = sha256(ticker + int2bytes(price, 8) + int2bytes(time, 8));
    require(checkSigFromStack(sig, signer, msg), "bad msg sig");
  }
}
"#;

#[test]
fn test_plus_on_bytes32_emits_op_cat() {
    let out = compile(CONCAT_CODE).expect("compile");
    let asm = common::arkade_asm(&out, "check");

    assert!(
        asm.contains(OP_CAT),
        "Expected OP_CAT for bytes32 + int + int; asm:\n{asm}"
    );
    assert!(
        asm.contains(OP_SHA256),
        "Expected OP_SHA256 for sha256(...) call; asm:\n{asm}"
    );
    assert_eq!(
        asm.matches(OP_NUM2BIN).count(),
        2,
        "Expected exactly the two int2bytes conversions the contract asks for; asm:\n{asm}"
    );
    assert!(
        !asm.contains(OP_ADD),
        "OP_ADD should not appear — bytes32 + int must route to OP_CAT, not arithmetic; asm:\n{asm}"
    );
}

#[test]
fn test_plus_on_ints_emits_op_add() {
    let code = r#"
contract IntMath(int a, int b) {
  function check() {
    int sum = a + b;
    require(sum > 0, "neg");
  }
}
"#;
    let out = compile(code).expect("compile");
    let asm = common::arkade_asm(&out, "check");
    assert!(
        asm.contains(OP_ADD),
        "int + int should use OP_ADD; asm:\n{asm}"
    );
    assert!(
        !asm.contains(OP_CAT),
        "int + int must NOT route to OP_CAT; asm:\n{asm}"
    );
}

// Unrolling a loop must carry the index substitution through every operand,
// including the byte operations a hashed message is built from.
#[test]
fn test_loop_body_substitutes_index_through_byte_ops() {
    let code = r#"
contract LoopHash(bytes32 tag) {
  function check(int[3] prices) {
    for (i, p) in prices {
      let m = sha256(tag + int2bytes(p, 8));
      require(m == tag);
    }
  }
}
"#;
    let out = common::compile_unoptimized(code).expect("compile");
    let asm = common::arkade_asm(&out, "check");
    // With no OP_PICK, each conversion consumes a distinct witness element.
    assert_eq!(
        asm.matches("OP_8 OP_NUM2BIN <tag> OP_1 OP_ROLL OP_CAT OP_SHA256")
            .count(),
        3,
        "Expected each iteration to hash its own array element; asm:\n{asm}"
    );
    assert!(
        asm.starts_with(&format!("{} OP_8 OP_NUM2BIN", common::PROOF_GUARD)),
        "{asm}"
    );
    assert!(!asm.contains("OP_PICK"), "{asm}");
    assert!(
        !asm.contains("<p>"),
        "Loop value variable must not survive unrolling; asm:\n{asm}"
    );
}

#[test]
fn concatenation_rejects_non_byte_scalar_types() {
    for ty in ["AssetGroup", "int", "bool"] {
        for (expression, side) in [
            ("0x01 + value", "right"),
            ("value + 0x01", "left"),
            ("sha256(0x01 + value)", "right"),
            ("sha256(value + 0x01)", "left"),
        ] {
            let source = format!(
                "contract C() {{ function spend({ty} value) {{ require({expression} == 0x01); }} }}"
            );
            let error = compile(&source).expect_err(&source).to_string();
            assert!(
                error.contains(&format!(
                    "cannot concatenate bytes with the {side} `{ty}` operand"
                )),
                "{source}: {error}"
            );
            assert_eq!(
                error.contains("bytes(value)"),
                matches!(ty, "int" | "bool"),
                "{error}"
            );
            assert_eq!(
                error.contains("int2bytes(value, width)"),
                ty == "int",
                "{error}"
            );
            if ty == "AssetGroup" {
                assert!(
                    error.contains("both operands must be bytes-like"),
                    "{error}"
                );
            }
        }
    }
}
