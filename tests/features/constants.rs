use crate::common;
use crate::common::*;
use arkade_compiler::compile;

fn error(source: &str) -> String {
    compile(source)
        .expect_err("expected compile error")
        .to_string()
}

#[test]
fn constants_fold_into_arkade_script_and_tapleaf() {
    let source = |declarations: &str, delay: &str, strict: &str| {
        format!(
            r#"
contract Vault(pubkey owner) {{
    {declarations}
    function spend(signature sig, int amount) {{
        require(checkSig(sig, owner));
        require(amount > {delay});
        require({strict});
    }}
    function exit(signature sig) tapscript {{
        require(older(blocks({delay})));
        require(checkSig(sig, owner));
    }}
}}
"#
        )
    };
    let output = compile(&source(
        "const int EXIT_DELAY = 144; const bool STRICT = true;",
        "EXIT_DELAY",
        "STRICT",
    ))
    .expect("constants");
    let literal = compile(&source("", "144", "true")).expect("literal");
    let warnings = feature_warnings(&output);
    assert!(warnings.is_empty(), "{warnings:?}");

    assert_eq!(
        leaf_asm(&output, "exit", "exit"),
        "144 OP_CHECKSEQUENCEVERIFY OP_DROP <owner> OP_CHECKSIG"
    );
    assert_eq!(witness_names(&output, "exit", "exit"), ["sig"]);
    assert!(group(&output, "exit").arkade.is_none());

    assert_eq!(
        arkade_asm_tokens(&output, "spend"),
        arkade_asm_tokens(&literal, "spend")
    );
    assert_eq!(
        leaf_asm(&output, "exit", "exit"),
        leaf_asm(&literal, "exit", "exit")
    );
    assert_eq!(
        leaf_asm(&output, "spend", "spend"),
        leaf_asm(&literal, "spend", "spend")
    );
    assert_eq!(
        witness_names(&output, "spend", "spend"),
        witness_names(&literal, "spend", "spend")
    );
    assert_eq!(arkade_inputs(&output, "spend"), ["sig", "amount"]);
    assert_eq!(
        output
            .functions
            .iter()
            .map(|g| g.name.as_str())
            .collect::<Vec<_>>(),
        ["spend", "exit"]
    );
    assert!(!arkade_asm(&output, "spend").contains("EXIT_DELAY"));
    assert_eq!(
        output
            .parameters
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>(),
        ["owner"]
    );
}

#[test]
fn arkade_script_time_comparisons_use_inspection() {
    for bound in ["500000", "DEADLINE", "deadline", "deadline + 1"] {
        let source = format!(
            "contract Vault(int deadline) {{ const int DEADLINE = 500000; @allow(offchain-locktime, \"tests nLockTime inspection\") function spend() {{ require(tx.locktime >= {bound}); }} }}"
        );
        let output = compile(&source).expect("time comparison");
        let asm = arkade_asm_tokens(&output, "spend");
        assert!(asm.contains(&"OP_INSPECTLOCKTIME".to_string()), "{asm:?}");
        assert!(
            asm.contains(&"OP_GREATERTHANOREQUAL".to_string()),
            "{asm:?}"
        );
        assert!(
            !asm.contains(&"OP_CHECKLOCKTIMEVERIFY".to_string()),
            "{asm:?}"
        );
        let general =
            compile(&source.replace("require(tx.locktime", "require((tx.locktime)")).unwrap();
        assert_eq!(asm, arkade_asm_tokens(&general, "spend"));
        if bound == "DEADLINE" {
            let literal = compile(&source.replace(">= DEADLINE", ">= 500000")).unwrap();
            assert_eq!(asm, arkade_asm_tokens(&literal, "spend"));
        }
        assert_eq!(arkade_inputs(&output, "spend"), Vec::<String>::new());
        assert_eq!(output.functions.len(), 1);
    }
}

#[test]
fn tapleaf_after_uses_cltv() {
    for bound in ["500000", "DEADLINE", "deadline"] {
        let output = compile(&format!(
            "contract Vault(int deadline) {{ const int DEADLINE = 500000; function exit(signature sig) tapscript {{ require(after({bound})); require(checkSig(sig, operator)); }} }}"
        )).unwrap();
        let operand = if bound == "deadline" {
            "<deadline>"
        } else {
            "500000"
        };
        assert_eq!(
            leaf_asm(&output, "exit", "exit"),
            format!("{operand} OP_CHECKLOCKTIMEVERIFY OP_DROP <OPERATOR_KEY> OP_CHECKSIG")
        );
        assert!(group(&output, "exit").arkade.is_none());
        assert_eq!(witness_names(&output, "exit", "exit"), ["sig"]);
    }
}

#[test]
fn constant_indices_fold_in_named_operands() {
    for body in [
        "require(checkSig(sigs[FIRST], keys[FIRST]));",
        "require(checkSig(sigs[FIRST], keys[FIRST]) == true);",
        "require(checkSigFromStack(sigs[FIRST], keys[FIRST], messages[FIRST]));",
        "require(checkSigFromStack(sigs[FIRST], keys[FIRST], messages[FIRST]) == true);",
        "require(checkSigFromStackVerify(sigs[FIRST], keys[FIRST], messages[FIRST]));",
        "require(checkMultisig([keys[FIRST]], [sigs[FIRST]], 1));",
        "require(sha256(message) == messages[FIRST]);",
        "require(size(messages[FIRST]) == 32);",
        "if (checkSig(sigs[FIRST], keys[FIRST])) { require(true); } else { require(false); }",
    ] {
        let params = [
            ("sigs", "signature[2] sigs"),
            ("(message)", "bytes32 message"),
        ]
        .iter()
        .filter(|(name, _)| body.contains(name))
        .map(|(_, param)| *param)
        .collect::<Vec<_>>()
        .join(", ");
        let source = format!("contract Vault(pubkey[2] keys, bytes32[2] messages) {{ const int FIRST = 0; function spend({params}) {{ {body} }} }}");
        let output = compile(&source).unwrap_or_else(|e| panic!("{body}: {e}"));
        let literal = compile(&source.replace("[FIRST]", "[0]")).unwrap();
        assert_eq!(
            arkade_asm_tokens(&output, "spend"),
            arkade_asm_tokens(&literal, "spend"),
            "{body}"
        );
        assert_eq!(
            arkade_inputs(&output, "spend"),
            arkade_inputs(&literal, "spend")
        );
    }
    let source = "contract Vault(pubkey[2] keys, bytes32[2] hashes, int[2] delays) { const int FIRST = 0; function exit(signature sig, bytes preimage) tapscript { require(sha256(preimage) == hashes[FIRST]); require(older(delays[FIRST])); require(checkSig(sig, keys[FIRST])); } }";
    let literal = compile(&source.replace("[FIRST]", "[0]")).unwrap();
    let spaced = source
        .replace("[FIRST]", "[ FIRST ] ")
        .replace("(preimage)", "(preimage )")
        .replace("(sig,", "(sig ,");
    for source in [source, &spaced] {
        let output = compile(source).unwrap_or_else(|e| panic!("{source}: {e}"));
        assert_eq!(
            leaf_asm(&output, "exit", "exit"),
            leaf_asm(&literal, "exit", "exit")
        );
        assert_eq!(witness_names(&output, "exit", "exit"), ["sig", "preimage"]);
    }

    for value in ["2", "true"] {
        let ty = if value == "true" { "bool" } else { "int" };
        let source = format!("contract Vault(pubkey[2] keys) {{ const {ty} FIRST = {value}; function spend(signature sig) {{ require(checkSig(sig, keys[FIRST])); }} }}");
        assert!(compile(&source).is_err(), "{value} is not a valid index");
    }
}

#[test]
fn multisig_threshold_constants_resolve_before_and_after_functions() {
    for declaration_first in [true, false] {
        let declaration = "const int QUORUM = 2;";
        let function = "function spend(signature firstSig, signature secondSig) { require(checkMultisig([owner, backup], [firstSig, secondSig], QUORUM)); }";
        let members = if declaration_first {
            format!("{declaration} {function}")
        } else {
            format!("{function} {declaration}")
        };
        let source = format!("contract Vault(pubkey owner, pubkey backup) {{ {members} }}");
        let output = compile(&source).unwrap();
        let literal = compile(&source.replace(", QUORUM)", ", 2)")).unwrap();
        assert_eq!(output.functions.len(), 1);
        assert_eq!(
            arkade_asm_tokens(&output, "spend"),
            arkade_asm_tokens(&literal, "spend")
        );
        assert_eq!(arkade_inputs(&output, "spend"), ["firstSig", "secondSig"]);
    }
}

#[test]
fn multisig_threshold_checks_types_and_bounds() {
    for declaration in [
        "",
        "const bool QUORUM = true;",
        "const int QUORUM = 65536;",
        "const int QUORUM = 0;",
        "const int QUORUM = 3;",
    ] {
        let source = format!("contract Vault(pubkey owner, int QUORUM_INPUT) {{ {declaration} function spend(signature sig) {{ require(checkMultisig([owner], [sig], QUORUM)); }} }}");
        compile(&source.replace(", QUORUM)", ", 1)")).expect("literal threshold");
        assert!(compile(&source).is_err(), "{declaration}");
        compile(&source.replace(", QUORUM)", ", QUORUM_INPUT)")).expect("runtime threshold");
    }
}

#[test]
fn reserved_names_cannot_be_constants() {
    for name in [
        "true",
        "false",
        "operator",
        "operatorExitDelay",
        "OPERATOR_KEY",
        "OPERATOR_EXIT_DELAY",
    ] {
        let source = format!(
            "contract Vault() {{ const int {name} = 10; function spend() {{ require(true); }} }}"
        );
        assert!(error(&source).contains(&format!("constant name '{name}' is reserved")));
    }
    // A read of `operator` still names the operator, not the misnamed constant.
    let read = error(
        "contract Vault(pubkey owner) { const int operator = 1; function spend(signature s) { require(checkSig(s, operator)); } }",
    );
    assert!(!read.contains("has type 'int'"), "{read}");
}

#[test]
fn constant_is_readable_from_a_static_function() {
    let output = compile(
        r#"
contract Vault(pubkey owner) {
    const int BPS = 10000;
    static function pct(int amount, int bps) int { return amount * bps / BPS; }
    function spend(signature sig, int amount) {
        require(checkSig(sig, owner));
        require(pct(amount, 50) > 0);
    }
}
"#,
    )
    .expect("constant in static function");
    assert!(arkade_asm_tokens(&output, "spend").contains(&"10000".to_string()));
}

#[test]
fn constant_is_usable_as_a_loop_bound_and_array_index() {
    let output = compile(
        r#"
contract Vault(pubkey owner, int[3] limits) {
    const int FIRST = 0;
    function spend(signature sig) {
        require(checkSig(sig, owner));
        require(limits[FIRST] > 0);
    }
}
"#,
    )
    .expect("constant index");
    assert!(!arkade_asm(&output, "spend").contains("FIRST"));
}

#[test]
fn constant_must_have_a_scalar_value_type() {
    assert!(error(
        r#"
contract Vault(pubkey owner) {
    const signature SIG = 0x00;
    function spend(int amount) { require(amount > 0); }
}
"#
    )
    .contains("constant 'SIG' must be int, bool, bytes, bytes20, bytes32 or pubkey"));
    let structured = error(
        r#"
struct Pol { int a; }
contract Vault(pubkey owner) {
    const Pol P = Pol{a: 1};
    function spend(int amount) { require(amount > 0); }
}
"#,
    );
    assert!(structured.contains("constant 'P' must be"), "{structured}");
    assert!(!structured.contains("constant expression"), "{structured}");
}

#[test]
fn sized_and_pubkey_constants_fold_with_their_declared_types() {
    let hash = format!("0x{}", "ab".repeat(32));
    let digest = format!("0x{}", "cd".repeat(20));
    let key = format!("0x02{}", "ef".repeat(32));
    let keys = format!(
        "library Keys {{ const bytes32 HASH = {hash}; const bytes20 DIGEST = {digest}; const pubkey ORACLE = {key}; }}"
    );
    let source = |hash: &str, digest: &str, key: &str| {
        format!(
            r#"import "keys.ark";
contract Vault() {{
    static function check(bytes32 value) {{ require(value == {hash}); }}
    function spend(signature sig, bytes32 h, bytes preimage) {{
        require(h == {hash});
        check({hash});
        require(hash160(preimage) == {digest});
        require(checkSig(sig, {key}));
    }}
    function exit(signature sig, bytes preimage) tapscript {{
        require(sha256(preimage) == {hash});
        require(older(blocks(10)));
        require(checkSig(sig, operator));
    }}
    function refund(signature sig, bytes preimage) tapscript {{
        require(hash160(preimage) == Keys.DIGEST);
        require(older(blocks(10)));
        require(checkSig(sig, operator));
    }}
    const bytes32 TAG = Keys.HASH;
    const bytes20 ID = Keys.DIGEST;
    const pubkey ORACLE = Keys.ORACLE;
}}"#
        )
    };
    let build = |main: &str| project("main.ark", &[("main.ark", main), ("keys.ark", &keys)]);
    let output = build(&source("TAG", "ID", "ORACLE")).expect("sized constants");
    let literal = build(&source(&hash, &digest, &key)).expect("literals");
    assert_eq!(
        arkade_asm_tokens(&output, "spend"),
        arkade_asm_tokens(&literal, "spend")
    );
    assert_eq!(arkade_inputs(&output, "spend"), ["sig", "h", "preimage"]);
    for name in ["spend", "exit", "refund"] {
        assert_eq!(
            leaf_asm(&output, name, name),
            leaf_asm(&literal, name, name)
        );
    }
    assert!(leaf_asm(&output, "exit", "exit").contains(&format!("OP_SHA256 {hash}")));
    assert!(leaf_asm(&output, "refund", "refund").contains(&format!("OP_HASH160 {digest}")));
    assert_eq!(witness_names(&output, "exit", "exit"), ["sig", "preimage"]);

    for (declaration, body, message) in [
        ("const bytes32 H = 0xabcd;", "", "constant 'H' is not a valid 'bytes32' literal"),
        ("const bytes20 H = TAG;", "", "constant 'H' is not a valid 'bytes20' literal"),
        ("const pubkey H = 1;", "", "constant 'H' is not a valid 'pubkey' literal"),
        ("const pubkey H = \"\";", "", "constant 'H' is not a valid 'pubkey' literal"),
        ("", "function spend(bytes p) { require(sha256(p) == ID); }", "not defined between 'bytes32' and 'bytes20'"),
        ("", "function spend(bytes20 v) { require(v == TAG); }", "not defined between 'bytes20' and 'bytes32'"),
        ("", "function exit(signature sig, bytes p) tapscript { require(sha256(p) == ID); require(older(10)); require(checkSig(sig, operator)); }", "sha256 value"),
        ("", "function exit(signature sig, bytes p) tapscript { require(sha256(p) == 0xabcd); require(older(10)); require(checkSig(sig, operator)); }", "sha256 value `0xabcd` has type 'bytes'"),
        ("", "function exit(signature sig, bytes p) tapscript { require(hash160(p) == \"\"); require(older(10)); require(checkSig(sig, operator)); }", "hash160 value `0x` has type 'bytes'"),
    ] {
        let error = error(&format!(
            "contract Vault() {{ const bytes32 TAG = {hash}; const bytes20 ID = {digest}; {declaration} {body} }}"
        ));
        assert!(error.contains(message), "{declaration}{body}: {error}");
    }
}

#[test]
fn pubkey_constants_are_x_only_tapscript_keys() {
    let key = format!("0x{}", "ef".repeat(32));
    let keys = format!(
        "library Keys {{ const pubkey ORACLE = {key}; const pubkey WIDE = 0x02{}; }}",
        "ef".repeat(32)
    );
    let build = |members: &str| {
        let main = format!("import \"keys.ark\"; contract Vault(pubkey owner) {{ const pubkey LOCAL = Keys.ORACLE; function spend(signature sig) {{ require(checkSig(sig, owner)); }} {members} }}");
        project("main.ark", &[("main.ark", &main), ("keys.ark", &keys)])
    };
    let output = build(
        "function exit(signature sig) tapscript { require(older(blocks(10))); require(checkSig(sig, LOCAL)); }
         function settle(signature operatorSig, signature oracleSig, signature ownerSig) tapscript { require(checkMultisig([operator, Keys.ORACLE, owner], [operatorSig, oracleSig, ownerSig])); }",
    )
    .unwrap();
    assert_eq!(
        leaf_asm(&output, "exit", "exit"),
        format!("10 OP_CHECKSEQUENCEVERIFY OP_DROP {key} OP_CHECKSIG")
    );
    assert_eq!(
        leaf_asm(&output, "settle", "settle"),
        format!("<OPERATOR_KEY> OP_CHECKSIGVERIFY {key} OP_CHECKSIGVERIFY <owner> OP_CHECKSIG")
    );
    assert_eq!(witness_names(&output, "exit", "exit"), ["sig"]);
    assert_eq!(
        witness_names(&output, "settle", "settle"),
        ["operatorSig", "oracleSig", "ownerSig"]
    );
    assert_eq!(output.parameters.len(), 1);

    for (members, message) in [
        (
            "function exit(signature sig) tapscript { require(older(10)); require(checkSig(sig, Keys.WIDE)); }",
            "is 33 bytes; tapscript keys are 32-byte x-only public keys",
        ),
        (
            "function exit(signature sig) tapscript { require(older(10)); require(checkSig(sig, tweak(LOCAL, spend))); }",
            "`LOCAL` is not `operator` or a constructor pubkey",
        ),
        (
            "function exit(signature sig) tapscript { require(checkSig(sig, LOCAL)); }",
            "must include `operator`",
        ),
    ] {
        let error = build(members).expect_err(members).to_string();
        assert!(error.contains(message), "{members}: {error}");
    }
    // The error is at the require that uses the key.
    let main = "contract Vault(pubkey owner) {
  const pubkey WIDE = 0x02efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef;
  function exit(signature sig, signature other) tapscript { require(older(blocks(10))); require(checkMultisig([owner, WIDE], [sig, other])); }
}";
    let files = [("main.ark".to_string(), main.to_string())].into();
    let [error]: [_; 1] = arkade_compiler::check("main.ark", &files)
        .try_into()
        .unwrap();
    let span = error.span.unwrap();
    assert_eq!(
        &main[span.start..span.end],
        "checkMultisig([owner, WIDE], [sig, other])"
    );
}

#[test]
fn constant_literal_must_match_its_declared_type() {
    assert!(error(
        r#"
contract Vault(pubkey owner) {
    const bool FLAG = 3;
    function spend(int amount) { require(amount > 0); }
}
"#
    )
    .contains("constant 'FLAG' is not a valid 'bool' literal"));
}

#[test]
fn constant_expressions_match_literal_assembly() {
    for (ty, expression, literal) in [
        ("int", "Y / 2", "7"),
        ("int", "Y + 2 * 3", "20"),
        ("int", "(Y + 2) * 3", "48"),
        ("int", "Y - 20", "-6"),
        ("int", "-Y / 3", "-4"),
        ("int", "Y / -3", "-4"),
        ("int", "-(-Y)", "14"),
        ("int", "Vault.Y", "14"),
        ("int", "-9223372036854775808", "-9223372036854775808"),
        ("int", "9223372036854775807 + 1", "9223372036854775808"),
        ("int", "99999999999999999999999999999999999999999", "99999999999999999999999999999999999999999"),
        ("int", "-(-99999999999999999999999999999999999999999)", "99999999999999999999999999999999999999999"),
        ("int", "-0", "0"),
        ("bool", "99999999999999999999999999999999999999999 == 99999999999999999999999999999999999999999", "true"),
        ("bool", "!(Y < 10)", "true"),
        ("bool", "Y <= 14", "true"),
        ("bool", "9223372036854775808 > 9223372036854775807", "true"),
        ("bool", "Y > 14", "false"),
        ("bool", "Y >= 14", "true"),
        ("bool", "Y == 14", "true"),
        ("bool", "Y != 14", "false"),
        ("bool", "true == !false", "true"),
        ("bool", "false != true", "true"),
    ] {
        let source = |value: &str| {
            format!(
            "contract Vault() {{ const {ty} X = {value}; const int Y = 14; function spend({ty} value) {{ require(value == X); }} }}"
        )
        };
        let output = compile(&source(expression)).unwrap_or_else(|e| panic!("{expression}: {e}"));
        let expected = compile(&source(literal)).unwrap();
        assert_eq!(
            arkade_asm_tokens(&output, "spend"),
            arkade_asm_tokens(&expected, "spend"),
            "{expression}"
        );
        assert_eq!(arkade_inputs(&output, "spend"), ["value"]);
        assert!(!arkade_asm(&output, "spend").contains("<X>"));
    }
}

#[test]
fn constant_expressions_reject_runtime_values_type_errors_and_invalid_arithmetic() {
    for (ty, expression, message) in [
        ("int", "fee", "unknown constant 'fee'"),
        ("int", "MISSING + 1", "unknown constant 'MISSING'"),
        ("int", "tx.locktime", "constant expression"),
        ("int", "helper()", "constant expression"),
        ("int", "1 / 0", "division by zero"),
        ("int", "1 % 0", "modulo by zero"),
        (
            "int",
            "170141183460469231731687303715884105727 + 1",
            "overflow",
        ),
        (
            "int",
            "-170141183460469231731687303715884105728 - 1",
            "overflow",
        ),
        (
            "int",
            "170141183460469231731687303715884105727 * 2",
            "overflow",
        ),
        (
            "int",
            "-170141183460469231731687303715884105728 / -1",
            "overflow",
        ),
        (
            "int",
            "99999999999999999999999999999999999999999 + 0",
            "exceeds 128 bits",
        ),
        (
            "bool",
            "99999999999999999999999999999999999999999 > 0",
            "exceeds 128 bits",
        ),
        ("int", "true + 1", "expected an integer"),
        ("int", "-true", "expected an integer"),
        ("bool", "!1", "requires a bool"),
        ("bool", "true == 1", "same type"),
        ("bool", "true < false", "expected an integer"),
        ("bool", "1 + 1", "not a valid 'bool'"),
        ("int", "1 < 2", "not a valid 'int'"),
    ] {
        let source = format!("contract Vault(int fee) {{ const {ty} X = {expression}; static function helper() int {{ return 1; }} function spend() {{ require(true); }} }}");
        let error = error(&source);
        assert!(error.contains(message), "{expression}: {error}");
    }
    let length = error(&format!(
        "contract Vault() {{ const bytes32 H = 0x{}; const int K = H.length; function spend() {{ require(K > 0); }} }}",
        "ab".repeat(32)
    ));
    assert!(length.contains("unknown constant 'H.length'"), "{length}");
    for declarations in [
        "const int X = X;",
        "const int X = Vault.X;",
        "const int X = Y + 1; const int Y = X / 2;",
    ] {
        assert!(error(&format!(
            "contract Vault() {{ {declarations} function spend() {{ require(true); }} }}"
        ))
        .contains("cyclic constant reference"));
    }
}

#[test]
fn constant_expressions_resolve_in_multisig_and_timelocks() {
    let source = r#"contract Vault(pubkey first, pubkey second) {
        function spend(signature a, signature b) { require(checkMultisig([first, second], [a, b], QUORUM)); require(DELAY > 1); }
        function exit(signature a, signature b) tapscript { require(older(DELAY)); require(checkMultisig([first, second], [a, b])); }
        const int QUORUM = KEYS / 2;
        const int DELAY = QUORUM * 72;
        const int KEYS = 4;
    }"#;
    let output = compile(source).unwrap();
    let literal = compile(
        &source
            .replace(", QUORUM)", ", 2)")
            .replace("older(DELAY)", "older(144)")
            .replace("require(DELAY", "require(144"),
    )
    .unwrap();
    assert_eq!(
        arkade_asm_tokens(&output, "spend"),
        arkade_asm_tokens(&literal, "spend")
    );
    for name in ["spend", "exit"] {
        assert_eq!(
            leaf_asm(&output, name, name),
            leaf_asm(&literal, name, name)
        );
        assert_eq!(
            witness_names(&output, name, name),
            witness_names(&literal, name, name)
        );
    }
    assert!(group(&output, "exit").arkade.is_none());
    assert_eq!(witness_names(&output, "exit", "exit"), ["a", "b"]);
    assert_eq!(arkade_inputs(&output, "spend"), ["a", "b"]);
    assert!(leaf_asm(&output, "exit", "exit").contains("144 OP_CHECKSEQUENCEVERIFY"));
}

#[test]
fn constant_array_sizes_match_literal_types_and_assembly() {
    let source = r#"
struct State { int[N] limits; }
contract Vault(pubkey[Vault.N] keys) {
    const int N = BASE / 2;
    const int BASE = 4;
    static function check(int[N] values) { require(values[1] > 0); }
    private function copy(int[N] values) int[N] { return values; }
    function spend(signature[N] sigs, State state) {
        int[N] values = [1, 2];
        if (true) { int[N] nested = [3, 4]; check(nested); }
        for (i, value) in values { int[N] inner = [5, 6]; check(inner); require(value > 0); }
        int[N] copied = copy(values);
        check(copied);
        require(state.limits.length == N);
        require(checkSig(sigs[1], keys[1]));
    }
    function exit(signature sig) tapscript { require(older(10)); require(checkSig(sig, keys[1])); }
}"#;
    let output = compile(source).unwrap();
    let literal = compile(&source.replace("[N]", "[2]").replace("[Vault.N]", "[2]")).unwrap();
    assert_eq!(output.parameters[0].param_type.to_string(), "pubkey[2]");
    assert_eq!(
        arkade_asm_tokens(&output, "spend"),
        arkade_asm_tokens(&literal, "spend")
    );
    assert_eq!(arkade_inputs(&output, "spend"), ["sigs", "state"]);
    assert_eq!(
        leaf_asm(&output, "exit", "exit"),
        leaf_asm(&literal, "exit", "exit")
    );
    assert_eq!(witness_names(&output, "exit", "exit"), ["sig"]);
    assert!(group(&output, "exit").arkade.is_none());
    assert_eq!(
        serde_json::to_value(&output.structs).unwrap(),
        serde_json::to_value(&literal.structs).unwrap()
    );
}

#[test]
fn constant_array_sizes_must_be_positive_integers_in_every_declaration() {
    for declaration in [
        "",
        "const int N = 0;",
        "const int N = -1;",
        "const bool N = true;",
    ] {
        for source in [
            "contract Vault(int[N] values) { DECL function spend() { require(true); } }",
            "contract Vault() { DECL function spend(int[N] values) { require(true); } }",
            "contract Vault() { DECL function exit(signature[N] sigs) tapscript { require(older(10)); require(checkSig(sigs[0], operator)); } }",
            "contract Vault() { DECL function spend() { int[N] values = [1]; require(true); } }",
            "struct State { int[N] values; } contract Vault() { DECL function spend() { require(true); } }",
            "contract Vault() { DECL static function helper() int[N] { return [1]; } function spend() { require(true); } }",
        ] {
            let error = error(&source.replace("DECL", declaration));
            assert!(error.contains("array size 'N' must be a positive integer"), "{declaration}: {error}");
        }
    }
}

#[test]
fn constant_names_must_be_unique_and_not_collide() {
    assert!(error(
        r#"
contract Vault(pubkey owner) {
    const int A = 1;
    const int A = 2;
    function spend(int amount) { require(amount > A); }
}
"#
    )
    .contains("duplicate constant 'A'"));
    assert!(error(
        r#"
contract Vault(pubkey owner, int fee) {
    const int fee = 1;
    function spend(int amount) { require(amount > fee); }
}
"#
    )
    .contains("constant 'fee' collides with constructor parameter 'fee'"));
    assert!(error(
        r#"
contract Vault(pubkey owner) {
    const int spend = 1;
    function spend(int amount) { require(amount > 0); }
}
"#
    )
    .contains("constant 'spend' collides with function 'spend'"));
}

#[test]
fn every_constant_error_of_a_file_is_reported_once_beside_its_other_errors() {
    let source = r#"abstract contract Base(int limit) {
    function f() { require(tx.locktime < limit); }
}"#;
    let main = r#"import "base.ark";
contract Vault(int fee) is Base(QUOTIENT) {
    const int A = QUOTIENT + 1;
    const int QUOTIENT = 1 / 0;
    const int fee = 1;
    const int A = 2;
    const bytes32 HASH = 0xab;
    const signature SIG = 0x00;
    const bytes COPY = SIG;
    const int true = 1;
    const signature f2 = 0x00;
    function f2(int n) { require(n > 1); }
    const int spend = LOOP;
    const int LOOP = spend;
    function spend() {
        for (i) in 0..QUOTIENT { require(i < 4); }
        for (QUOTIENT) { require(fee > 0); }
        require(missing > 0);
    }
}"#;
    let files = [("main.ark", main), ("base.ark", source)];
    let files = files.map(|(path, source)| (path.to_string(), source.to_string()));
    let errors: Vec<_> = arkade_compiler::check("main.ark", &files.into())
        .into_iter()
        .map(|error| {
            let span = error.span.unwrap();
            (error.message, main[span.start..span.end].to_string())
        })
        .collect();
    let errors: Vec<_> = (errors.iter())
        .map(|(message, at)| (message.as_str(), at.as_str()))
        .collect();
    assert_eq!(
        errors,
        [
            (
                "constant 'fee' collides with constructor parameter 'fee'",
                "fee"
            ),
            ("duplicate constant 'A'", "A"),
            (
                "constant 'SIG' must be int, bool, bytes, bytes20, bytes32 or pubkey",
                "SIG"
            ),
            ("constant name 'true' is reserved", "true"),
            ("constant 'f2' collides with function 'f2'", "f2"),
            (
                "constant 'f2' must be int, bool, bytes, bytes20, bytes32 or pubkey",
                "f2",
            ),
            ("constant 'spend' collides with function 'spend'", "spend"),
            (
                "constant 'QUOTIENT': division by zero in constant expression",
                "QUOTIENT"
            ),
            ("constant 'HASH' is not a valid 'bytes32' literal", "HASH"),
            ("constant 'LOOP': cyclic constant reference 'spend'", "LOOP"),
            ("binding 'missing' is undefined", "missing"),
        ]
    );
}

#[test]
fn bindings_may_not_shadow_a_constant() {
    assert!(error(
        r#"
contract Vault(pubkey owner) {
    const int A = 1;
    function spend(int A) { require(A > 0); }
}
"#
    )
    .contains("parameter 'A' in function 'spend' shadows constant 'A'"));
    assert!(error(
        r#"
contract Vault(pubkey owner) {
    const int A = 1;
    function spend(int amount) { let A = 2; require(amount > A); }
}
"#
    )
    .contains("binding 'A' in function 'spend' shadows an in-scope binding"));
    assert!(error(
        r#"
contract Vault(pubkey owner) {
    const int A = 1;
    function spend(signature sig) {
        require(checkSig(sig, owner));
    }
    function exit(signature A) tapscript {
        require(older(10));
        require(checkSig(A, owner));
    }
}
"#
    )
    .contains("input 'A' in tapscript 'exit' shadows constant 'A'"));
}

#[test]
fn constants_cannot_be_assigned() {
    assert!(error(
        r#"
contract Vault(pubkey owner) {
    const int A = 1;
    function spend(int amount) { A = 2; require(amount > 0); }
}
"#
    )
    .contains("cannot assign to constant 'A' in function 'spend'"));
}

#[test]
fn const_identifier_prefix_is_still_a_name() {
    let output = compile(
        r#"
contract Vault(pubkey owner) {
    function spend(signature sig, int constant) {
        require(checkSig(sig, owner));
        require(constant > 0);
    }
}
"#,
    )
    .expect("constant identifier");
    assert_eq!(arkade_inputs(&output, "spend"), ["sig", "constant"]);
}

#[test]
fn negative_constants_preserve_array_index_signs() {
    for index in ["-NEG", "NEG", "--NEG"] {
        let source = format!("contract Vault(int[2] values) {{ const int NEG = 1 - 2; function spend() {{ require(values[{index}] > 0); }} }}");
        if index == "-NEG" {
            compile(&source).expect("negating a negative constant is a positive index");
        } else {
            assert!(error(&source).contains("out of range"));
        }
    }
}

#[test]
fn long_constant_expressions_fold_and_errors_name_one_constant() {
    let sum = ["1"; 200].join(" + ");
    let source = format!(
        "contract Vault() {{ const int X = {sum}; function spend(int v) {{ require(v > X); }} }}"
    );
    let output = compile(&source).expect("long constant expression");
    assert!(arkade_asm_tokens(&output, "spend").contains(&"200".to_string()));

    let error = error(
        "contract Vault() { const int A = B; const int B = 1 / 0; function spend() { require(true); } }",
    );
    assert_eq!(error.matches("constant '").count(), 1, "{error}");
    assert!(error.contains("constant 'B': division by zero"), "{error}");
}

#[test]
fn bytes_constants_fold_through_references_and_equality() {
    let source = |tag: &str, same: &str| {
        format!("contract Vault() {{ const bytes TAG = 0xDEADbeef; const bytes ALIAS = TAG; const bool SAME = TAG == 0xdeadBEEF; function spend(bytes v) {{ require(v == {tag}); require({same}); }} }}")
    };
    let output = compile(&source("ALIAS", "SAME")).expect("bytes constants");
    let literal = compile(&source("0xDEADbeef", "true")).expect("literal");
    assert_eq!(
        arkade_asm_tokens(&output, "spend"),
        arkade_asm_tokens(&literal, "spend")
    );

    for (declaration, message) in [
        ("const int N = TAG + 1;", "expected an integer"),
        ("const bytes B = 1;", "not a valid 'bytes' literal"),
        ("const bool E = TAG == 1;", "same type"),
    ] {
        let error = error(&format!(
            "contract Vault() {{ const bytes TAG = 0xdead; {declaration} function spend() {{ require(true); }} }}"
        ));
        assert!(error.contains(message), "{declaration}: {error}");
    }
}

#[test]
fn logical_constants_short_circuit_and_validate_skipped_operands() {
    for (expression, expected) in [
        ("true || false && false", "true"),
        ("(true || false) && false", "false"),
        ("!(true && false) && 2 > 1", "true"),
        ("false && 1 / 0 > 0", "false"),
        ("true || 1 / 0 > 0", "true"),
        ("FORWARD && !false", "true"),
        ("false || -9223372036854775808 < 0", "true"),
    ] {
        let output = compile(&format!("contract C() {{ const bool VALUE = {expression}; const bool FORWARD = true; function spend() {{ require(VALUE == {expected}); }} }}")).unwrap_or_else(|error| panic!("{expression}: {error}"));
        let literal = compile(&format!(
            "contract C() {{ function spend() {{ require({expected} == {expected}); }} }}"
        ))
        .unwrap();
        assert_eq!(
            arkade_asm_tokens(&output, "spend"),
            arkade_asm_tokens(&literal, "spend")
        );
    }
    for expression in [
        "false && 1",
        "true || 0x",
        "false && missing",
        "true || helper()",
        "false && VALUE",
        "true || (true + 1 > 0)",
    ] {
        compile(&format!("contract C() {{ const bool VALUE = {expression}; static function helper() bool {{ return true; }} function spend() {{ require(true); }} }}")).expect_err("invalid skipped constant operand");
    }
}

#[test]
fn shifts_fold_in_constants_like_the_vm() {
    let source = "contract C() {
        const int X = 1 << 8;
        const int Y = -9 >> 1;
        function spend(int n) { require(n == X); require(n != Y); }
    }";
    let output = arkade_compiler::compile(source).expect("constant shifts fold");
    let asm = common::arkade_asm(&output, "spend");
    assert!(asm.contains("256") && asm.contains("-5"), "{asm}");
    let fold = |expr: &str| {
        arkade_compiler::compile(&format!(
            "contract C() {{ const int Z = {expr}; function spend(int n) {{ require(n == Z); }} }}"
        ))
        .map(|output| common::arkade_asm(&output, "spend"))
        .map_err(|error| error.to_string())
    };
    assert_eq!(fold("0 << 63"), fold("0"));
    assert_eq!(fold("0 << 2147483647"), fold("0"));
    assert_eq!(fold("-8 >> 2147483647"), fold("-1"));
    assert_eq!(fold("-1 << 63"), fold("-9223372036854775808"));
    assert_eq!(fold("1 << 63"), fold("9223372036854775808"));
    assert_eq!(
        fold("-1 << 127"),
        fold("-170141183460469231731687303715884105728")
    );
    for (expr, message) in [
        ("1 << -1", "negative shift count"),
        ("1 << 127", "integer overflow"),
        ("3 << 126", "integer overflow"),
        ("0 << 2147483648", "shift count exceeds"),
        ("-8 >> 2147483648", "shift count exceeds"),
    ] {
        let error = fold(expr).expect_err(expr);
        assert!(error.contains(message), "{expr}: {error}");
    }
}

#[test]
fn remainder_folds_with_the_sign_of_the_dividend() {
    let fold = |expr: &str| {
        let output = arkade_compiler::compile(&format!(
            "contract C() {{ const int Z = {expr}; function spend(int n) {{ require(n == Z); }} }}"
        ))
        .expect(expr);
        common::arkade_asm(&output, "spend")
    };
    assert_eq!(fold("7 % 3"), fold("1"));
    assert_eq!(fold("-7 % 2"), fold("-1"));
    assert_eq!(fold("7 % -2"), fold("1"));
    assert_eq!(fold("-9223372036854775808 % -1"), fold("0"));
    assert_eq!(
        fold("-170141183460469231731687303715884105728 % -1"),
        fold("0")
    );
}

#[test]
fn a_constant_read_with_an_index_or_a_field_is_not_a_binding() {
    for (access, name) in [("ONE[j]", "ONE"), ("ONE.x", "ONE"), ("A.ys[1]", "A")] {
        let found = error(&format!(
            "contract C(pubkey owner) {{ const int ONE = 1; const bytes A = 0x0102; function spend(signature sig) {{ for (j) in 0..3 {{ require({access} != j); }} require(checkSig(sig, owner)); require(1 << true > 0); }} }}"
        ));
        assert!(
            found.contains(&format!("binding '{name}' is undefined")),
            "{access}: {found}"
        );
        assert!(
            found.contains("shift '<<' operand has type 'bool'"),
            "{access}: {found}"
        );
    }
}

#[test]
fn an_invalid_constant_is_reported_before_its_use() {
    let found = error(
        "contract C(pubkey owner) { const bool W = 0; batchable function renew(signature s) { requireRenewal(W); require(checkSig(s, owner)); } }",
    );
    assert!(
        found.contains("constant 'W' is not a valid 'bool' literal"),
        "{found}"
    );
}
