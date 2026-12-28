use crate::common::{
    arkade_asm, arkade_asm_tokens, arkade_inputs, compile_unoptimized, group, project,
    witness_names,
};
use arkade_compiler::{compile, diagnostics};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

#[test]
fn arkade_script_opcodes_report_their_context_in_tapscript() {
    for (expression, name) in [
        ("this . expiry > 0", "this.expiry"),
        ("after(this.expiry)", "this.expiry"),
        ("checkTime(0)", "checkTime(...)"),
        ("!checkTime(0)", "checkTime(...)"),
        ("this.tunnel(0)", "this.tunnel(...)"),
        ("this.tunnel()", "this.tunnel(...)"),
        ("this.tunnel(0) == true", "this.tunnel(...)"),
        ("requireRenewal()", "requireRenewal(...)"),
        ("substr(0x00, 0, 1) == 0x00", "substr(...)"),
        ("within(1, 0, 2)", "within(...)"),
        (
            "checkSigFromStack(0x00, operator, 0x00)",
            "checkSigFromStack(...)",
        ),
        (
            "checkSigFromStackVerify(0x00, operator, 0x00)",
            "checkSigFromStackVerify(...)",
        ),
        (
            "tx.proof.field(\"type\") == \"register\"",
            "tx.proof.field(...)",
        ),
        ("tx.proof.has(\"type\")", "tx.proof.has(...)"),
        ("!tx.proof.has(\"type\")", "tx.proof.has(...)"),
        ("tx.proof.present", "tx.proof.present"),
        ("!tx . proof . present", "tx.proof.present"),
        ("tx.proof.type == \"register\"", "tx.proof.type"),
        ("sha256(0x00) == tx.proof.type", "tx.proof.type"),
        ("checkSig(sig, tx.proof.type)", "tx.proof.type"),
        ("tx.proof.hasOnchainOutputs", "tx.proof.hasOnchainOutputs"),
        ("tx.proof.expireAt > 0", "tx.proof.expireAt"),
        ("after(tx.proof.validAt)", "tx.proof.validAt"),
        ("tx.proof.REGISTER == \"register\"", "tx.proof.REGISTER"),
        ("sha256(0x00) == tx.proof.REGISTER", "tx.proof.REGISTER"),
        ("tx.proof.DELETE == \"delete\"", "tx.proof.DELETE"),
        (
            "tx.proof.GET_PENDING_TX == \"get-pending-tx\"",
            "tx.proof.GET_PENDING_TX",
        ),
        (
            "tx.proof.ESTIMATE_INTENT_FEE == \"estimate-intent-fee\"",
            "tx.proof.ESTIMATE_INTENT_FEE",
        ),
        (
            "tx.proof.GET_INTENT == \"get-intent\"",
            "tx.proof.GET_INTENT",
        ),
        ("tx.proof.GET_DATA == \"get-data\"", "tx.proof.GET_DATA"),
    ] {
        let source = format!(
            "contract C() {{ function spend(signature sig) tapscript {{ require({expression}); }} }}"
        );
        let error = compile(&source).unwrap_err().to_string();
        assert!(
            error.contains(&format!(
                "`{name}` is only available in Arkade Script functions"
            )),
            "{expression}: {error}"
        );
    }
    for (expression, place) in [
        (
            "sha256(0x00)",
            "`sha256` only as `require(sha256(preimage) == hash)`",
        ),
        (
            "sha256(0x00) != 0x00",
            "`sha256` only as `require(sha256(preimage) == hash)`",
        ),
        (
            "0x00 == hash160(0x00)",
            "`hash160` only as `require(hash160(preimage) == hash)`",
        ),
        (
            "older(1) == true",
            "`older` only as `require(older(sequence))`",
        ),
        (
            "older(1 + after(1))",
            "`after` only as `require(after(locktime))`",
        ),
        (
            "older(blocks(1) + 1)",
            "`blocks` only as `older(blocks(count))` or `after(blocks(count))`",
        ),
        (
            "after(seconds(seconds(1)))",
            "`seconds` only as `older(seconds(count))` or `after(seconds(count))`",
        ),
        (
            "sha256(tweak(operator, spend)) == 0x00",
            "`tweak` only as a key inside checkSig or checkMultisig",
        ),
    ] {
        let source =
            format!("contract C() {{ function spend() tapscript {{ require({expression}); }} }}");
        let error = compile(&source).unwrap_err().to_string();
        assert!(
            error.contains(&format!("a tapscript function can use {place}")),
            "{expression}: {error}"
        );
    }
}

#[test]
fn tapscript_opcodes_report_their_context_in_arkade_script_functions() {
    for (expression, name, hint) in [
        (
            "older(1)",
            "older",
            "Arkade Script functions use `checkTime(timestamp)`",
        ),
        (
            "after(t)",
            "after",
            "Arkade Script functions use `checkTime(timestamp)`",
        ),
        ("blocks(1) > 0", "blocks", "inside older(...) or after(...)"),
        (
            "seconds(t) > 0",
            "seconds",
            "inside older(...) or after(...)",
        ),
        (
            "checkSig(s, tweak(operator, spend))",
            "tweak",
            "as a key inside checkSig or checkMultisig",
        ),
    ] {
        let source = format!(
            "contract C(int t) {{ function spend(signature s) {{ require({expression}); }} }}"
        );
        let error = compile(&source).unwrap_err().to_string();
        assert!(
            error.contains(&format!(
                "`{name}(...)` is only available in tapscript functions"
            )) && error.contains(hint),
            "{expression}: {error}"
        );
    }
    for (expression, signature) in [
        ("older()", "older(sequence)"),
        ("after(1, 2)", "after(locktime)"),
        ("blocks(1, 2) > 0", "blocks(count)"),
        ("tweak(operator) == 0x00", "tweak(base, name)"),
    ] {
        let source = format!("contract C() {{ function spend() {{ require({expression}); }} }}");
        let error = compile(&source).unwrap_err().to_string();
        assert!(
            error.contains(&format!("expected {signature}")),
            "{expression}: {error}"
        );
    }
}

#[test]
fn tunnel_indexes_require_integer_helper_returns() {
    let output = compile(
        "contract C() { private function index() int { return 0; } function spend() { require(this.tunnel(index())); } }",
    )
    .unwrap();
    assert!(arkade_asm(&output, "spend").contains("OP_TUNNEL"));
    for (helper, message) in [
        (
            "private function index() { require(true); }",
            "function 'index' does not return a value",
        ),
        (
            "private function index() bool { return true; }",
            "tunnel output index must be int, got",
        ),
    ] {
        let source = format!(
            "contract C() {{ {helper} function spend() {{ require(this.tunnel(index())); }} }}"
        );
        let error = compile(&source).unwrap_err().to_string();
        assert!(error.contains(message), "{error}");
    }
}

#[test]
fn expiry_is_an_integer_in_arkade_script_functions_only() {
    let output = compile(
        r#"
        contract Expiry(int margin) {
            function spend(int deadline) {
                int expiry = this . expiry;
                require(expiry - margin >= deadline);
            }
        }
    "#,
    )
    .unwrap();
    assert!(arkade_asm(&output, "spend").contains("OP_PUSHEXPIRY"));
    assert_eq!(arkade_inputs(&output, "spend"), ["deadline"]);
    let spend = group(&output, "spend");
    assert_eq!(spend.leaves.len(), 1);
    assert_eq!(spend.leaves[0].asm, ["<OPERATOR_KEY:spend>", "OP_CHECKSIG"]);
    assert_eq!(
        witness_names(&output, "spend", &spend.leaves[0].name),
        ["operatorSig"]
    );
    for source in [
        "contract Bad() { function spend() { bool expiry = this.expiry; } }",
        "contract Bad() { function spend() { require(this.expiryExtra > 0); } }",
        "contract Bad() { function spend() tapscript { require(this.expiry); } }",
    ] {
        assert!(compile(source).is_err(), "{source}");
    }
}

#[test]
fn proof_fields_assert_presence_and_has_keeps_the_flag() {
    let output = compile(
        r#"
        contract Proof() {
            private function kind() bytes { return tx.proof.field("type"); }
            function spend() {
                require(kind() == "register");
                int expiry = bytes2int(tx . proof . field("expire_at"));
                require(expiry >= 0);
                bool present = tx.proof.has("cosigners.0");
                require(present);
                require(!tx.proof.has("missing"));
                require(size(tx.proof.field("items.0")) >= 0);
            }
        }
    "#,
    )
    .unwrap();
    let asm = arkade_asm(&output, "spend");
    assert!(
        asm.contains("0x74797065 OP_INSPECTINTENTMESSAGE OP_VERIFY"),
        "{asm}"
    );
    assert!(
        asm.contains("0x6578706972655f6174 OP_INSPECTINTENTMESSAGE OP_VERIFY OP_BIN2NUM"),
        "{asm}"
    );
    assert!(
        asm.contains("0x6d697373696e67 OP_INSPECTINTENTMESSAGE OP_NOT OP_VERIFY OP_DROP"),
        "{asm}"
    );
    assert!(arkade_inputs(&output, "spend").is_empty());
    assert!(!group(&output, "spend").leaves[0]
        .asm
        .iter()
        .any(|op| op == "OP_INSPECTINTENTMESSAGE"));
}

#[test]
fn proof_paths_match_the_emulator_restrictions() {
    for path in ["type", "_key.a1", "items.0", "items.1048575", "0"] {
        let source =
            format!("contract C() {{ function spend() {{ require(tx.proof.has(\"{path}\")); }} }}");
        compile(&source).unwrap();
    }
    for path in [
        "",
        ".type",
        "type.",
        "a..b",
        "Type",
        "items.00",
        "items.01",
        "items.1048576",
        "items.18446744073709551616",
        "a.*",
        "a.#",
        "a|b",
        "a-b",
        "a.+1",
        "é",
    ] {
        let source =
            format!("contract C() {{ function spend() {{ require(tx.proof.has(\"{path}\")); }} }}");
        assert!(compile(&source).is_err(), "{path}");
    }
    let long_path = "a".repeat(521);
    assert!(compile(&format!(
        "contract C() {{ function spend() {{ require(tx.proof.has(\"{long_path}\")); }} }}"
    ))
    .is_err());
    let escaped =
        compile(r#"contract C() { function spend() { require(tx.proof.has("typ\u0065")); } }"#)
            .unwrap();
    assert!(arkade_asm(&escaped, "spend").contains("0x74797065 OP_INSPECTINTENTMESSAGE OP_NIP"));
}

#[test]
fn intent_is_not_a_tx_member() {
    let error = compile(r#"contract C() { function spend() { require(tx.intent.has("type")); } }"#)
        .unwrap_err()
        .to_string();
    assert!(error.contains("unknown member 'intent' of 'tx'"), "{error}");
}

#[test]
fn proof_paths_can_be_runtime_bytes() {
    let output = compile(
        "contract C(bytes path) { function spend(bytes key) { require(tx.proof.has(path)); require(tx.proof.field(key) == path); } }",
    )
    .expect("runtime paths compile");
    let asm = arkade_asm(&output, "spend");
    assert!(asm.contains("OP_INSPECTINTENTMESSAGE OP_NIP"), "{asm}");
    assert!(asm.contains("OP_INSPECTINTENTMESSAGE OP_VERIFY"), "{asm}");
    assert!(!asm.contains("0x"), "paths come from the stack: {asm}");

    let output = compile(
        "contract C() { function spend(bytes i) { require(tx.proof.has(\"cosigners.\" + i)); } }",
    )
    .expect("a quoted prefix starts a runtime path");
    let asm = arkade_asm(&output, "spend");
    assert!(
        asm.contains("0x636f7369676e6572732e OP_SWAP OP_CAT OP_INSPECTINTENTMESSAGE OP_NIP"),
        "{asm}"
    );

    let error = compile("contract C() { function spend(int n) { require(tx.proof.has(n)); } }")
        .expect_err("a path is bytes")
        .to_string();
    assert!(
        error.contains("tx.proof operand has type 'int', expected 'bytes'"),
        "{error}"
    );
}

#[test]
fn proof_accessors_validate_arity_types_and_context() {
    for body in [
        "require(tx.proof.has());",
        "require(tx.proof.has({ txid: \"type\", gidx: \"other\" }));",
        "require(tx.proof.has(1));",
        "int value = tx.proof.field(\"expire_at\");",
        "bytes value = tx.proof.has(\"type\");",
    ] {
        let source = format!("contract C(bytes path) {{ function spend() {{ {body} }} }}");
        assert!(compile(&source).is_err(), "{source}");
    }
    for call in ["tx.proof.field(\"type\")", "tx.proof.has(\"type\")"] {
        assert!(compile(&format!(
            "contract C() {{ function spend() tapscript {{ require({call}); }} }}"
        ))
        .is_err());
    }
}

#[test]
fn named_proof_members_and_constants_match_their_long_forms() {
    let scripts = |body: &str| {
        let source = format!("contract Proof() {{ function spend() {{ {body} }} }}");
        [compile(&source), compile_unoptimized(&source)].map(|output| {
            let output = output.unwrap_or_else(|e| panic!("{body}: {e}"));
            arkade_asm_tokens(&output, "spend")
        })
    };

    for (named, long) in [
        (
            "require(tx.proof.present);",
            r#"require(tx.proof.has("type"));"#,
        ),
        (
            "require(tx.proof.type == \"register\");",
            r#"require(tx.proof.field("type") == "register");"#,
        ),
        (
            "require(tx.proof.type.length > 0);",
            r#"require(tx.proof.field("type").length > 0);"#,
        ),
        (
            "require(!tx.proof.hasOnchainOutputs);",
            r#"require(!tx.proof.has("onchain_output_indexes.0"));"#,
        ),
        (
            "require(tx.proof.expireAt > 0);",
            r#"require(bytes2int(tx.proof.field("expire_at")) > 0);"#,
        ),
        (
            "require(tx . proof . validAt <= tx . proof . expireAt);",
            r#"require(bytes2int(tx.proof.field("valid_at")) <= bytes2int(tx.proof.field("expire_at")));"#,
        ),
        (
            "require(tx.proof.type == tx.proof.REGISTER);",
            r#"require(tx.proof.field("type") == "register");"#,
        ),
        (
            "require(tx.proof.type != tx.proof.DELETE);",
            r#"require(tx.proof.field("type") != "delete");"#,
        ),
        (
            "require(tx.proof.type == tx.proof.GET_PENDING_TX);",
            r#"require(tx.proof.field("type") == "get-pending-tx");"#,
        ),
        (
            "require(tx.proof.type == tx.proof.ESTIMATE_INTENT_FEE);",
            r#"require(tx.proof.field("type") == "estimate-intent-fee");"#,
        ),
        (
            "require(tx.proof.type == tx.proof.GET_INTENT);",
            r#"require(tx.proof.field("type") == "get-intent");"#,
        ),
        (
            "require(tx.proof.type == tx.proof.GET_DATA);",
            r#"require(tx.proof.field("type") == "get-data");"#,
        ),
        (
            "require(tx.proof.REGISTER.length == 8);",
            r#"require("register".length == 8);"#,
        ),
    ] {
        assert_eq!(scripts(named), scripts(long), "{named} vs {long}");
    }

    // `expireAt` and `validAt` keep `bytes2int`'s `OP_BIN2NUM`.
    let times = scripts("require(tx.proof.expireAt >= tx.proof.validAt);");
    assert_eq!(
        times[0].iter().filter(|op| *op == "OP_BIN2NUM").count(),
        2,
        "{:?}",
        times[0]
    );

    // Constants parse as byte literals, so they work in `const` declarations and comparisons.
    let with_consts = compile(
        r#"
        contract Proof() {
            const bytes REG = tx.proof.REGISTER;
            const bytes DEL = tx.proof.DELETE;
            const bytes PENDING = tx.proof.GET_PENDING_TX;
            const bytes FEE = tx.proof.ESTIMATE_INTENT_FEE;
            const bytes INTENT = tx.proof.GET_INTENT;
            const bytes DATA = tx.proof.GET_DATA;
            function spend() {
                require(tx.proof.type == REG);
                require(DEL != PENDING && FEE != INTENT && DATA != REG);
            }
        }
    "#,
    )
    .unwrap();
    let with_literals = compile(
        r#"
        contract Proof() {
            const bytes REG = "register";
            const bytes DEL = "delete";
            const bytes PENDING = "get-pending-tx";
            const bytes FEE = "estimate-intent-fee";
            const bytes INTENT = "get-intent";
            const bytes DATA = "get-data";
            function spend() {
                require(tx.proof.field("type") == REG);
                require(DEL != PENDING && FEE != INTENT && DATA != REG);
            }
        }
    "#,
    )
    .unwrap();
    assert_eq!(
        arkade_asm_tokens(&with_consts, "spend"),
        arkade_asm_tokens(&with_literals, "spend")
    );

    // Runtime proof members cannot initialize `const` declarations.
    for decl in [
        "const int X = tx.proof.expireAt;",
        "const bool P = tx.proof.present;",
    ] {
        let source = format!("contract C() {{ {decl} function spend() {{ require(true); }} }}");
        let error = compile(&source).unwrap_err().to_string();
        assert!(error.contains("constant"), "{decl}: {error}");
    }

    // Unknown `tx.proof` members fail at compile time.
    for member in ["onchain_output_index", "register", "foo"] {
        let source =
            format!("contract C() {{ function spend() {{ require(tx.proof.{member}); }} }}");
        let error = compile(&source).unwrap_err().to_string();
        assert!(
            error.contains(&format!("unknown member '{member}' of 'tx.proof'")),
            "{member}: {error}"
        );
    }

    // Calling a named property or constant as a method fails cleanly.
    for call in [
        "tx.proof.present()",
        "tx.proof.type()",
        "tx.proof.hasOnchainOutputs()",
        "tx.proof.expireAt()",
        "tx.proof.validAt()",
        "tx.proof.REGISTER()",
    ] {
        let source = format!("contract C() {{ function spend() {{ require({call}); }} }}");
        let error = compile(&source).unwrap_err().to_string();
        assert!(
            error.contains(&format!("'{call}' is not a value on its own")),
            "{call}: {error}"
        );
    }
}

#[test]
fn tunnel_defaults_and_constant_policies() {
    let output = compile(
        r#"
        contract Continuation() {
            const bool PRESERVE = 1 == 1;
            function spend() {
                require(this.tunnel(0));
                bool continued = this . tunnel(1, {
                    assets: false,
                    script: PRESERVE,
                    value: !false
                }, []);
                require(continued);
            }
        }
    "#,
    )
    .unwrap();
    let asm = arkade_asm(&output, "spend");
    assert!(asm.contains("OP_0 OP_7 OP_0 OP_TUNNEL OP_VERIFY"), "{asm}");
    assert!(asm.contains("OP_1 OP_3 OP_0 OP_TUNNEL"), "{asm}");
    assert!(arkade_inputs(&output, "spend").is_empty());
    assert!(!group(&output, "spend").leaves[0]
        .asm
        .iter()
        .any(|op| op == "OP_TUNNEL"));
}

#[test]
fn tunnel_exceptions_accept_bound_native_and_helper_asset_ids() {
    let output = compile(
        r#"
        contract Continuation() {
            private function identity(AssetId id) AssetId { return id; }
            function spend(int outputIndex, AssetId feeAsset) {
                require(this.tunnel(outputIndex, {
                    script: true, value: true, assets: true
                }, [feeAsset, identity(feeAsset), tx.inputs[0].assets[0].assetId]));
                require(outputIndex >= 0);
            }
        }
    "#,
    )
    .unwrap();
    let asm = arkade_asm(&output, "spend");
    assert!(asm.contains("OP_SWAP OP_SIZE 32 OP_EQUALVERIFY"), "{asm}");
    assert!(
        asm.contains("OP_7 OP_2OVER OP_SWAP OP_2ROT OP_SWAP OP_0 OP_0 OP_INSPECTINASSETAT OP_DROP OP_3 OP_TUNNEL"),
        "{asm}"
    );
    assert_eq!(arkade_inputs(&output, "spend"), ["outputIndex", "feeAsset"]);
    assert!(!asm.contains("$call"), "{asm}");
}

#[test]
fn tunnel_validates_policy_shape_types_and_exceptions() {
    for call in [
        "this.tunnel()",
        "this.tunnel(true)",
        "this.tunnel(0, {value: true, assets: true})",
        "this.tunnel(0, {script: true, value: true, assets: true, other: true})",
        "this.tunnel(0, {script: true, value: true, assets: true, value: false})",
        "this.tunnel(0, {script: false, value: false, assets: false})",
        "this.tunnel(0, {script: 1, value: true, assets: true})",
        "this.tunnel(0, {script: runtime, value: true, assets: true})",
        "this.tunnel(0, {script: true, value: true, assets: false}, [assetId])",
        "this.tunnel(0, {script: true, value: true, assets: true}, [1])",
        "this.tunnel(0, {script: true, value: true, assets: true}, [unknown])",
    ] {
        let source = format!("contract Bad(AssetId assetId, bool runtime) {{ function spend() {{ require({call}); }} }}");
        assert!(compile(&source).is_err(), "{source}");
    }
    assert!(
        compile("contract Bad() { function spend() tapscript { require(this.tunnel(0)); } }")
            .is_err()
    );
}

/// The requirements `requireRenewal(...);` stands for, for its window and for the policy and
/// exceptions it gives its tunnel.
fn renewal(window: &str, tunnel: &str) -> String {
    format!(
        r#"require(checkTime(this.expiry - {window}));
        require(tx.proof.field("type") == "register");
        require(tx.proof.field("onchain_output_indexes") == "[]");
        require(this.tunnel(this.activeInputIndex - 1{tunnel}));"#
    )
}

const RENEWAL_POLICY: &str = "{ script: true, value: false, assets: true }";

#[test]
fn renew_compiles_as_its_four_requirements() {
    let scripts = |body: &str| {
        let source = format!(
            "contract Vault(int window, int maxFee, AssetId feeAsset) {{ private function twice(int x) int {{ return x * 2; }} function renew() {{ require(twice(maxFee) >= 0); {body} }} }}"
        );
        [compile(&source), compile_unoptimized(&source)].map(|output| {
            let output = output.unwrap_or_else(|e| panic!("{body}: {e}"));
            let lints = output.warnings.iter().map(|warning| {
                let (lint, _) = warning.split_once(']').expect("a lint id");
                lint.to_string()
            });
            (
                arkade_asm_tokens(&output, "renew"),
                lints.collect::<Vec<_>>(),
            )
        })
    };
    let fee = "require(tx.outputs[this.activeInputIndex - 1].value + maxFee >= tx.input.current.value, \"fee\");";
    for (arguments, window, tunnel) in [
        (String::new(), "86400", String::new()),
        ("window".to_string(), "window", String::new()),
        (
            "window * 2 + 1,".to_string(),
            "(window * 2 + 1)",
            String::new(),
        ),
        ("twice(window)".to_string(), "twice(window)", String::new()),
        (
            RENEWAL_POLICY.to_string(),
            "86400",
            format!(", {RENEWAL_POLICY}"),
        ),
        (
            format!("{RENEWAL_POLICY}, [feeAsset]"),
            "86400",
            format!(", {RENEWAL_POLICY}, [feeAsset]"),
        ),
        (
            format!("window, {RENEWAL_POLICY}"),
            "window",
            format!(", {RENEWAL_POLICY}"),
        ),
        (
            format!("window, {RENEWAL_POLICY}, [feeAsset, tx.inputs[0].assets[0].assetId],"),
            "window",
            format!(", {RENEWAL_POLICY}, [feeAsset, tx.inputs[0].assets[0].assetId]"),
        ),
        (
            "1, { script: true, value: true, assets: true }, []".to_string(),
            "1",
            String::new(),
        ),
    ] {
        let call = format!("requireRenewal ( {arguments} ) ;");
        let written = renewal(window, &tunnel);
        for (before, after) in [
            ("", String::new()),
            ("", fee.to_string()),
            (
                "if (maxFee > 0) {",
                format!("}} else {{ require(maxFee == 0); }} {fee}"),
            ),
            ("for (i) in 0..2 { require(maxFee > i);", "}".to_string()),
        ] {
            assert_eq!(
                scripts(&format!("{before} {call} {after}")),
                scripts(&format!("{before} {written} {after}")),
                "requireRenewal({arguments}) between `{before}` and `{after}`"
            );
        }
    }
}

#[test]
fn renew_defaults_to_a_day_and_keeps_its_checks_out_of_the_leaf() {
    let output = compile("contract Vault() { function renew() { requireRenewal(); } }").unwrap();
    assert_eq!(
        arkade_asm_tokens(&output, "renew"),
        [
            "OP_PUSHEXPIRY",
            "86400",
            "OP_SUB",
            "OP_CHECKTIME",
            "OP_VERIFY",
            "0x74797065",
            "OP_INSPECTINTENTMESSAGE",
            "OP_VERIFY",
            "0x7265676973746572",
            "OP_EQUALVERIFY",
            "0x6f6e636861696e5f6f75747075745f696e6465786573",
            "OP_INSPECTINTENTMESSAGE",
            "OP_VERIFY",
            "0x5b5d",
            "OP_EQUALVERIFY",
            "OP_PUSHCURRENTINPUTINDEX",
            "OP_1",
            "OP_SUB",
            "OP_7",
            "OP_0",
            "OP_TUNNEL",
        ]
    );
    assert!(arkade_inputs(&output, "renew").is_empty());
    let renew = group(&output, "renew");
    assert_eq!(renew.leaves.len(), 1);
    assert_eq!(renew.leaves[0].asm, ["<OPERATOR_KEY:renew>", "OP_CHECKSIG"]);
    assert_eq!(
        witness_names(&output, "renew", &renew.leaves[0].name),
        ["operatorSig"]
    );
}

#[test]
fn renew_maps_its_checks_to_the_one_statement() {
    let statement = "requireRenewal(window);";
    let source = format!(
        "contract Vault(int window) {{\n    function renew() {{\n        {statement}\n        require(tx.outputs[this.activeInputIndex - 1].value > 0, \"fee\");\n    }}\n}}"
    );
    let output = compile(&source).unwrap();
    let script = output.functions[0].arkade.as_ref().unwrap();
    let range = &script.source_map[0];
    let at = |[line, column]: [usize; 2]| diagnostics::offset(&source, line, column).unwrap();
    assert_eq!(&source[at(range.start)..at(range.end)], statement);
    assert_eq!(range.message, None);
    let tokens = &script.asm[range.asm[0]..range.asm[1]];
    assert_eq!(tokens.first().map(String::as_str), Some("OP_PUSHEXPIRY"));
    assert_eq!(tokens.last().map(String::as_str), Some("OP_VERIFY"));
    assert!(tokens.contains(&"OP_TUNNEL".to_string()), "{tokens:?}");
    assert_eq!(script.source_map[1].message.as_deref(), Some("fee"));
    assert_eq!(script.source_map[1].asm[0], range.asm[1]);
}

#[test]
fn renew_takes_the_lint_attributes_of_its_statement() {
    let warnings = |attribute: &str| {
        let source = format!(
            "contract Vault(int window) {{ function renew() {{\n{attribute}\nrequireRenewal(window, {RENEWAL_POLICY}, [tx.inputs[0].assets[0].assetId, tx.inputs[0].assets[0].assetId]); }} }}"
        );
        compile(&source).unwrap().warnings.join("\n")
    };
    let unattributed = warnings("");
    assert!(
        unattributed.contains("repeated-inspection"),
        "{unattributed}"
    );
    let expected = warnings("@expect(repeated-inspection, \"one read each\")");
    assert!(
        !expected.contains("repeated-inspection") && !expected.contains("unfulfilled-expectation"),
        "{expected}"
    );
    let unfulfilled = warnings("@expect(self-comparison, \"none\")");
    assert_eq!(
        unfulfilled.matches("unfulfilled-expectation").count(),
        1,
        "{unfulfilled}"
    );
}

#[test]
fn renew_works_in_private_helpers_and_imported_libraries() {
    let helper = |body: &str| {
        let source = format!(
            "contract Vault(int window, AssetId feeAsset) {{ private function renewal(int opens) {{ {body} }} function renew() {{ renewal(window); require(window > 0); }} }}"
        );
        arkade_asm_tokens(&compile(&source).unwrap(), "renew")
    };
    let tunnel = format!(", {RENEWAL_POLICY}, [feeAsset]");
    let sugared = helper(&format!(
        "requireRenewal(opens, {RENEWAL_POLICY}, [feeAsset]);"
    ));
    assert_eq!(sugared, helper(&renewal("opens", &tunnel)));
    assert!(sugared.contains(&"OP_TUNNEL".to_string()), "{sugared:?}");

    let library = |body: &str| {
        let main = "import \"renewal.ark\"; contract Vault(int window) { function renew() { Renewal.check(window); require(window > 0); } }";
        let library = format!(
            "library Renewal {{ const int MARGIN = 60; function check(int opens) {{ {body} }} }}"
        );
        let output = project("main.ark", &[("main.ark", main), ("renewal.ark", &library)]);
        arkade_asm_tokens(&output.unwrap(), "renew")
    };
    let sugared = library("requireRenewal(opens + MARGIN);");
    assert_eq!(sugared, library(&renewal("(opens + MARGIN)", "")));
    assert!(sugared.contains(&"OP_CHECKTIME".to_string()), "{sugared:?}");
}

#[test]
fn renew_validates_its_arguments_and_window() {
    let error = |statement: &str| {
        let source = format!(
            "contract Bad(AssetId assetId, bool runtime, int window, bytes data) {{ const int ZERO = 0; const int DAY = 86400; function spend() {{ {statement} }} }}"
        );
        match compile(&source) {
            Ok(_) => panic!("{statement} compiles"),
            Err(error) => error.to_string(),
        }
    };
    for arguments in [
        "[]",
        "[assetId]",
        "window, [assetId]",
        "window, window",
        "window, {script: true, value: true, assets: true}, [assetId], 1",
        "window, {script: true, value: true, assets: true}, window",
        "{script: true, value: true, assets: true}, window",
        "{script: true, value: true, assets: true}, {script: true, value: true, assets: true}",
        "{script: true, value: true, assets: true}, [assetId], window",
        "window, ({script: true, value: true, assets: true})",
    ] {
        let error = error(&format!("requireRenewal({arguments});"));
        assert!(
            error.contains(
                "wrong arguments to `requireRenewal`: expected requireRenewal(window?, policy?, exceptions?)"
            ),
            "{arguments}: {error}"
        );
    }
    for (window, ty) in [("true", "bool"), ("runtime", "bool"), ("data", "bytes")] {
        let error = error(&format!("requireRenewal({window});"));
        assert!(
            error.contains(&format!("operand has type '{ty}', expected 'int'")),
            "{window}: {error}"
        );
    }
    for (window, value) in [
        ("0", "0"),
        ("-1", "-1"),
        ("ZERO", "0"),
        ("DAY - DAY - 5", "-5"),
        ("Bad.ZERO, {script: true, value: true, assets: true}", "0"),
    ] {
        let error = error(&format!("requireRenewal({window});"));
        assert!(
            error.contains(&format!(
                "requireRenewal window must be at least 1, got {value}"
            )),
            "{window}: {error}"
        );
    }
    for arguments in ["1", "DAY", "DAY - 86399", "window", "window - window"] {
        let source = format!(
            "contract C(int window) {{ const int DAY = 86400; function spend() {{ requireRenewal({arguments}); }} }}"
        );
        compile(&source).unwrap_or_else(|error| panic!("{arguments}: {error}"));
    }
    // An imported constant is in range or not as the contract's own are.
    let imported = |window: &str| {
        let main = format!(
            "import \"lib.ark\"; contract C() {{ function spend() {{ requireRenewal({window}); }} }}"
        );
        let library = "library Lib { const int DAY = 86400; }";
        project("main.ark", &[("main.ark", &main), ("lib.ark", library)])
    };
    imported("Lib.DAY").unwrap();
    let below = imported("Lib.DAY - Lib.DAY").unwrap_err().to_string();
    assert!(
        below.contains("requireRenewal window must be at least 1, got 0"),
        "{below}"
    );
    for (literals, message) in [
        (
            "{value: true, assets: true}",
            "missing tunnel policy field 'script'",
        ),
        (
            "{script: true, value: true, assets: true, other: true}",
            "unknown tunnel policy field 'other'",
        ),
        (
            "{script: true, value: true, assets: true, value: false}",
            "duplicate tunnel policy field 'value'",
        ),
        (
            "{script: false, value: false, assets: false}",
            "tunnel policy must preserve at least one property",
        ),
        (
            "{script: 1, value: true, assets: true}",
            "tunnel policy fields must be compile-time bool constants",
        ),
        (
            "{script: runtime, value: true, assets: true}",
            "tunnel policy fields must be compile-time bool constants",
        ),
        (
            "{script: true, value: true, assets: false}, [assetId]",
            "tunnel exceptions require asset preservation",
        ),
        (
            "{script: true, value: true, assets: true}, [1]",
            "tunnel exceptions must be AssetId values",
        ),
        (
            "{script: true, value: true, assets: true}, [unknown]",
            "unknown",
        ),
    ] {
        for statement in [
            format!("requireRenewal({literals});"),
            format!("require(this.tunnel(0, {literals}));"),
        ] {
            let error = error(&statement);
            assert!(error.contains(message), "{statement}: {error}");
        }
    }
}

#[test]
fn renew_is_a_statement_not_a_value() {
    for body in [
        "require(requireRenewal());",
        "let renewed = requireRenewal(); require(renewed);",
        "bool renewed = requireRenewal(window); require(renewed);",
        "bool renewed; renewed = requireRenewal(); require(renewed);",
        "if (requireRenewal()) { require(window > 0); }",
        "for (requireRenewal()) { require(window > 0); }",
        "require(requireRenewal() && window > 0);",
        "require(!requireRenewal());",
        "require((requireRenewal()));",
        "require(requireRenewal().value);",
        "require(checked(requireRenewal()));",
        "require(this.tunnel(0, { script: requireRenewal(), value: true, assets: true }));",
    ] {
        let source = format!(
            "contract Bad(int window) {{ private function checked(bool ok) bool {{ return ok; }} function spend() {{\n{body} }} }}"
        );
        let error = compile(&source).expect_err(body).to_string();
        assert!(
            error.contains("line 2, column ")
                && error.contains("`requireRenewal(...)` is a statement, not a value"),
            "{body}: {error}"
        );
    }
    for (source, message) in [
        (
            "contract Bad() { private function renewed() bool { return requireRenewal(); } function spend() { require(renewed()); } }",
            "`requireRenewal(...)` is a statement, not a value",
        ),
        (
            "contract Bad() { const bool RENEWED = requireRenewal(); function spend() { require(RENEWED); } }",
            "`requireRenewal(...)` is a statement, not a value",
        ),
        (
            "contract Bad() { private function requireRenewal() { require(true); } function spend() { require(true); } }",
            "function name 'requireRenewal' is reserved",
        ),
    ] {
        let error = compile(source).expect_err(source).to_string();
        assert!(error.contains(message), "{source}: {error}");
    }
}

#[test]
fn tunnel_substitutes_loop_output_indexes() {
    let output = compile(
        r#"
        contract Continuation(int[2] indexes) {
            function spend() {
                for (i, outputIndex) in indexes {
                    require(this.tunnel(outputIndex + i));
                }
            }
        }
    "#,
    )
    .unwrap();
    let asm = arkade_asm(&output, "spend");
    assert_eq!(
        asm.split_whitespace()
            .filter(|op| *op == "OP_TUNNEL")
            .count(),
        2
    );
    assert!(!asm.contains("<outputIndex>"), "{asm}");
}

#[test]
fn check_time_uses_the_emulator_clock_and_preserves_operand_order() {
    let output = compile(
        r#"
        contract Clock(int window) {
            function spend(int deadline) {
                bool reached = checkTime(deadline);
                require(reached);
                require(!checkTime(this.expiry - window));
                @allow(offchain-locktime, "tests nLockTime inspection")
                require(tx.locktime >= deadline);
            }
        }
    "#,
    )
    .unwrap();
    let asm = arkade_asm(&output, "spend");
    assert_eq!(
        asm.split_whitespace()
            .filter(|op| *op == "OP_CHECKTIME")
            .count(),
        2
    );
    assert!(
        asm.contains("OP_SUB OP_CHECKTIME OP_NOT OP_VERIFY"),
        "{asm}"
    );
    assert!(asm.contains("OP_INSPECTLOCKTIME"), "{asm}");
    assert_eq!(arkade_inputs(&output, "spend"), ["deadline"]);
    assert!(!group(&output, "spend").leaves[0]
        .asm
        .iter()
        .any(|op| op == "OP_CHECKTIME"));
    for body in [
        "require(checkTime());",
        "require(checkTime(1, 2));",
        "require(checkTime(true));",
        "require(checkTime(\"123\"));",
        "require(checkTime(unknown));",
        "int time = checkTime(0);",
        "require(checkTime(checkTime(0)));",
    ] {
        let source = format!("contract Bad() {{ function spend() {{ {body} }} }}");
        assert!(compile(&source).is_err(), "{source}");
    }
    let tapscript = |body: &str| {
        compile(&format!(
            "contract Bad(bytes a) {{ function spend() tapscript {{ {body} }} }}"
        ))
        .expect_err(body)
        .to_string()
    };
    assert!(tapscript("require(checkTime(0));")
        .contains("`checkTime(...)` is only available in Arkade Script functions"));
    assert!(tapscript("require(cat(a, a) == a);")
        .contains("`cat(...)` is only available in Arkade Script functions"));
}

#[test]
fn check_time_substitutes_loop_bindings_and_extracts_helper_calls() {
    let output = compile(
        r#"
        contract Clock(int[2] deadlines) {
            private function offset(int timestamp) int { return timestamp - 1; }
            function spend() {
                for (i, deadline) in deadlines {
                    require(checkTime(offset(deadline) + i));
                }
            }
        }
    "#,
    )
    .unwrap();
    let asm = arkade_asm(&output, "spend");
    assert_eq!(
        asm.split_whitespace()
            .filter(|op| *op == "OP_CHECKTIME")
            .count(),
        2
    );
    assert!(!asm.contains("<deadline>"), "{asm}");
    assert!(!asm.contains("$call"), "{asm}");
}

#[test]
fn a_tunnel_policy_field_that_folds_is_its_value() {
    let spend = |parameters: &str, script: &str| {
        compile(&format!(
            "contract C() {{ function spend({parameters}) {{ require(this.tunnel(0, {{ script: {script}, value: true, assets: true }})); }} }}"
        ))
    };
    let error = spend("bool flag", "true || flag").unwrap_err().to_string();
    assert!(
        error.contains("parameter 'flag' of function 'spend' is never used"),
        "{error}"
    );
    spend("", "true || (1 / 0 == 0)").unwrap();
    assert!(spend("bool flag", "flag").is_err());
}

#[test]
fn a_renewal_window_evaluates_each_constant_once() {
    let doubled: String = (1..=40)
        .map(|i| format!("const int Z{i} = Z{} + Z{};", i - 1, i - 1))
        .collect();
    let source = format!(
        "contract C() {{ const int Z0 = 0; {doubled} const int W = 86400 + Z40; function renew() {{ requireRenewal(W); }} }}"
    );
    let done = mpsc::channel();
    thread::spawn(move || done.0.send(compile(&source).is_ok()));
    let compiled = done.1.recv_timeout(Duration::from_secs(20));
    assert_eq!(compiled, Ok(true));
}
